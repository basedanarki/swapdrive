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
mod introspect;
mod mount;
mod onboard;
mod ops;
mod pack;
mod paths;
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
use config::{discover_config, DriveRegistry, Preset, SwapConfig};
use size::ByteSize;
use std::fs;
use std::io::{self, BufRead, Read};
use std::path::{Path, PathBuf};
use std::str::FromStr;

const MAX_PIN_TTL_HOURS: f64 = 24.0 * 365.0;

#[derive(Parser)]
#[command(
    name = "swapdrive",
    version,
    about = "Hot/cold object storage, folder mirror backup, and agent-first swap CLI (R2, S3, B2, Google Drive, local)"
)]
pub(crate) struct Cli {
    /// Explicit path to a drive's swapdrive.toml (or legacy cold.toml)
    #[arg(short = 'c', long = "config", global = true, help_heading = "Global Options")]
    config: Option<PathBuf>,

    /// Named drive from ~/.config/swapdrive/drives.toml
    #[arg(short = 'd', long = "drive", global = true, help_heading = "Global Options")]
    drive: Option<String>,

    /// Override a validated config key inline (repeatable)
    #[arg(long = "set", global = true, value_name = "KEY=VALUE", help_heading = "Global Options")]
    overrides: Vec<String>,

    /// Emit machine-readable JSON output (also enabled by SWAPDRIVE_OUTPUT=json)
    #[arg(long = "json", global = true, help_heading = "Global Options")]
    json: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Search commands, config keys, and mental-model topics locally without credentials
    #[command(after_help = "Examples:\n  swapdrive search backup\n  swapdrive search --capability read-only --tag inspect --json\n  swapdrive search \"hot cap\" --kind config --json\n\nSee also: swapdrive describe, swapdrive explain")]
    Search {
        /// Keywords or natural-language query (omit to list top matches for active filters)
        query: Vec<String>,
        /// Filter result kind: all, cmd, config, or topic
        #[arg(long, default_value = "all")]
        kind: String,
        /// Filter commands by capability: read-only, mutating, or dry-run
        #[arg(long, value_name = "CAP")]
        capability: Option<String>,
        /// Command group or config section (e.g. files, budget, backend, topic)
        #[arg(long)]
        tag: Option<String>,
        /// Maximum number of ranked results to return (1..=50)
        #[arg(long, default_value_t = 12)]
        limit: usize,
    },
    /// Emit exact flags, side-effect metadata, and config schema (local, zero auth)
    #[command(after_help = "Examples:\n  swapdrive describe --json\n  swapdrive describe push --json\n  swapdrive describe config budget.hot_cap_bytes --json\n  swapdrive describe --globals --json\n\nSee also: swapdrive search, swapdrive explain")]
    Describe {
        /// Command path (`push`, `manifest export`), `config [section|key]`, or omit for compact index
        target: Vec<String>,
        /// Include global options (`-c`, `-d`, `--set`, `--json`)
        #[arg(long)]
        globals: bool,
    },
    /// Show curated mental-model cards or evaluate live policy for a file (`explain path <file>`)
    #[command(after_help = "Examples:\n  swapdrive explain\n  swapdrive explain policies\n  swapdrive explain path renders/shot01.mp4 --json\n\nSee also: swapdrive search, swapdrive onboard, swapdrive info")]
    Explain {
        /// Topic name (`policies`, `workflows`, `dry-run`, `stubs`, `locks`, `stop`), or `path`
        topic: Option<String>,
        /// File path inside the drive when TOPIC is `path`
        path: Option<String>,
    },
    /// Generate a tunable swapdrive.toml directly from a built-in preset
    #[command(after_help = "Mutation mode: writes swapdrive.toml immediately (use --force to overwrite).\n\nExamples:\n  swapdrive init --preset media --bucket archive-bucket\n  swapdrive init --preset gdrive --register\n\nSee also: swapdrive onboard, swapdrive config presets, swapdrive explain setup")]
    Init {
        /// Preset
        #[arg(long, value_enum, default_value_t = Preset::Media)]
        preset: Preset,
        /// Drive name recorded in [drive].name (defaults to current directory name)
        #[arg(long)]
        name: Option<String>,
        /// Remote bucket or folder name (defaults to swapdrive-<name>, or <name> for local)
        #[arg(long)]
        bucket: Option<String>,
        /// Google Drive profile slug or email for `--preset gdrive` (auto-selected if 1 account)
        #[arg(long)]
        gdrive_profile: Option<String>,
        /// Destination file path for the generated config
        #[arg(long, default_value = "swapdrive.toml")]
        output: PathBuf,
        /// Overwrite an existing output file
        #[arg(long)]
        force: bool,
        /// Also register the new drive in ~/.config/swapdrive/drives.toml
        #[arg(long)]
        register: bool,
    },
    /// Inspect or validate effective per-drive configuration (after --set overrides)
    #[command(after_help = "Examples:\n  swapdrive config validate --json\n  swapdrive config show\n  swapdrive config tuning --json\n\nSee also: swapdrive describe config")]
    Config {
        /// Config inspection subcommand
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Manage the global named drive registry (~/.config/swapdrive/drives.toml)
    #[command(after_help = "Examples:\n  swapdrive drives list --json\n  swapdrive drives add studio ./swapdrive.toml\n\nSee also: swapdrive init --register, swapdrive onboard --apply")]
    Drives {
        /// Drive registry subcommand
        #[command(subcommand)]
        action: DrivesAction,
    },
    /// Show passive APFS usage vs hot cap, stubs, pins, free disk floor, and mount state
    #[command(after_help = "Examples:\n  swapdrive status\n  swapdrive status --remote --json\n\nSee also: swapdrive plan, swapdrive ls, swapdrive insights")]
    Status {
        /// Number of largest top-level folders to list
        #[arg(long, default_value_t = 12)]
        top: usize,
        /// Also query live remote object count and bytes using read-only credentials
        #[arg(long)]
        remote: bool,
    },
    /// Dry-run budget eviction planner (largest/coldest verified files, atomic clone groups, keep reasons)
    #[command(after_help = "Examples:\n  swapdrive plan --limit 20\n  swapdrive plan --json\n\nSee also: swapdrive enforce, swapdrive status")]
    Plan {
        /// Maximum number of eviction candidates to return
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Hash, upload, verify (and optionally --evict to .offloaded stubs) files or folders
    #[command(after_help = "Dry-run polarity: previews uploads/evictions by default; pass --execute to upload.\n\nExamples:\n  swapdrive push renders/ --evict\n  swapdrive push renders/ --evict --execute --json\n\nSee also: swapdrive sync, swapdrive pull, swapdrive explain push-vs-sync-vs-auto")]
    Push {
        /// Files or folders inside the drive to hash and upload
        paths: Vec<String>,
        /// Actually upload (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Replace verified local files with .offloaded stubs via WAL
        #[arg(long)]
        evict: bool,
        /// Force bundling selected files into PAX tar archive(s)
        #[arg(long)]
        pack: bool,
        /// Allow --evict on keep_local files (still protects pins/SQLite/open)
        #[arg(long)]
        force_keep_local: bool,
        /// Skip keep_local, pinned, and open files before hashing/uploading
        #[arg(long)]
        skip_keep: bool,
        /// Enforce conditional-create (`If-None-Match: *`) on uploads
        #[arg(long, alias = "immutable")]
        create_only: bool,
        /// Read target paths from stdin (newline-delimited, or NUL-delimited with -0)
        #[arg(long)]
        from_stdin: bool,
        /// Use NUL byte delimiter when reading --from-stdin
        #[arg(short = '0', long = "null", requires = "from_stdin")]
        null_delim: bool,
    },
    /// Enforce budget.hot_cap_bytes down to low_water_bytes (dry-run unless --execute)
    #[command(after_help = "Dry-run polarity: previews evictions by default; pass --execute to evict verified cold files.\n\nExamples:\n  swapdrive enforce\n  swapdrive enforce --execute --max-bytes 10GiB --json\n\nSee also: swapdrive plan, swapdrive auto")]
    Enforce {
        /// Actually evict already-uploaded cold files (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Cap total bytes evicted in this run (e.g. 5GiB)
        #[arg(long)]
        max_bytes: Option<String>,
    },
    /// Concurrently restore offloaded files from .offloaded stubs or a verified manifest and verify SHA-256
    #[command(after_help = "Dry-run polarity: restores immediately by default; pass --dry-run to preview bytes and floor.\n\nExamples:\n  swapdrive pull renders/ --dry-run\n  swapdrive pull renders/shot01.mp4 --json\n  swapdrive pull --manifest manifest.json.zst --dest ./restore/\n\nSee also: swapdrive explain dry-run, swapdrive ls --stubs-only")]
    Pull {
        /// Target file/folder paths (optional when --manifest is passed)
        paths: Vec<String>,
        /// Override concurrent download worker count
        #[arg(short = 'j', long)]
        concurrency: Option<usize>,
        /// Preview stub count, deduped bytes, IA retrieval, and disk floor without downloading
        #[arg(long)]
        dry_run: bool,
        /// Restore from a verified local manifest file (or remote key with --from-remote)
        #[arg(long)]
        manifest: Option<String>,
        /// Fetch --manifest from the configured remote bucket using read-only auth.ro
        #[arg(long, requires = "manifest")]
        from_remote: bool,
        /// Pin expected canonical manifest_sha256 before trusting any entry
        #[arg(long, requires = "manifest")]
        manifest_sha256: Option<String>,
        /// Optional destination directory for manifest-based restores
        #[arg(long, requires = "manifest")]
        dest: Option<PathBuf>,
        /// Write a canonical SHA-256 verified restore receipt JSON file atomically
        #[arg(long)]
        receipt: Option<PathBuf>,
        /// Overwrite an existing --receipt file
        #[arg(long)]
        force: bool,
        /// Fail closed if any selected object is tagged STANDARD_IA (equivalent to --max-ia-bytes 0)
        #[arg(long)]
        deny_ia: bool,
        /// Hard byte ceiling on STANDARD_IA retrieval (overrides budget.max_ia_restore_bytes)
        #[arg(long)]
        max_ia_bytes: Option<String>,
        /// Read target paths from stdin (newline-delimited, or NUL-delimited with -0)
        #[arg(long)]
        from_stdin: bool,
        /// Use NUL byte delimiter when reading --from-stdin
        #[arg(short = '0', long = "null", requires = "from_stdin")]
        null_delim: bool,
    },
    /// Backup mirrored folders to remote without evicting local files
    #[command(
        visible_alias = "mirror",
        after_help = "Dry-run polarity: previews mirror uploads by default; pass --execute to upload.\n\nExamples:\n  swapdrive sync\n  swapdrive sync assets/ --execute --json\n  swapdrive sync --restore-missing --execute\n\nSee also: swapdrive push, swapdrive explain push-vs-sync-vs-auto"
    )]
    Sync {
        /// Optional folders/files to mirror (default: mirror_paths & mirror rules)
        paths: Vec<String>,
        /// Actually upload/restore (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Restore previously mirrored files that are missing locally
        #[arg(long)]
        restore_missing: bool,
        /// Override concurrent transfer worker count
        #[arg(short = 'j', long)]
        concurrency: Option<usize>,
        /// Enforce conditional-create (`If-None-Match: *`) on uploads
        #[arg(long, alias = "immutable")]
        create_only: bool,
        /// Read target paths from stdin (newline-delimited, or NUL-delimited with -0)
        #[arg(long)]
        from_stdin: bool,
        /// Use NUL byte delimiter when reading --from-stdin
        #[arg(short = '0', long = "null", requires = "from_stdin")]
        null_delim: bool,
    },
    /// One-shot maintenance: reconcile WAL, sync mirrors, optional --push-cold, enforce cap, and GC
    #[command(after_help = "Dry-run polarity: plans all maintenance steps by default; pass --execute to apply.\n\nExamples:\n  swapdrive auto\n  swapdrive auto --execute --push-cold --json\n\nSee also: swapdrive schedule install, swapdrive explain push-vs-sync-vs-auto")]
    Auto {
        /// Apply changes (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Upload, verify, and WAL-evict cold files over hot_cap_bytes
        #[arg(long)]
        push_cold: bool,
        /// Cap total bytes evicted during enforce/push-cold (e.g. 10GiB)
        #[arg(long)]
        max_bytes: Option<String>,
        /// Age threshold in seconds for stale temp cleanup
        #[arg(long, value_name = "SECS", default_value_t = 3600)]
        stale_secs: u64,
    },
    /// Local housekeeping: expire TTL pins, clean stale temp dirs, prune orphans, checkpoint WAL
    #[command(after_help = "Dry-run polarity: previews cleanup counts by default; pass --execute to reclaim space.\n\nExamples:\n  swapdrive gc\n  swapdrive gc --execute --json")]
    Gc {
        /// Apply cleanup (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Age threshold in seconds for stale temp artifacts
        #[arg(long, default_value_t = 3600)]
        stale_secs: u64,
    },
    /// List tracked hot, mirrored, and .offloaded files with policy, filtering, sorting, and piping
    #[command(after_help = "Examples:\n  swapdrive ls\n  swapdrive ls --state hot --policy offload --sort size --limit 10 --paths-only\n  swapdrive ls renders/ --stubs-only --glob '*.mp4' --paths-only | swapdrive pull --from-stdin\n\nSee also: swapdrive info, swapdrive explain path")]
    Ls {
        /// Optional relative path prefixes to filter listing
        paths: Vec<String>,
        /// Show only .offloaded stub entries
        #[arg(long)]
        stubs_only: bool,
        /// Filter by entry state: hot, mirrored, offloaded, both, or corrupt_stub
        #[arg(long)]
        state: Option<String>,
        /// Filter by resolved policy: keep, mirror, or offload
        #[arg(long)]
        policy: Option<String>,
        /// Filter entries by glob pattern (repeatable, e.g. --glob '*.mp4')
        #[arg(long = "glob", value_name = "PATTERN")]
        globs: Vec<String>,
        /// Minimum logical file size (e.g. 512KiB, 10MiB)
        #[arg(long)]
        min_size: Option<String>,
        /// Maximum logical file size (e.g. 1GiB)
        #[arg(long)]
        max_size: Option<String>,
        /// Sort order applied before --limit: path, size, or private
        #[arg(long, value_enum, default_value_t = ops::LsSort::Path)]
        sort: ops::LsSort,
        /// Sort descending (default true for size/private, false for path)
        #[arg(long)]
        desc: bool,
        /// Print only drive-relative paths (one per line, or NUL-delimited with -0)
        #[arg(long)]
        paths_only: bool,
        /// Delimit --paths-only output with NUL bytes for whitespace-safe piping
        #[arg(short = '0', long = "null", requires = "paths_only")]
        null_delim: bool,
        /// Maximum number of entries to return (0 = unlimited)
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
    /// Inspect one file or .offloaded stub (state, policy, sha256, remote key, pack Range offset)
    #[command(after_help = "Examples:\n  swapdrive info renders/shot01.mp4\n  swapdrive info renders/shot01.mp4.offloaded --json\n\nSee also: swapdrive explain path, swapdrive ls")]
    Info {
        /// Relative file path or .offloaded stub path inside the drive
        path: String,
    },
    /// Safely move/rename a .offloaded stub (atomically updating stub.path) or tracked hot file
    #[command(after_help = "Mutation mode: executes immediately (updates stub.path atomically).\n\nExamples:\n  swapdrive mv renders/old.mp4 renders/final.mp4\n  swapdrive mv renders/old.mp4.offloaded renders/final.mp4.offloaded --json")]
    Mv {
        /// Source relative path inside the drive
        src: String,
        /// Destination relative path inside the drive
        dst: String,
    },
    /// Safely remove local file(s) and/or .offloaded stub(s) without deleting remote objects
    #[command(after_help = "Dry-run polarity: previews local removals by default; pass --execute to remove.\nRemote objects are never deleted.\n\nExamples:\n  swapdrive rm renders/old.mp4\n  swapdrive rm renders/old.mp4 --execute")]
    Rm {
        /// Local file or .offloaded stub path(s) to remove
        #[arg(required_unless_present = "from_stdin")]
        paths: Vec<String>,
        /// Actually remove (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Read target paths from stdin (newline-delimited, or NUL-delimited with -0)
        #[arg(long)]
        from_stdin: bool,
        /// Use NUL byte delimiter when reading --from-stdin
        #[arg(short = '0', long = "null", requires = "from_stdin")]
        null_delim: bool,
    },
    /// Analyze a repo and recommend folder roles, hot cap, and questions (read-only by default)
    #[command(after_help = "Dry-run polarity: read-only by default; pass --write for swapdrive.toml\nor --apply for one-shot setup (config + register + agent setup + doctor).\n\nExamples:\n  swapdrive onboard\n  swapdrive onboard --preset gdrive --apply --json\n\nSee also: swapdrive init, swapdrive agent setup, swapdrive doctor")]
    Onboard {
        /// Target repository directory
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Override generated drive name (defaults to folder name)
        #[arg(long)]
        name: Option<String>,
        /// Remote bucket or folder name to write into swapdrive.toml
        #[arg(long)]
        bucket: Option<String>,
        /// Preset override
        #[arg(long, value_enum)]
        preset: Option<Preset>,
        /// Write recommended swapdrive.toml
        #[arg(long)]
        write: bool,
        /// One-shot setup: write config, register drive, wire agent harnesses, and run doctor
        #[arg(long)]
        apply: bool,
        /// Overwrite existing swapdrive.toml when --write or --apply is passed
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
        /// Google Drive profile slug or email for `--preset gdrive` (auto-selected if 1 account)
        #[arg(long)]
        gdrive_profile: Option<String>,
    },
    /// Readiness audit: config, registry, .gitignore, harnesses, auth, disk floor, WAL, stubs, schedule
    #[command(after_help = "Examples:\n  swapdrive doctor\n  swapdrive doctor --remote --json\n\nSee also: swapdrive onboard, swapdrive auth status")]
    Doctor {
        /// Also verify stubs against the configured remote backend
        #[arg(long)]
        remote: bool,
    },
    /// Configure AI agent harnesses (AGENTS.md, CLAUDE.md, Cursor, skills, .gitignore) and prompts
    Agent {
        /// Agent harness subcommand
        #[command(subcommand)]
        action: AgentAction,
    },
    /// Verify .offloaded stubs (schema, optional --remote / --deep readback) and MP4 --check-faststart
    Verify {
        /// Optional relative path prefixes to verify (default: entire drive)
        paths: Vec<String>,
        /// Check remote object existence and size via read-only credentials
        #[arg(long)]
        remote: bool,
        /// Download and verify full remote SHA-256 (implies --remote)
        #[arg(long)]
        deep: bool,
        /// Inspect MP4 files for faststart (moov atom before mdat)
        #[arg(long)]
        check_faststart: bool,
        /// Ignore matching stubs (repeatable; merges with config globs)
        #[arg(long = "ignore-stub-glob", value_name = "GLOB")]
        ignore_stub_globs: Vec<String>,
        /// Warn on relocated stubs (stub.path != rel_path) without failing
        #[arg(long)]
        warn_relocated: bool,
        /// Read target paths from stdin (newline-delimited, or NUL-delimited with -0)
        #[arg(long)]
        from_stdin: bool,
        /// Use NUL byte delimiter when reading --from-stdin
        #[arg(short = '0', long = "null", requires = "from_stdin")]
        null_delim: bool,
    },
    /// Manage TTL hot pins so active working sets stay local
    Pin {
        /// Pin management subcommand
        #[command(subcommand)]
        action: PinAction,
    },
    /// Replay unfinished WAL offload and upload-intent transactions after a crash
    #[command(after_help = "Dry-run polarity: previews pending journal recovery by default; pass --execute to replay.\n\nExamples:\n  swapdrive reconcile\n  swapdrive reconcile --execute --json")]
    Reconcile {
        /// Actually replay unfinished WAL transactions (default is dry-run)
        #[arg(long)]
        execute: bool,
    },
    /// STOP-aware rootless macOS read-only S3/R2 NFS mount (zero macFUSE / zero sudo)
    Mount {
        /// Mount lifecycle subcommand
        #[command(subcommand)]
        action: MountAction,
    },
    /// Passive local benchmarks, built-in S3 `bench compare`, or live network `bench tune`
    Bench {
        /// Optional benchmark subcommand (`compare` or `tune`)
        #[command(subcommand)]
        action: Option<BenchAction>,
        /// Suite
        #[arg(long, value_enum, default_value_t = bench::BenchSuite::All)]
        suite: bench::BenchSuite,
        /// Payload size for hash and local-io benchmarks (e.g. 64MiB)
        #[arg(long, default_value = "64MiB")]
        size: String,
        /// File count for local-io benchmark
        #[arg(long, default_value_t = 16)]
        files: usize,
        /// Also time Python baseline scan if python3 is available
        #[arg(long)]
        compare_python: bool,
    },
    /// Check or configure storage credentials (env, macOS Keychain, rclone, Google Drive OAuth)
    Auth {
        /// Credential management subcommand
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Manage background auto maintenance schedule (macOS launchd / Linux systemd --user)
    Schedule {
        /// Background schedule subcommand
        #[command(subcommand)]
        action: ScheduleAction,
    },
    /// Export, view, verify, or diff zero-LIST canonical JSON manifests
    Manifest {
        /// Manifest subcommand
        #[command(subcommand)]
        action: ManifestAction,
    },
    /// 1-RTT single-object immutable archive publishing and consistent live SQLite snapshots
    Archive {
        /// Archive subcommand
        #[command(subcommand)]
        action: ArchiveAction,
    },
    /// Inspect remote bucket contents read-only without mutating remote objects
    Remote {
        /// Remote inspection subcommand
        #[command(subcommand)]
        action: RemoteAction,
    },
    /// Inspect, compact (split-layer Merkle v2), offload (<4 KiB stub), or hydrate the local SQLite catalog
    Catalog {
        /// Catalog lifecycle subcommand
        #[command(subcommand)]
        action: CatalogAction,
    },
    /// Local-only workload insights (12 categories, 4-provider costs, optional --all and --html)
    Insights {
        /// Local-only with zero network calls (kept for compatibility)
        #[arg(long, default_value_t = true)]
        local: bool,
        /// Aggregate all registered drives in drives.toml (overall + per-drive)
        #[arg(long)]
        all: bool,
        /// Write a self-contained HTML dashboard (defaults to swapdrive-insights.html)
        #[arg(long, num_args = 0..=1, default_missing_value = "swapdrive-insights.html")]
        html: Option<PathBuf>,
        /// Overwrite an existing --html report file
        #[arg(long)]
        force: bool,
    },
    /// Manage anonymous opt-out telemetry (disable, enable, status, preview exact payload, reset-id)
    Telemetry {
        /// Telemetry management subcommand
        #[command(subcommand)]
        action: TelemetryAction,
    },
    /// Send voluntary product feedback with optional model and agent harness tags (zero paths/secrets)
    #[command(after_help = "Dry-run polarity: prints exact zero-PII preview by default; pass --send to POST.\n\nExamples:\n  swapdrive feedback \"great workflow\" --category idea\n  swapdrive feedback \"bug note\" --category bug --send")]
    Feedback {
        /// Feedback message (bug, idea, perf note, or workflow friction)
        message: String,
        /// Optional model tag (e.g. claude-sonnet, gpt-4o, gemini-pro)
        #[arg(long)]
        model: Option<String>,
        /// Harness tag (auto-detected if omitted, e.g. claude-code, codex)
        #[arg(long, value_name = "NAME")]
        harness: Option<String>,
        /// Category: bug|feature|idea|perf|ux|format|other
        #[arg(long, value_enum, value_name = "CAT", hide_possible_values = true, default_value_t = FeedbackCategory::Idea)]
        category: FeedbackCategory,
        /// POST feedback to endpoint (default prints zero-PII preview)
        #[arg(long)]
        send: bool,
    },
    /// Generate a short-lived read-only presigned URL or Google Drive link (for browser Range scrubbing)
    #[command(after_help = "Examples:\n  swapdrive url renders/shot01.mp4 --ttl 900 --json\n\nSee also: swapdrive info, swapdrive pull")]
    Url {
        /// Object key, local relative path, or .offloaded stub path
        target: String,
        /// Expiry duration in seconds (max 604800 = 7d)
        #[arg(long, default_value_t = 900)]
        ttl: u64,
    },
}

#[derive(Subcommand)]
enum BenchAction {
    /// Run zero-dependency head-to-head S3 loopback benchmark using built-in Rust S3 server
    Compare {
        /// Number of benchmark rounds per tool
        #[arg(long, default_value_t = 3)]
        rounds: usize,
        /// Number of small files in the small-object workload
        #[arg(long, default_value_t = 500)]
        small_count: usize,
        /// Size in KiB of each small file
        #[arg(long, default_value_t = 32)]
        small_kib: usize,
        /// Size in MiB of the large multipart file
        #[arg(long, default_value_t = 64)]
        big_mib: usize,
        /// Tools or "auto" (rclone,s5cmd,restic,rustic)
        #[arg(long, value_name = "LIST", default_value = "auto")]
        tools: String,
        /// Optional extra directory containing competitor binaries
        #[arg(long)]
        bins_dir: Option<PathBuf>,
        /// Write a self-contained interactive HTML chart to this path
        #[arg(long)]
        html: Option<PathBuf>,
        /// Overwrite an existing --html report file
        #[arg(long)]
        force: bool,
    },
    /// Probe real upload/download transport, chunk sizes, and concurrency on this drive's bucket
    #[command(after_help = "Dry-run polarity: runs auto-cleaned probes; pass --apply or --write-config to save settings.\n\nExamples:\n  swapdrive bench tune --size 16MiB --json\n  swapdrive bench tune --apply --json")]
    Tune {
        /// Temporary probe payload size (auto-cleaned after probing)
        #[arg(long, default_value = "32MiB")]
        size: String,
        /// Save winning profile to ~/.config/swapdrive/net-tune.json
        #[arg(long)]
        apply: bool,
        /// Also write the winning [transfer] settings directly into swapdrive.toml
        #[arg(long)]
        write_config: bool,
    },
}

#[derive(Subcommand)]
enum AgentAction {
    /// Wire AGENTS.md, CLAUDE.md, Cursor, SKILL.md, Copilot, and .gitignore
    #[command(
        visible_alias = "init",
        after_help = "Dry-run polarity: previews harness snippets by default; pass --write to update files.\n\nExamples:\n  swapdrive agent setup\n  swapdrive agent setup --write --json"
    )]
    Setup {
        /// auto,agents,claude,cursor,copilot,skill,gitignore
        #[arg(long, value_name = "LIST", default_value = "auto")]
        harnesses: String,
        /// Actually write harness files (default is dry-run preview)
        #[arg(long)]
        write: bool,
        /// Overwrite unmanaged harness files without marker blocks
        #[arg(long)]
        force: bool,
    },
    /// Print a copy-pasteable onboarding or migration prompt for another AI agent thread
    Prompt {
        /// Prompt template mode
        #[arg(long, value_enum, default_value_t = onboard::PromptMode::Onboard)]
        mode: onboard::PromptMode,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Show resolved effective configuration after defaults and --set overrides
    Show,
    /// Validate swapdrive.toml syntax, policy rules, and effective settings
    Validate,
    /// List all built-in configuration presets (media, research, clips, archive, local, gdrive)
    Presets,
    /// Show resolved system-aware concurrency, chunk sizes, and host CPU/RAM tuning
    Tuning,
}

#[derive(Subcommand)]
enum DrivesAction {
    /// List all named drives registered in ~/.config/swapdrive/drives.toml
    List,
    /// Register a drive name pointing to a swapdrive.toml path
    #[command(after_help = "Mutation mode: executes immediately (updates drives.toml).\n\nExamples:\n  swapdrive drives add studio ./swapdrive.toml --json")]
    Add {
        /// Short alias used with `swapdrive -d <name>`
        name: String,
        /// Path to the drive's swapdrive.toml file
        config_path: PathBuf,
    },
    /// Remove a named drive from ~/.config/swapdrive/drives.toml (does not delete files)
    #[command(after_help = "Mutation mode: executes immediately (removes alias only; keeps local files).\n\nExamples:\n  swapdrive drives rm studio --json")]
    Rm {
        /// Registered drive alias to remove
        name: String,
    },
}

#[derive(Subcommand)]
enum PinAction {
    /// Pin a local file or folder so eviction skips it until TTL expiry
    #[command(after_help = "Mutation mode: executes immediately (writes TTL pin into SQLite).\n\nExamples:\n  swapdrive pin add shot01 renders/shot01.mp4 --reason \"editing\" --ttl-hours 48")]
    Add {
        /// Unique pin identifier (e.g. active-render)
        id: String,
        /// Relative file or folder path inside the drive to keep local
        path: String,
        /// Human-readable reason for pinning this path
        #[arg(long)]
        reason: String,
        /// Pin lifetime in hours (must be > 0)
        #[arg(long, default_value_t = 72.0)]
        ttl_hours: f64,
        /// Optional holder label (defaults to [drive].agent)
        #[arg(long)]
        holder: Option<String>,
    },
    /// List active (or --all including expired) hot pins
    List {
        /// Include expired pins in the listing
        #[arg(long)]
        all: bool,
    },
    /// Remove a hot pin by ID
    #[command(after_help = "Mutation mode: executes immediately (deletes pin row from SQLite).\n\nExamples:\n  swapdrive pin rm shot01 --json")]
    Rm {
        /// Pin identifier to remove
        id: String,
    },
    /// Delete expired pins from the local SQLite state database
    #[command(after_help = "Mutation mode: executes immediately (prunes expired pins in SQLite).\n\nExamples:\n  swapdrive pin gc --json")]
    Gc,
}

#[derive(Subcommand)]
enum MountAction {
    /// Start the rootless macOS read-only NFS mount for this drive
    #[command(after_help = "Mutation mode: starts background read-only NFS mount immediately.\n\nExamples:\n  swapdrive mount start --json")]
    Start,
    /// Unmount and stop the active NFS mount for this drive
    #[command(after_help = "Mutation mode: unmounts and stops active NFS mount immediately.\n\nExamples:\n  swapdrive mount stop --json")]
    Stop,
    /// Show current mount directory, engine, PID, read-only status, and STOP flag
    Status,
    /// Check STOP file and unmount immediately if STOP is present (exits 2 when STOP is set)
    #[command(after_help = "Mutation mode: unmounts immediately if .swapdrive/STOP is set (exits 2 on STOP).\n\nExamples:\n  swapdrive mount check-stop --json")]
    CheckStop,
    #[command(hide = true)]
    WatchStop,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum AuthRole {
    Ro,
    Rw,
}

impl AuthRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ro => "ro",
            Self::Rw => "rw",
        }
    }
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum FeedbackCategory {
    Bug,
    Feature,
    Idea,
    Perf,
    Ux,
    Format,
    Other,
}

impl FeedbackCategory {
    fn as_str(self) -> &'static str {
        match self {
            Self::Bug => "bug",
            Self::Feature => "feature",
            Self::Idea => "idea",
            Self::Perf => "perf",
            Self::Ux => "ux",
            Self::Format => "format",
            Self::Other => "other",
        }
    }
}

#[derive(Subcommand)]
enum AuthAction {
    /// Check credential availability, bucket isolation, and optional live read/write readiness
    Status {
        /// Query live Google Drive storageQuota from `/drive/v3/about`
        #[arg(long)]
        refresh: bool,
        /// Probe live bucket authorization for configured ro/rw credentials (non-mutating HEAD)
        #[arg(long)]
        verify: bool,
        /// Also verify rw write + SHA-256 readback + cleanup using a temporary probe key (implies --verify)
        #[arg(long)]
        write_canary: bool,
    },
    /// Write a chmod 0600 bucket-bound env file for [auth.ro] or [auth.rw] (3 lines on stdin)
    #[command(after_help = "Mutation mode: writes a chmod 0600 bucket-bound env file immediately and refuses cross-bucket token reuse.\n\nExamples:\n  printf '%s\\n%s\\n%s\\n' \"$AK\" \"$SK\" \"$EP\" | swapdrive auth set-env --role rw")]
    SetEnv {
        /// Credential role to store
        #[arg(long, value_enum, default_value_t = AuthRole::Rw)]
        role: AuthRole,
    },
    /// Store bucket-bound access key, secret key, and endpoint in macOS Keychain (3 lines on stdin)
    #[command(after_help = "Mutation mode: writes bucket-bound credentials into macOS Keychain immediately and refuses cross-bucket token reuse.\n\nExamples:\n  printf '%s\\n%s\\n%s\\n' \"$AK\" \"$SK\" \"$EP\" | swapdrive auth set-keychain --role ro")]
    SetKeychain {
        /// Credential role to store
        #[arg(long, value_enum, default_value_t = AuthRole::Ro)]
        role: AuthRole,
    },
    /// Interactive OAuth2 PKCE login for a remote storage provider
    #[command(visible_alias = "add")]
    Login {
        /// Remote provider to log in to
        #[command(subcommand)]
        provider: LoginProvider,
    },
    /// Remove saved OAuth credentials for a provider profile
    Logout {
        /// Remote provider to log out of
        #[command(subcommand)]
        provider: LogoutProvider,
    },
    /// List Google Drive profiles, free quota, and 24h headroom
    #[command(visible_alias = "profiles")]
    GdriveProfiles {
        /// Query live `storageQuota` for every logged-in Google account from Google Drive API
        #[arg(long)]
        refresh: bool,
    },
}

#[derive(Subcommand)]
enum LoginProvider {
    /// Connect Google Drive via sandboxed `drive.file` OAuth2 PKCE (isolated from Drive app)
    #[command(after_help = "Mutation mode: writes OAuth profile token locally after browser consent.\n\nExamples:\n  swapdrive auth login gdrive --credentials-json client_secret.json")]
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
        /// Optional OAuth client secret (or use SWAPDRIVE_GDRIVE_CLIENT_SECRET)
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
    #[command(after_help = "Mutation mode: removes saved OAuth token file immediately.\n\nExamples:\n  swapdrive auth logout gdrive --profile default --json")]
    Gdrive {
        /// Saved Google Drive profile slug or email to remove
        #[arg(long, default_value = "default")]
        profile: String,
    },
}

#[derive(Subcommand)]
enum ScheduleAction {
    /// Print launchd plist (macOS) or systemd user service/timer (Linux)
    Print {
        /// Output format: auto, launchd, or systemd
        #[arg(long, default_value = "auto")]
        format: String,
    },
    /// Install and activate periodic `swapdrive auto --execute` background timer
    #[command(after_help = "Mutation mode: installs and loads OS background timer immediately.\n\nExamples:\n  swapdrive schedule install --json")]
    Install,
    /// Unload and remove periodic background timer
    #[command(after_help = "Mutation mode: unloads and deletes OS background timer immediately.\n\nExamples:\n  swapdrive schedule uninstall --json")]
    Uninstall,
    /// Check whether the background maintenance timer is installed and active
    Status,
}

#[derive(Subcommand)]
enum ManifestAction {
    /// Export a zero-LIST canonical JSON manifest with deterministic manifest_sha256
    #[command(after_help = "Examples:\n  swapdrive manifest export --index-only -o manifest.json.zst --json\n\nSee also: swapdrive manifest view, swapdrive manifest verify")]
    Export {
        /// Format
        #[arg(long, value_enum, value_name = "FMT", default_value_t = engine::ManifestFormat::Standard)]
        format: engine::ManifestFormat,
        /// Write manifest atomically to this file path (defaults to stdout)
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Filter entries under this prefix (anchored to global manifest_sha256)
        #[arg(long)]
        prefix: Option<String>,
        /// Filter returned entries verified at or after this ISO-8601 timestamp
        #[arg(long)]
        since: Option<String>,
        /// Cursor pagination: entries with path strictly greater than this
        #[arg(long)]
        after: Option<String>,
        /// Maximum number of entries to return in this view
        #[arg(long)]
        limit: Option<usize>,
        /// Read SQLite remote_index only (zero walk; scales to 100+ readers)
        #[arg(long)]
        index_only: bool,
        /// Compress manifest with zstd (auto-enabled when --output ends .zst)
        #[arg(long)]
        zstd: bool,
        /// Overwrite an existing --output file
        #[arg(long)]
        force: bool,
    },
    /// Read-only filtered view over a local or pinned remote manifest file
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
        /// Cursor pagination: entries with path strictly greater than this
        #[arg(long)]
        after: Option<String>,
        /// Maximum number of entries to return in this view
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Verify manifest schema, canonical manifest_sha256, CAS keys, and optional remote state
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
        /// Fetch both manifests from remote bucket using read-only auth.ro
        #[arg(long)]
        from_remote: bool,
        /// Fetch old manifest from remote bucket using read-only auth.ro
        #[arg(long)]
        old_from_remote: bool,
        /// Fetch new manifest from remote bucket using read-only auth.ro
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
        /// Cursor pagination: changes with path strictly greater than this
        #[arg(long)]
        after: Option<String>,
        /// Maximum number of change entries to return
        #[arg(long)]
        limit: Option<usize>,
    },
}

#[derive(Subcommand)]
enum ArchiveAction {
    /// 1-RTT single-file immutable publish (enforces STOP, secrets, SQLite, create-only)
    #[command(after_help = "Dry-run polarity: previews hash and target key by default; pass --execute to upload.\n\nExamples:\n  swapdrive archive put report.parquet --create-only\n  swapdrive archive put report.parquet --create-only --execute --json")]
    Put {
        /// Local regular file to publish
        file: PathBuf,
        /// Remote object key override (default: configured layout)
        #[arg(long)]
        key: Option<String>,
        /// Logical relative path in manifest/index (default: path in drive)
        #[arg(long, value_name = "PATH")]
        logical_path: Option<String>,
        /// Storage class
        #[arg(long, value_enum, value_name = "CLASS")]
        storage_class: Option<config::StorageClass>,
        /// Enforce atomic conditional-create (`If-None-Match: *`)
        #[arg(long, alias = "immutable")]
        create_only: bool,
        /// Actually upload (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Publish directly without local write.lock or SQLite update
        #[arg(long)]
        no_index: bool,
    },
    /// Create a consistent SQLite snapshot via read-only VACUUM INTO + quick_check
    #[command(after_help = "Dry-run polarity: plans snapshot without writing or uploading by default; pass --execute to run.\n\nExamples:\n  swapdrive archive snapshot-sqlite app.db -o snap.sqlite.zst --execute")]
    SnapshotSqlite {
        /// Path to the live SQLite database file
        db: PathBuf,
        /// Write verified snapshot atomically to this local path
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
        /// Store uncompressed .sqlite instead of zstd .sqlite.zst
        #[arg(long)]
        no_compress: bool,
        /// Publish the verified snapshot to the configured remote bucket
        #[arg(long)]
        publish: bool,
        /// Explicit remote object key override when --publish is set
        #[arg(long)]
        key: Option<String>,
        /// Logical relative path in manifest/index when --publish is set
        #[arg(long, value_name = "PATH")]
        logical_path: Option<String>,
        /// Storage class (--publish)
        #[arg(long, value_enum, value_name = "CLASS")]
        storage_class: Option<config::StorageClass>,
        /// Enforce conditional-create (`If-None-Match: *`) with --publish
        #[arg(long, alias = "immutable")]
        create_only: bool,
        /// Actually snapshot/write/upload (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Skip local write.lock and SQLite index update with --publish
        #[arg(long)]
        no_index: bool,
        /// Overwrite an existing --out snapshot file
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum RemoteAction {
    /// Emit read-only object inventory with keys, sizes, etags, timestamps, and digest
    Inventory,
}

#[derive(Subcommand)]
enum CatalogAction {
    /// Show SQLite catalog schema version, disk/WAL/journal size, and cold offload state
    Status,
    /// Compact local catalog to split-layer Merkle v2 (lossless, dry-run unless --execute)
    #[command(after_help = "Dry-run polarity: measures savings without modifying swapdrive.sqlite; pass --execute.\n\nExamples:\n  swapdrive catalog compact\n  swapdrive catalog compact --execute --json")]
    Compact {
        /// Actually rewrite and atomically swap swapdrive.sqlite (default is dry-run)
        #[arg(long)]
        execute: bool,
    },
    /// Compact, zstd-compress, upload, and replace SQLite catalog with a <4 KiB stub
    #[command(after_help = "Dry-run polarity: estimates compressed size without uploading; pass --execute to offload.\n\nExamples:\n  swapdrive catalog offload --execute --json")]
    Offload {
        /// Actually upload and remove local swapdrive.sqlite (default is dry-run)
        #[arg(long)]
        execute: bool,
    },
    /// Restore a cold-offloaded catalog via read-only auth.ro with SHA-256 verification
    #[command(after_help = "Dry-run polarity: previews hydration bytes by default; pass --execute to download and restore.\n\nExamples:\n  swapdrive catalog hydrate --execute --json")]
    Hydrate {
        /// Actually download, verify, and restore local swapdrive.sqlite (default is dry-run)
        #[arg(long)]
        execute: bool,
    },
}

#[derive(Subcommand)]
enum TelemetryAction {
    /// Disable anonymous telemetry (sets telemetry = false in ~/.config/swapdrive/config.toml)
    #[command(after_help = "Mutation mode: updates ~/.config/swapdrive/config.toml immediately.\n\nExamples:\n  swapdrive telemetry disable --json")]
    Disable,
    /// Re-enable anonymous telemetry
    #[command(after_help = "Mutation mode: updates ~/.config/swapdrive/config.toml immediately.\n\nExamples:\n  swapdrive telemetry enable --json")]
    Enable,
    /// Show current telemetry status, env overrides, install_id, endpoint, and last ping time
    Status,
    /// Print the exact zero-PII JSON payload that would be sent (makes zero network requests)
    Preview,
    /// Rotate the local random anonymous install_id to a brand-new UUIDv4
    #[command(after_help = "Mutation mode: rotates local random install_id immediately.\n\nExamples:\n  swapdrive telemetry reset-id --json")]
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
        Cmd::Search { .. } => "search",
        Cmd::Describe { .. } => "describe",
        Cmd::Explain { .. } => "explain",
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

fn parse_env_output_mode() -> Result<bool> {
    match std::env::var("SWAPDRIVE_OUTPUT") {
        Ok(raw) => {
            let norm = raw.trim().to_ascii_lowercase();
            match norm.as_str() {
                "" | "human" | "text" => Ok(false),
                "json" => Ok(true),
                _ => Err(error::SwapError::invalid_arg(format!(
                    "invalid SWAPDRIVE_OUTPUT={raw:?}; expected \"json\", \"human\", or \"text\""
                ))),
            }
        }
        Err(_) => Ok(false),
    }
}

fn validate_global_set_overrides(overrides: &[String]) -> Result<()> {
    if overrides.is_empty() {
        return Ok(());
    }
    let mut keys = Vec::with_capacity(overrides.len());
    for ov in overrides {
        let Some((key, _)) = ov.split_once('=') else {
            return Err(error::SwapError::invalid_arg(format!(
                "invalid --set override {ov:?}; expected KEY=VALUE (e.g. --set budget.hot_cap_bytes=16GiB)"
            )));
        };
        let clean_key = key.trim();
        introspect::validate_config_override_key(clean_key)?;
        keys.push(clean_key);
    }
    let base_cfg = SwapConfig::fully_populated_for_schema();
    let mut base_val = toml::Value::try_from(&base_cfg)
        .map_err(|e| error::SwapError::config(format!("schema config serialization failed: {e}")))?;
    for ov in overrides {
        config::apply_toml_override(&mut base_val, ov)
            .map_err(|e| error::SwapError::invalid_arg(format!("invalid --set override {ov:?}: {e:#}")))?;
    }
    let parsed: SwapConfig = base_val.try_into().map_err(|e| {
        error::SwapError::invalid_arg(format!(
            "invalid --set override value: {e}"
        ))
    })?;
    // Validate single-key invariants eagerly without cross-checking synthetic defaults
    // (e.g. overriding `budget.hot_cap_bytes=1GiB` alone must not fail against the synthetic
    // default `low_water_bytes=12GiB`; real cross-field checks run in `SwapConfig::load_with_overrides`).
    if keys.contains(&"backend.endpoint") {
        if let Some(ref ep) = parsed.backend.endpoint {
            if !ep.trim().is_empty() {
                auth::validate_https_endpoint(ep.trim()).map_err(|e| {
                    error::SwapError::invalid_arg(format!(
                        "invalid --set override value for backend.endpoint: {e:#}"
                    ))
                })?;
            }
        }
    }
    if keys.contains(&"backend.gdrive_api_base") {
        if let Some(ref base) = parsed.backend.gdrive_api_base {
            if !base.trim().is_empty() {
                auth::validate_https_endpoint(base.trim()).map_err(|e| {
                    error::SwapError::invalid_arg(format!(
                        "invalid --set override value for backend.gdrive_api_base: {e:#}"
                    ))
                })?;
            }
        }
    }
    if keys.contains(&"backend.gdrive_profile") {
        if let Some(ref prof) = parsed.backend.gdrive_profile {
            gdrive::sanitize_profile_name(prof).map_err(|e| {
                error::SwapError::invalid_arg(format!(
                    "invalid --set override value for backend.gdrive_profile: {e:#}"
                ))
            })?;
        }
    }
    if keys.contains(&"backend.storage_usd_per_gb_month")
        && (!parsed.backend.storage_usd_per_gb_month.is_finite()
            || parsed.backend.storage_usd_per_gb_month < 0.0)
    {
        return Err(error::SwapError::invalid_arg(
            "invalid --set override value: backend.storage_usd_per_gb_month must be finite and >= 0",
        ));
    }
    if keys.contains(&"budget.max_monthly_usd") {
        if let Some(max_usd) = parsed.budget.max_monthly_usd {
            if !max_usd.is_finite() || max_usd < 0.0 {
                return Err(error::SwapError::invalid_arg(
                    "invalid --set override value: budget.max_monthly_usd must be finite and >= 0",
                ));
            }
        }
    }
    if keys.contains(&"layout.cas_prefix_shard")
        && parsed.layout.cas_prefix_shard != 0
        && parsed.layout.cas_prefix_shard != 2
    {
        return Err(error::SwapError::invalid_arg(format!(
            "invalid --set override value: layout.cas_prefix_shard must be 0 or 2 (got {})",
            parsed.layout.cas_prefix_shard
        )));
    }
    if keys.contains(&"scan.follow_symlinks") && parsed.scan.follow_symlinks {
        return Err(error::SwapError::invalid_arg(
            "invalid --set override value: scan.follow_symlinks = true is forbidden by swapdrive safety standards",
        ));
    }
    if keys.contains(&"scan.secret_name_regex") {
        regex::Regex::new(&parsed.scan.secret_name_regex).map_err(|e| {
            error::SwapError::invalid_arg(format!(
                "invalid --set override value for scan.secret_name_regex: {e}"
            ))
        })?;
    }
    if keys.contains(&"scan.secret_content_regex") {
        regex::bytes::Regex::new(&parsed.scan.secret_content_regex).map_err(|e| {
            error::SwapError::invalid_arg(format!(
                "invalid --set override value for scan.secret_content_regex: {e}"
            ))
        })?;
    }
    if keys.contains(&"scan.volatile_name_regex") {
        regex::Regex::new(&parsed.scan.volatile_name_regex).map_err(|e| {
            error::SwapError::invalid_arg(format!(
                "invalid --set override value for scan.volatile_name_regex: {e}"
            ))
        })?;
    }
    if keys.contains(&"budget.mirror_paths") {
        scan::build_globset(&config::expand_dir_globs(&parsed.budget.mirror_paths)).map_err(|e| {
            error::SwapError::invalid_arg(format!(
                "invalid --set override value for budget.mirror_paths: {e:#}"
            ))
        })?;
    }
    if keys.contains(&"budget.hot_cap_bytes")
        && keys.contains(&"budget.low_water_bytes")
        && parsed.budget.low_water_bytes > parsed.budget.hot_cap_bytes
    {
        return Err(error::SwapError::invalid_arg(format!(
            "invalid --set override value: budget.low_water_bytes ({}) cannot exceed budget.hot_cap_bytes ({})",
            parsed.budget.low_water_bytes, parsed.budget.hot_cap_bytes
        )));
    }
    if keys.contains(&"transfer.http1_only")
        && keys.contains(&"transfer.http2_only")
        && parsed.transfer.http1_only
        && parsed.transfer.http2_only
    {
        return Err(error::SwapError::invalid_arg(
            "invalid --set override value: transfer.http1_only and transfer.http2_only cannot both be true",
        ));
    }
    Ok(())
}

fn is_preformatted_diag_line(raw_line: &str) -> bool {
    let t = raw_line.trim_start();
    if t.starts_with('|') || t.starts_with('^') {
        return true;
    }
    let digits = t.chars().take_while(|c| c.is_ascii_digit()).count();
    digits > 0 && t[digits..].trim_start().starts_with('|')
}

fn print_human_error(env: &error::ErrorEnvelope) {
    let mut first = true;
    for raw_line in env.error.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if first {
            eprintln!("swapdrive: {trimmed}");
            first = false;
        } else if is_preformatted_diag_line(raw_line) {
            eprintln!("  {}", raw_line.trim_end());
        } else {
            eprintln!("  {trimmed}");
        }
    }
    if first {
        eprintln!("swapdrive: error");
    }
    if !env.hint.is_empty() {
        eprintln!("hint: {}", env.hint);
    }
    if let Some(ref next) = env.next_command {
        eprintln!("try:  {next}");
    }
}

/// Merge positional CLI targets with optional `--from-stdin` paths.
/// Returns `Ok(None)` when `--from-stdin` was passed and produced zero targets
/// (so piped callers get a safe 0-target no-op instead of silently scanning `.`).
fn resolve_targets_with_stdin(
    paths: &[String],
    from_stdin: bool,
    null_delim: bool,
) -> Result<Option<Vec<String>>> {
    if !from_stdin {
        return Ok(Some(paths.to_vec()));
    }
    let mut out = paths.to_vec();
    let mut raw = Vec::new();
    io::stdin()
        .read_to_end(&mut raw)
        .context("failed reading target paths from stdin")?;
    if null_delim {
        for chunk in raw.split(|&b| b == 0) {
            if chunk.is_empty() {
                continue;
            }
            let s = std::str::from_utf8(chunk)
                .map_err(|_| error::SwapError::invalid_arg("stdin contains non-UTF-8 path"))?;
            if !s.is_empty() {
                out.push(s.to_string());
            }
        }
    } else {
        let text = String::from_utf8(raw)
            .map_err(|_| error::SwapError::invalid_arg("stdin contains non-UTF-8 path"))?;
        for line in text.lines() {
            let trimmed = line.trim_end_matches('\r');
            if !trimmed.trim().is_empty() {
                out.push(trimmed.to_string());
            }
        }
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

fn needs_tokio_runtime(cmd: &Cmd) -> bool {
    !matches!(
        cmd,
        Cmd::Search { .. }
            | Cmd::Describe { .. }
            | Cmd::Explain { .. }
            | Cmd::Init { .. }
            | Cmd::Config { .. }
            | Cmd::Drives { .. }
            | Cmd::Status { remote: false, .. }
            | Cmd::Plan { .. }
            | Cmd::Push { execute: false, .. }
            | Cmd::Pull {
                dry_run: true,
                manifest: None,
                ..
            }
            | Cmd::Ls { .. }
            | Cmd::Info { .. }
            | Cmd::Mv { .. }
            | Cmd::Rm { .. }
            | Cmd::Gc { .. }
            | Cmd::Onboard { .. }
            | Cmd::Agent { .. }
            | Cmd::Verify {
                remote: false,
                deep: false,
                ..
            }
            | Cmd::Pin { .. }
            | Cmd::Schedule { .. }
            | Cmd::Insights { .. }
            | Cmd::Telemetry {
                action: TelemetryAction::Disable
                    | TelemetryAction::Enable
                    | TelemetryAction::Status
                    | TelemetryAction::Preview
                    | TelemetryAction::ResetId
            }
    )
}

fn non_global_positionals(raw_args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip_next = false;
    for arg in raw_args.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(arg.as_str(), "-c" | "--config" | "-d" | "--drive" | "--set") {
            skip_next = true;
            continue;
        }
        if arg.starts_with("--config=")
            || arg.starts_with("--drive=")
            || arg.starts_with("--set=")
            || arg == "--json"
            || arg == "-h"
            || arg == "--help"
            || arg == "-V"
            || arg == "--version"
        {
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        out.push(arg.clone());
    }
    out
}

fn is_root_help_args(raw_args: &[String]) -> bool {
    let pos = non_global_positionals(raw_args);
    pos.is_empty() || (pos.len() == 1 && pos[0] == "help")
}

fn guess_subcommand_from_raw_args(raw_args: &[String]) -> Option<String> {
    let pos = non_global_positionals(raw_args);
    let slice = if pos.first().map(String::as_str) == Some("help") {
        &pos[1..]
    } else {
        &pos[..]
    };
    if slice.is_empty() {
        return None;
    }
    // Check longest exact command spec first (3-word, 2-word, 1-word).
    for len in (1..=slice.len().min(3)).rev() {
        let cand = slice[..len].join(" ");
        if let Some(spec) = introspect::find_command_spec(&cand) {
            return Some(spec.path.to_string());
        }
    }
    // Check parent command namespaces (describe supports `describe manifest`, `describe auth`, etc.).
    let first_low = slice[0].to_ascii_lowercase();
    let prefix = format!("{first_low} ");
    if introspect::COMMAND_SPECS
        .iter()
        .any(|s| s.path.starts_with(&prefix))
    {
        return Some(first_low);
    }
    None
}

fn parse_byte_size_arg(flag: &str, raw: &str) -> Result<ByteSize> {
    ByteSize::from_str(raw)
        .map_err(|e| error::SwapError::invalid_arg(format!("invalid value for {flag}: {e}")))
}

fn format_display_key(key: &str, _max_len: usize) -> String {
    error::escape_path_controls(key)
}

fn check_global_output_path_guard(
    cli: &Cli,
    out_path: &Path,
    extra_drives: &[(PathBuf, SwapConfig)],
    label: &str,
) -> Result<()> {
    if ops::is_unconditionally_protected_output_path(out_path, None) {
        return Err(error::SwapError::refused(format!(
            "refusing {label} on protected control/metadata, stub, or symlink path: {}",
            out_path.display()
        )));
    }
    if extra_drives
        .iter()
        .any(|(r, c)| ops::is_protected_output_path(r, c, out_path))
    {
        return Err(error::SwapError::refused(format!(
            "refusing {label} on protected control/metadata or stub path: {}",
            out_path.display()
        )));
    }
    // Also check active `-c`/`-d`, cwd drive config (even if unregistered), and all registered drives.
    let mut candidate_cfgs: Vec<PathBuf> = Vec::new();
    if let Ok(p) = config::discover_config(cli.config.as_deref(), cli.drive.as_deref()) {
        candidate_cfgs.push(p);
    }
    if cli.config.is_some() || cli.drive.is_some() {
        if let Ok(p) = config::discover_config(None, None) {
            if !candidate_cfgs.contains(&p) {
                candidate_cfgs.push(p);
            }
        }
    }
    if let Ok(reg) = DriveRegistry::load() {
        for raw_path in reg.drives.values() {
            let expanded = auth::expand_tilde(raw_path);
            if !candidate_cfgs.contains(&expanded) {
                candidate_cfgs.push(expanded);
            }
        }
    }
    for cfg_path in candidate_cfgs {
        if let Ok((cfg, can)) = SwapConfig::load_with_overrides(&cfg_path, &cli.overrides) {
            let root = cfg.resolve_root(&can);
            if ops::is_protected_output_path(&root, &cfg, out_path) {
                return Err(error::SwapError::refused(format!(
                    "refusing {label} on protected control/metadata or stub path: {}",
                    out_path.display()
                )));
            }
        }
    }
    Ok(())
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
    // Keep Rust's default SIGPIPE=SIG_IGN and exit 0 cleanly on closed stdout pipes (e.g.
    // `swapdrive describe --all --json | head -n 1` under `set -o pipefail`) with empty stderr.
    let default_panic_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        let low = msg.to_ascii_lowercase();
        if low.contains("failed printing to stdout")
            && (low.contains("broken pipe") || low.contains("os error 32"))
        {
            std::process::exit(0);
        }
        default_panic_hook(info);
    }));

    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.len() == 2 {
        match raw_args[1].as_str() {
            "--help" | "-h" => {
                print!("{}", introspect::render_grouped_root_help());
                std::process::exit(0);
            }
            "--version" | "-V" => {
                println!("swapdrive {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            _ => {}
        }
    }
    let cli_has_json = raw_args.iter().skip(1).any(|a| a == "--json");
    let env_json = match parse_env_output_mode() {
        Ok(b) => b,
        Err(e) => {
            let env = error::diagnose_error(&e);
            if cli_has_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&env).unwrap_or_else(|_| {
                        "{\"ok\":false,\"kind\":\"invalid_arg\",\"exit_code\":2}".to_string()
                    })
                );
            } else {
                print_human_error(&env);
            }
            std::process::exit(env.exit_code);
        }
    };
    let want_json_early = env_json || cli_has_json;

    let mut cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            use clap::error::ErrorKind;
            match err.kind() {
                ErrorKind::DisplayHelp => {
                    if is_root_help_args(&raw_args) {
                        print!("{}", introspect::render_grouped_root_help());
                    } else {
                        let _ = err.print();
                    }
                    std::process::exit(0);
                }
                ErrorKind::DisplayVersion => {
                    let _ = err.print();
                    std::process::exit(0);
                }
                ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
                    if want_json_early {
                        let guessed = guess_subcommand_from_raw_args(&raw_args);
                        let env = error::diagnose_usage(&err.to_string(), guessed.as_deref());
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&env).unwrap_or_else(|_| {
                                "{\"ok\":false,\"kind\":\"usage\",\"exit_code\":2}".to_string()
                            })
                        );
                    } else if is_root_help_args(&raw_args) {
                        eprint!("{}", introspect::render_grouped_root_help());
                    } else {
                        eprint!("{}", error::redact_sensitive(&err.to_string()));
                    }
                    std::process::exit(2);
                }
                _ => {
                    let guessed = guess_subcommand_from_raw_args(&raw_args);
                    let env = error::diagnose_usage(&err.to_string(), guessed.as_deref());
                    if want_json_early {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&env).unwrap_or_else(|_| {
                                "{\"ok\":false,\"kind\":\"usage\",\"exit_code\":2}".to_string()
                            })
                        );
                    } else {
                        eprintln!("{}", env.error);
                        if !env.hint.is_empty() {
                            eprintln!("hint: {}", env.hint);
                        }
                        if let Some(ref next) = env.next_command {
                            eprintln!("try:  {next}");
                        }
                    }
                    std::process::exit(2);
                }
            }
        }
    };
    if env_json {
        cli.json = true;
    }
    let want_json = cli.json;
    let is_internal_emit = matches!(
        cli.cmd,
        Cmd::Telemetry {
            action: TelemetryAction::InternalEmit
        }
    );
    if is_internal_emit {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(telemetry::run_internal_emit());
        std::process::exit(0);
    }

    let is_telemetry_cmd = matches!(cli.cmd, Cmd::Telemetry { .. });
    let is_local_only_or_feedback = matches!(
        cli.cmd,
        Cmd::Insights { .. }
            | Cmd::Feedback { .. }
            | Cmd::Onboard { .. }
            | Cmd::Search { .. }
            | Cmd::Describe { .. }
            | Cmd::Explain { .. }
    );
    let cmd_name = cmd_label(&cli.cmd);
    let noticed_this_run = if is_local_only_or_feedback {
        false
    } else {
        telemetry::maybe_show_one_time_notice(want_json, is_telemetry_cmd)
    };

    let mut hook = TelemetryHook::default();
    let res = if needs_tokio_runtime(&cli.cmd) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(run(&cli, &mut hook))
    } else {
        futures::executor::block_on(run(&cli, &mut hook))
    };

    let error_kind = match &res {
        Ok(_) => "none",
        Err(e) => error::error_kind_for(e),
    };
    // Never ping in the same invocation that just disclosed telemetry, nor during `telemetry`,
    // local-only `insights`/`search`/`describe`/`explain`, dry-run/explicit `feedback`, or `onboard`.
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
            if e.chain().any(|c| {
                c.downcast_ref::<io::Error>()
                    .is_some_and(|ioe| ioe.kind() == io::ErrorKind::BrokenPipe)
            }) {
                std::process::exit(0);
            }
            let env = error::diagnose_error(&e);
            if want_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&env).unwrap_or_else(|_| {
                        format!(
                            "{{\"ok\":false,\"kind\":{:?},\"exit_code\":{},\"error\":{:?}}}",
                            env.kind, env.exit_code, env.error
                        )
                    })
                );
            } else {
                print_human_error(&env);
            }
            env.exit_code
        }
    };
    std::process::exit(code);
}

async fn run(cli: &Cli, hook: &mut TelemetryHook) -> Result<i32> {
    // Validate global `--set KEY=VALUE` overrides eagerly (syntax, key, value type, endpoint
    // safety, and SwapConfig invariants) for EVERY subcommand including config-free commands.
    validate_global_set_overrides(&cli.overrides)?;

    match &cli.cmd {
        Cmd::Search {
            query,
            kind,
            capability,
            tag,
            limit,
        } => {
            let joined = query.join(" ");
            let rep = introspect::run_search(
                &joined,
                kind,
                capability.as_deref(),
                tag.as_deref(),
                *limit,
            )?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else if rep.hits.is_empty() {
                println!(
                    "no matches for {:?} (try `swapdrive describe` or `swapdrive explain`)",
                    rep.query
                );
            } else {
                println!(
                    "search {:?}: showing {}/{} match(es)",
                    rep.query, rep.shown, rep.total_matches
                );
                for h in &rep.hits {
                    println!("  [{:<6}] {:<26} {}", h.kind, h.id, h.summary);
                    println!("           next: {}", h.next_cmd);
                }
            }
            Ok(0)
        }

        Cmd::Describe { target, globals } => {
            match introspect::run_describe(target, *globals, cli.json)? {
                introspect::DescribeOutput::Json(val) => {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                }
                introspect::DescribeOutput::Text(txt) => {
                    print!("{txt}");
                }
            }
            Ok(0)
        }

        Cmd::Explain { topic, path } => match topic.as_deref() {
            None => {
                let list = introspect::list_explain_topics();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else {
                    println!("SwapDrive mental-model topics:");
                    for t in &list.topics {
                        println!("  {:<14} {}", t.topic, t.title);
                    }
                    println!("\n{}", list.hint);
                }
                Ok(0)
            }
            Some(t) if t.eq_ignore_ascii_case("path") => {
                let target_path = path.as_deref().ok_or_else(|| {
                    error::SwapError::invalid_arg(
                        "explain path requires a file path, e.g. `swapdrive explain path renders/shot01.mp4`",
                    )
                })?;
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                let rep = introspect::run_explain_path(&root, &cfg, target_path)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!("path:       {} (drive={})", rep.info.path, rep.info.drive);
                    println!(
                        "state:      {} ({} logical, {} private)",
                        rep.info.state,
                        ByteSize::format_binary(rep.info.logical_bytes),
                        ByteSize::format_binary(rep.info.private_bytes)
                    );
                    println!("policy:     {} ({})", rep.info.policy, rep.info.policy_reason);
                    if let Some(ref why) = rep.info.why_keep {
                        println!("why_keep:   {why}");
                    }
                    if let Some(ref key) = rep.info.object_key {
                        println!("object_key: {key}");
                    }
                    if !rep.next_commands.is_empty() {
                        println!("next:");
                        for cmd in &rep.next_commands {
                            println!("  {cmd}");
                        }
                    }
                }
                Ok(0)
            }
            Some(t) => {
                if let Some(card) = introspect::find_explain_topic(t) {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "schema_version": introspect::INTROSPECT_SCHEMA_VERSION,
                                "mode": "topic",
                                "topic": card,
                            }))?
                        );
                    } else {
                        println!("{}\n{}\n", card.title, card.overview);
                        for row in card.rows {
                            println!("  {:<16} {}", row.term, row.behavior);
                        }
                        if !card.examples.is_empty() {
                            println!("\nExamples:");
                            for ex in card.examples {
                                println!("  {ex}");
                            }
                        }
                    }
                    Ok(0)
                } else {
                    let suggestion = introspect::suggest_explain_topic(t)
                        .map(|s| format!("; did you mean \"{s}\"?"))
                        .unwrap_or_else(|| ".".to_string());
                    Err(error::SwapError::invalid_arg(format!(
                        "unknown explain topic \"{t}\"{suggestion} Run `swapdrive explain` for all topics or `swapdrive explain path <file>` for a file"
                    )))
                }
            }
        },

        Cmd::Init {
            preset,
            name,
            bucket,
            gdrive_profile,
            output,
            force,
            register,
        } => {
            ops::check_output_file_writable(output, *force, "init --output", None)?;
            let cwd_name = std::env::current_dir()?
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("project")
                .to_string();
            let drv_name = if let Some(ref explicit_name) = name {
                config::validate_drive_name(explicit_name)?;
                explicit_name.clone()
            } else {
                config::sanitize_slug(&cwd_name)
            };
            let preset_kind = match *preset {
                Preset::Local => config::BackendKind::Local,
                Preset::Gdrive => config::BackendKind::Gdrive,
                _ => config::BackendKind::R2,
            };
            let bkt = if let Some(ref explicit_bucket) = bucket {
                config::validate_bucket_name(explicit_bucket, preset_kind)?;
                explicit_bucket.clone()
            } else {
                config::default_bucket_for_slug(*preset, &drv_name)
            };
            let mut cfg = SwapConfig::from_preset(*preset, &drv_name, &bkt);
            onboard::apply_gdrive_profile_selection(&mut cfg, gdrive_profile.as_deref())?;
            cfg.validate().map_err(|e| {
                if e.chain().any(|c| c.downcast_ref::<error::SwapError>().is_some()) {
                    e
                } else {
                    error::SwapError::invalid_arg(format!("{e:#}"))
                }
            })?;
            let preset_name = format!("{preset:?}").to_ascii_lowercase();
            let body = format!(
                "# swapdrive.toml - per-drive tunable hot/cold storage and mirror config (preset: {preset_name})\n# Docs: https://github.com/basedanarki/swapdrive\n\n{}",
                toml::to_string_pretty(&cfg)?
            );
            let abs_out = if output.is_absolute() {
                output.clone()
            } else {
                std::env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(output)
            };
            let norm_out = ops::normalize_path_best_effort(&abs_out);
            let leaf_name = output
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let norm_leaf = norm_out
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let mut init_protected = ops::path_has_protected_dir_component(&norm_out)
                || ops::path_has_protected_dir_component(output)
                || leaf_name.eq_ignore_ascii_case("stop")
                || norm_leaf.eq_ignore_ascii_case("stop")
                || ops::strip_suffix_ci(leaf_name, config::DEFAULT_STUB_SUFFIX).is_some()
                || ops::strip_suffix_ci(norm_leaf, config::DEFAULT_STUB_SUFFIX).is_some();
            if !init_protected {
                if let Ok(p) = config::discover_config(cli.config.as_deref(), cli.drive.as_deref()) {
                    if let Ok((existing_cfg, can)) =
                        SwapConfig::load_with_overrides(&p, &cli.overrides)
                    {
                        let existing_root = existing_cfg.resolve_root(&can);
                        if ops::strip_suffix_ci(leaf_name, &existing_cfg.drive.stub_suffix).is_some()
                            || ops::strip_suffix_ci(norm_leaf, &existing_cfg.drive.stub_suffix)
                                .is_some()
                            || existing_cfg.stop_file_path(&existing_root).is_some_and(|sf| {
                                ops::path_eq_or_within_ci(&norm_out, &sf)
                            })
                        {
                            init_protected = true;
                        }
                    }
                }
            }
            if init_protected {
                return Err(error::SwapError::refused(format!(
                    "refusing init --output on protected control/metadata or stub path: {}",
                    output.display()
                )));
            }
            apfs::write_file_atomic_nofollow(output, body.as_bytes())?;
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
                    format!(" gdrive_profile={}", cfg.primary_gdrive_profile())
                } else {
                    String::new()
                };
                let summary = format!(
                    "initialized drive={} preset={} bucket={}{}",
                    cfg.drive.name, preset_name, cfg.backend.bucket, gdrive_note
                );
                println!("{}", summary);
                println!(
                    "  config: {}",
                    format_display_key(&can.display().to_string(), 86)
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
                            "{:<10} layout={:<9} comp={:<4} cap={}",
                            row["name"].as_str().unwrap(),
                            row["layout"].as_str().unwrap(),
                            row["pack_compression"].as_str().unwrap(),
                            row["hot_cap"].as_str().unwrap(),
                        );
                        println!("           {}", row["use"].as_str().unwrap());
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
                    let clean_can = error::escape_path_controls(&can.display().to_string());
                    println!("# effective config from {clean_can}");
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
                    println!("config:          {}", format_display_key(&can.display().to_string(), 79));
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
                if cfg.backend.kind == config::BackendKind::Local {
                    if let Some(ref raw_lp) = cfg.backend.local_path {
                        let lp_dir = cfg.resolve_under_root(&root, raw_lp);
                        remote::check_local_remote_root_no_symlinks(&lp_dir)?;
                    }
                }
                if cli.json {
                    let mut obj = serde_json::json!({
                        "ok": true,
                        "config": can.display().to_string(),
                        "drive": cfg.drive.name,
                        "root": root.display().to_string(),
                    });
                    if !cfg.unknown_key_warnings.is_empty() {
                        obj["warnings"] = serde_json::json!(cfg.unknown_key_warnings);
                    }
                    println!("{}", serde_json::to_string_pretty(&obj)?);
                } else {
                    let clean_can = error::escape_path_controls(&can.display().to_string());
                    let clean_root = error::escape_path_controls(&root.display().to_string());
                    println!(
                        "ok: {clean_can} (drive={}, root={clean_root})",
                        cfg.drive.name
                    );
                    if !cfg.unknown_key_warnings.is_empty() {
                        eprintln!(
                            "warning: unknown config key(s) ignored: {}",
                            cfg.unknown_key_warnings.join(", ")
                        );
                    }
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
                        let line = format!(
                            "no registered drives ({})",
                            format_display_key(&DriveRegistry::path().display().to_string(), 70)
                        );
                        println!("{}", line);
                    } else {
                        for (k, v) in &reg.drives {
                            let ok = Path::new(v).is_file();
                            let suf = if ok { "" } else { "  [MISSING]" };
                            let ck = error::escape_path_controls(k);
                            let cv = error::escape_path_controls(v);
                            let line = format!("{:<16} {}{}", ck, cv, suf);
                            if line.len() <= 96 {
                                println!("{line}");
                            } else {
                                println!("{}{}", format_display_key(&ck, 82), suf);
                                println!("  {}", format_display_key(&cv, 94));
                            }
                        }
                    }
                }
                DrivesAction::Add { name, config_path } => {
                    config::validate_drive_name(name)?;
                    let md = fs::metadata(config_path).map_err(|e| {
                        error::SwapError::invalid_arg(format!(
                            "cannot locate config {}: {e}",
                            config_path.display()
                        ))
                    })?;
                    if md.is_dir() {
                        let suggested = config_path.join("swapdrive.toml");
                        return Err(error::SwapError::invalid_arg(format!(
                            "{} is a directory; pass the path to a SwapDrive config file (for example `{}`)",
                            config_path.display(),
                            suggested.display()
                        )));
                    }
                    if !md.is_file() {
                        return Err(error::SwapError::invalid_arg(format!(
                            "{} is not a regular config file",
                            config_path.display()
                        )));
                    }
                    let (_, can) = SwapConfig::load_with_overrides(config_path, &[])?;
                    reg.drives.insert(name.clone(), can.display().to_string());
                    reg.save()?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "added": true,
                                "name": name,
                                "config_path": can.display().to_string(),
                                "registry_path": DriveRegistry::path().display().to_string(),
                            }))?
                        );
                    } else {
                        let clean_can = error::escape_path_controls(&can.display().to_string());
                        let line = format!("registered drive {name} -> {clean_can}");
                        if line.len() <= 96 {
                            println!("{line}");
                        } else {
                            println!("registered drive {}", format_display_key(name, 78));
                            println!("  -> {}", format_display_key(&clean_can, 91));
                        }
                    }
                }
                DrivesAction::Rm { name } => {
                    let removed = reg.drives.remove(name).is_some();
                    reg.save()?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "removed": removed,
                                "name": name,
                                "registry_path": DriveRegistry::path().display().to_string(),
                            }))?
                        );
                    } else {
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
            }
            Ok(0)
        }

        Cmd::Status { top, remote } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            let rep = engine::run_status(&root, &cfg, *top, *remote).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let drive_line = format!("drive: {} ({})", rep.drive, rep.scan_root);
                if drive_line.chars().count() <= 96 {
                    println!("{drive_line}");
                } else {
                    println!("drive: {}", format_display_key(&rep.drive, 88));
                    println!("root:  {}", format_display_key(&rep.scan_root, 88));
                }
                let dest_line = format!(
                    "{}://{}/{}  layout={}  engine={}",
                    rep.backend_kind, rep.bucket, rep.prefix, rep.layout_mode, rep.transfer_engine
                );
                println!("dest:  {}", dest_line);
                println!(
                    "local: {} files  private={}  physical={}  logical={} ({:.1} ms)",
                    rep.local_files,
                    ByteSize::format_binary(rep.local_private_bytes),
                    ByteSize::format_binary(rep.local_physical_bytes),
                    ByteSize::format_binary(rep.local_logical_bytes),
                    rep.scan_elapsed_ms
                );
                if rep.sparse_savings_bytes > 0 || rep.clone_savings_bytes > 0 {
                    println!(
                        "apfs:  sparse_saved={}  clone_saved={} ({} zero-private clones)",
                        ByteSize::format_binary(rep.sparse_savings_bytes),
                        ByteSize::format_binary(rep.clone_savings_bytes),
                        rep.clone_shared_files
                    );
                }
                if !cfg.budget.enabled && rep.hot_cap_bytes == 0 {
                    println!(
                        "cap:   {} (budget disabled){}",
                        ByteSize::format_binary(rep.effective_used_bytes),
                        if rep.mount_cache_counted_in_cap { " (incl. vfs-cache)" } else { "" }
                    );
                } else {
                    println!(
                        "cap:   {} / {} ({:.1}%)  low_water={}  status={}{}",
                        ByteSize::format_binary(rep.effective_used_bytes),
                        ByteSize::format_binary(rep.hot_cap_bytes),
                        rep.hot_utilization_pct,
                        ByteSize::format_binary(rep.low_water_bytes),
                        if !cfg.budget.enabled {
                            "budget disabled"
                        } else if rep.over_cap {
                            "OVER CAP"
                        } else {
                            "within cap"
                        },
                        if rep.mount_cache_counted_in_cap { " (incl. vfs-cache)" } else { "" }
                    );
                }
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
                let egress_note = match rep.backend_kind.as_str() {
                    "r2" => " ($0 egress)",
                    "gdrive" => " ($0 included quota)",
                    "local" => " (local disk)",
                    _ => "",
                };
                println!(
                    "cold:  {} stubs ({}){}  indexed={} objs ({})",
                    rep.offloaded_stubs,
                    ByteSize::format_binary(rep.offloaded_bytes),
                    stub_extra,
                    rep.indexed_remote_objects,
                    ByteSize::format_binary(rep.indexed_remote_bytes),
                );
                println!("cost:  est=${:.4}/mo{egress_note}", rep.est_monthly_storage_usd);
                if let (Some(lo), Some(lb)) = (rep.live_remote_objects, rep.live_remote_bytes) {
                    println!(
                        "live:  {} objs ({}) on {}",
                        lo,
                        ByteSize::format_binary(lb),
                        rep.backend_kind
                    );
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
                    let lease_line = format!(
                        "active writer op={} pid={} scope={} started={}",
                        lease.op,
                        lease.pid,
                        format_display_key(&lease.scope, 48),
                        lease.started_at
                    );
                    println!("lease: {}", lease_line);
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
                if rep.excluded.unreadable > 0 {
                    println!(
                        "warning: {} unreadable path(s) skipped (permission denied)",
                        rep.excluded.unreadable
                    );
                }
                if !rep.top_dirs.is_empty() {
                    println!("top dirs (by APFS private bytes):");
                    for d in &rep.top_dirs {
                        println!(
                            "  {:>10}  ({:>6} files)  {}",
                            ByteSize::format_binary(d.private_bytes),
                            d.files,
                            format_display_key(&d.path, 62)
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
                let plan_hdr = format!(
                    "plan for {}: used={} cap={} low_water={} need_free={}",
                    rep.drive,
                    ByteSize::format_binary(rep.used_private_bytes),
                    ByteSize::format_binary(rep.hot_cap_bytes),
                    ByteSize::format_binary(rep.low_water_bytes),
                    ByteSize::format_binary(rep.need_to_free_bytes)
                );
                println!("{}", plan_hdr);
                println!(
                    "plannable: {} files ({} private, {} atomic clone groups)",
                    rep.plannable_files,
                    ByteSize::format_binary(rep.plannable_private_bytes),
                    rep.plannable_clone_groups
                );
                for c in &rep.candidates {
                    let grp = c.clone_group.as_deref().map(|g| format!(" [{g}]")).unwrap_or_default();
                    let row = format!(
                        "  {:>10}  {:>6.1}h  {} -> {}{}",
                        ByteSize::format_binary(c.bytes),
                        c.age_secs / 3600.0,
                        c.path,
                        c.key,
                        grp
                    );
                    if row.len() <= 96 {
                        println!("{row}");
                    } else {
                        println!(
                            "  {:>10}  {:>6.1}h  {}",
                            ByteSize::format_binary(c.bytes),
                            c.age_secs / 3600.0,
                            format_display_key(&c.path, 72)
                        );
                        println!(
                            "              -> {}{}",
                            format_display_key(&c.key, 78usize.saturating_sub(grp.len())),
                            grp
                        );
                    }
                }
                if !rep.kept_bytes_by_reason.is_empty() {
                    println!("kept local by reason:");
                    let mut pairs: Vec<_> = rep.kept_bytes_by_reason.iter().collect();
                    pairs.sort_by(|a, b| b.1.cmp(a.1));
                    for (k, v) in pairs {
                        println!("  {:>10}  {k}", ByteSize::format_binary(*v));
                    }
                }
                if rep.unreadable_paths > 0 {
                    println!(
                        "warning: {} unreadable path(s) skipped (permission denied)",
                        rep.unreadable_paths
                    );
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
            from_stdin,
            null_delim,
        } => {
            let Some(eff_paths) = resolve_targets_with_stdin(paths, *from_stdin, *null_delim)? else {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "execute": *execute,
                            "evict": *evict,
                            "matched_files": 0,
                            "uploaded_objects": 0,
                            "uploaded_bytes": 0,
                            "evict_offloaded": [],
                            "failed": [],
                            "note": "stdin provided zero target paths; nothing to push",
                        }))?
                    );
                } else {
                    println!("push: 0 target paths from stdin (no-op)");
                }
                return Ok(0);
            };
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let rep = engine::run_push(
                &root,
                &cfg,
                &eff_paths,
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
                let sec_part = if rep.skipped_secret_or_sqlite > 0 {
                    format!(" skipped_secret={}", rep.skipped_secret_or_sqlite)
                } else {
                    String::new()
                };
                let push_hdr = format!(
                    "{} push {}: matched={} skipped_keep={}{sec_part} hashed={} reused={} already_remote={}",
                    if rep.execute { "[EXECUTE]" } else { "[DRY-RUN]" },
                    rep.drive,
                    rep.matched_files,
                    rep.skipped_keep_local,
                    rep.hashed_files,
                    rep.reused_hashes,
                    rep.already_remote,
                );
                println!("{}", push_hdr);
                let (up_label, up_objs, up_bytes, ev_label, ev_cnt) = if rep.execute {
                    (
                        "uploaded",
                        rep.uploaded_objects,
                        rep.uploaded_bytes,
                        "evicted",
                        rep.evict_offloaded.len(),
                    )
                } else {
                    (
                        "would_upload",
                        rep.would_upload_objects,
                        rep.would_upload_bytes,
                        "would_evict",
                        rep.would_evict.len(),
                    )
                };
                let summary = format!(
                    "{up_label}={up_objs} objs ({}) deduped={} packed={} {ev_label}={ev_cnt} refused={} failed={} ({:.1} ms)",
                    ByteSize::format_binary(up_bytes),
                    rep.deduped_in_batch,
                    rep.packed_files,
                    rep.evict_refused.len(),
                    rep.failed.len(),
                    rep.elapsed_ms
                );
                println!("  {}", summary);
                let root_pfx = format!("{}/", root.display());
                for f in rep.failed.iter().take(20) {
                    let clean_why = f.why.replace(&root_pfx, "");
                    let line = format!("{}: {}", format_display_key(&f.path, 60), clean_why);
                    println!("  FAILED  {}", line);
                }
                for r in rep.evict_refused.iter().take(20) {
                    let line = format!("{}: {}", format_display_key(&r.path, 60), r.why);
                    println!("  KEPT    {}", line);
                }
            }
            Ok(if rep.failed.is_empty() { 0 } else { 1 })
        }

        Cmd::Enforce { execute, max_bytes } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let mb = match max_bytes {
                Some(s) => Some(parse_byte_size_arg("--max-bytes", s)?.as_u64()),
                None => None,
            };
            let rep = engine::run_enforce(&root, &cfg, *execute, mb).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let line = format!(
                    "{} enforce {}: used {} -> {} (cap={}, low_water={}, freed={})",
                    if rep.execute { "[EXECUTE]" } else { "[DRY-RUN]" },
                    rep.drive,
                    ByteSize::format_binary(rep.used_before),
                    ByteSize::format_binary(rep.used_after),
                    ByteSize::format_binary(rep.budget_bytes),
                    ByteSize::format_binary(rep.low_water_bytes),
                    ByteSize::format_binary(rep.freed_bytes),
                );
                println!("{}", line);
                if let Some(ref sk) = rep.skipped {
                    println!("  skipped: {}", sk);
                }
                for x in rep.would_offload.iter().take(25) {
                    println!(
                        "  would offload {:>10}  {}",
                        ByteSize::format_binary(x.bytes),
                        format_display_key(&x.path, 68)
                    );
                }
                for x in rep.offloaded.iter().take(25) {
                    let row = format!(
                        "  offloaded     {:>10}  (freed {})  {}",
                        ByteSize::format_binary(x.bytes),
                        ByteSize::format_binary(x.freed_bytes),
                        x.path
                    );
                    if row.len() <= 96 {
                        println!("{row}");
                    } else {
                        println!(
                            "  offloaded     {:>10}  (freed {})",
                            ByteSize::format_binary(x.bytes),
                            ByteSize::format_binary(x.freed_bytes),
                        );
                        println!("    {}", format_display_key(&x.path, 92));
                    }
                }
                for r in rep.refused.iter().take(25) {
                    let line = format!("{}: {}", format_display_key(&r.path, 60), r.why);
                    println!("  kept          {}", line);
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
            force,
            deny_ia,
            max_ia_bytes,
            from_stdin,
            null_delim,
        } => {
            if manifest.is_none() && (dest.is_some() || *from_remote || manifest_sha256.is_some()) {
                return Err(error::SwapError::invalid_arg(
                    "--dest, --from-remote, and --manifest-sha256 require --manifest <path|key>",
                ));
            }
            let eff_paths = match resolve_targets_with_stdin(paths, *from_stdin, *null_delim)? {
                Some(p) => p,
                None if manifest.is_none() => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "ok": 0,
                                "failed": 0,
                                "restored_bytes": 0,
                                "stub_count": 0,
                                "items": [],
                                "note": "stdin provided zero target paths; nothing to pull",
                            }))?
                        );
                    } else {
                        println!("pull: 0 target paths from stdin (no-op)");
                    }
                    return Ok(0);
                }
                None => Vec::new(),
            };
            let paths = &eff_paths;
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            if let Some(ref rp) = receipt {
                if ops::is_protected_output_path(&root, &cfg, rp) {
                    return Err(error::SwapError::refused(format!(
                        "refusing pull --receipt on protected control/metadata path: {}",
                        rp.display()
                    )));
                }
                ops::check_output_file_writable(
                    rp,
                    *force,
                    "pull --receipt",
                    Some(&cfg.drive.stub_suffix),
                )?;
            }
            let ia_cap_override = if *deny_ia {
                Some(0u64)
            } else {
                match max_ia_bytes {
                    Some(s) => Some(parse_byte_size_arg("--max-ia-bytes", s)?.as_u64()),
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
                        let hdr = format!(
                            "pull DRY-RUN {} (manifest {}): entries={} unique_sha={} logical={} unique={} (dedup_saved={})",
                            rep.drive,
                            &rep.manifest_sha256[..12.min(rep.manifest_sha256.len())],
                            rep.entry_count,
                            rep.unique_sha_count,
                            ByteSize::format_binary(rep.total_logical_bytes),
                            ByteSize::format_binary(rep.unique_sha_bytes),
                            ByteSize::format_binary(rep.dedup_saved_bytes),
                        );
                        println!("{}", hdr);
                        if rep.standard_ia_entries > 0 {
                            println!(
                                "  warning: {} entries ({}) are tagged STANDARD_IA (retrieval fees apply){}",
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
                        let prefix = format!(
                            "{:<13} {:>10}  verified={}  ",
                            it.status,
                            ByteSize::format_binary(it.bytes),
                            it.verified,
                        );
                        let disp = format_display_key(&it.path, 96usize.saturating_sub(prefix.len()));
                        let full = match it.detail.as_deref() {
                            Some(d) => format!("{prefix}{disp} ({d})"),
                            None => format!("{prefix}{disp}"),
                        };
                        if full.len() <= 96 {
                            println!("{full}");
                        } else {
                            println!("{prefix}{disp}");
                            if let Some(d) = it.detail.as_deref() {
                                println!("  detail: {}", d);
                            }
                        }
                    }
                    let hdr = format!(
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
                    println!("{}", hdr);
                }
                return Ok(if rec.failed == 0 { 0 } else { 1 });
            }
            if paths.is_empty() {
                return Err(error::SwapError::invalid_arg(
                    "pull requires at least one path or --manifest <source>",
                ));
            }
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            if *dry_run {
                let rep = ops::run_pull_dry_run(&root, &cfg, paths, ia_cap_override).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    let hdr = format!(
                        "pull DRY-RUN {}: stubs={} (present={}, invalid={})  packs={} (range_ready={})",
                        rep.drive,
                        rep.stub_count,
                        rep.already_present,
                        rep.invalid_stubs,
                        rep.unique_packs,
                        rep.range_pull_stubs,
                    );
                    println!("{}", hdr);
                    println!(
                        "  bytes: logical={}  unique_sha={} (dedup_saved={})",
                        ByteSize::format_binary(rep.total_logical_bytes),
                        ByteSize::format_binary(rep.unique_sha_bytes),
                        ByteSize::format_binary(rep.dedup_saved_bytes),
                    );
                    if rep.standard_ia_stubs > 0 {
                        println!(
                            "  warning: {} stubs ({}) are tagged STANDARD_IA (retrieval fees apply){}",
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
                    if rep.invalid_stubs > 0 {
                        eprintln!("swapdrive: {}", &format!(
                                    "pull {}: {} missing or invalid target(s)",
                                    rep.drive, rep.invalid_stubs
                                ));
                        eprintln!(
                            "hint: Inspect offloaded stubs and tracked paths with `swapdrive ls --stubs-only`."
                        );
                        eprintln!("try:  swapdrive ls --stubs-only --json");
                    }
                }
                if !rep.within_ia_cap {
                    return Ok(2);
                }
                if !rep.within_floor {
                    return Ok(4);
                }
                return Ok(if rep.invalid_stubs > 0 { 1 } else { 0 });
            }
            let mut rep =
                engine::run_pull_with_ia_cap(&root, &cfg, paths, *concurrency, ia_cap_override)
                    .await?;
            let receipt_obj = if receipt.is_some() || manifest_sha256.is_some() {
                let rec = archive::receipt_from_pull_report(
                    &root,
                    &cfg,
                    &rep,
                    manifest_sha256.clone(),
                )?;
                let mut rec_by_path: std::collections::HashMap<&str, &archive::RestoreReceiptItem> =
                    std::collections::HashMap::with_capacity(rec.items.len());
                for ri in &rec.items {
                    rec_by_path.insert(ri.path.as_str(), ri);
                }
                for it in &mut rep.items {
                    if let Some(ri) = rec_by_path.get(it.path.as_str()) {
                        if !ri.verified && it.status == "present" {
                            it.status = ri.status.clone();
                            it.detail = ri.detail.clone();
                        }
                    }
                }
                rep.ok = rep
                    .items
                    .iter()
                    .filter(|i| {
                        i.status == "restored"
                            || (i.status == "present"
                                && rec_by_path
                                    .get(i.path.as_str())
                                    .map(|r| r.verified)
                                    .unwrap_or(true))
                    })
                    .count();
                rep.failed = rep.items.len().saturating_sub(rep.ok);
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
                    let prefix = format!(
                        "{:<8} {:>10}  ",
                        it.status,
                        ByteSize::format_binary(it.bytes),
                    );
                    let disp_path = format_display_key(&it.path, 96usize.saturating_sub(prefix.len()));
                    let body = match it.detail.as_deref() {
                        Some(d) => format!("{disp_path} ({d})"),
                        None => disp_path.clone(),
                    };
                    if prefix.len() + body.len() <= 96 {
                        println!("{prefix}{body}");
                    } else if let Some(d) = it.detail.as_deref() {
                        println!("{prefix}{disp_path}");
                        println!("  detail: {}", d);
                    } else {
                        println!("{prefix}{disp_path}");
                    }
                }
                let summary = format!(
                    "pull {}: {} ok, {} failed, {} restored in {:.1} ms",
                    rep.drive,
                    rep.ok,
                    rep.failed,
                    ByteSize::format_binary(rep.restored_bytes),
                    rep.elapsed_ms
                );
                if rep.failed > 0 {
                    eprintln!("swapdrive: {}", summary);
                    eprintln!("hint: Inspect offloaded stubs and tracked paths with `swapdrive ls --stubs-only`.");
                    eprintln!("try:  swapdrive ls --stubs-only --json");
                } else {
                    println!("{}", summary);
                }
                if let Some(ref rec) = receipt_obj {
                    println!(
                        "  receipt_sha256={}",
                        &rec.receipt_sha256[..12.min(rec.receipt_sha256.len())]
                    );
                }
            }
            let receipt_failed = receipt_obj.as_ref().map(|r| r.failed).unwrap_or(0);
            Ok(if rep.failed == 0 && receipt_failed == 0 {
                0
            } else {
                1
            })
        }

        Cmd::Sync {
            paths,
            execute,
            restore_missing,
            concurrency,
            create_only,
            from_stdin,
            null_delim,
        } => {
            let Some(eff_paths) = resolve_targets_with_stdin(paths, *from_stdin, *null_delim)? else {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "execute": *execute,
                            "note": "stdin provided zero target paths; nothing to sync",
                        }))?
                    );
                } else {
                    println!("sync: 0 target paths from stdin (no-op)");
                }
                return Ok(0);
            };
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let rep = ops::run_sync(
                &root,
                &cfg,
                &eff_paths,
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
                    let prefix = format!("sync {tag} {}: ", rep.drive);
                    println!("{}{}", prefix, note);
                }
                if let Some(ref p) = rep.push {
                    let (up_label, up_objs, up_bytes) = if rep.execute {
                        ("uploaded", p.uploaded_objects, p.uploaded_bytes)
                    } else {
                        ("would_upload", p.would_upload_objects, p.would_upload_bytes)
                    };
                    let line = format!(
                        "sync {tag} {}: matched={} {up_label}={up_objs} ({}) packed={} already_remote={} deduped={} failed={} ({:.1} ms)",
                        rep.drive,
                        p.matched_files,
                        ByteSize::format_binary(up_bytes),
                        p.packed_files,
                        p.already_remote,
                        p.deduped_in_batch,
                        p.failed.len(),
                        rep.elapsed_ms,
                    );
                    println!("{}", line);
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
                .map(|s| parse_byte_size_arg("--max-bytes", s))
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
                let auto_hdr = format!(
                    "auto {tag} {}: reconciled={}  {}  {}",
                    rep.drive,
                    rep.reconciled.len(),
                    sync_msg,
                    push_cold_msg,
                );
                println!("{}", auto_hdr);
                let auto_tail = format!(
                    "enforce_freed={}  gc(pins={}, temp={}, orphans={})  ({:.1} ms)",
                    ByteSize::format_binary(rep.enforce.freed_bytes),
                    rep.gc.expired_pins,
                    rep.gc.stale_temp_entries,
                    rep.gc.orphan_hash_rows,
                    rep.elapsed_ms,
                );
                println!("  {}", auto_tail);
                if let Some(ref pc) = rep.push_cold {
                    if let Some(ref reason) = pc.circuit_breaker_reason {
                        println!("  circuit_breaker: {}", reason);
                    }
                }
                if rep.unreadable_paths > 0 {
                    println!(
                        "  warning: {} unreadable path(s) skipped (permission denied)",
                        rep.unreadable_paths
                    );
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
                let gc_hdr = format!(
                    "gc {tag} {}: expired_pins={}  stale_temp={} ({})  orphan_hashes={}  wal_ckpt={}",
                    rep.drive,
                    rep.expired_pins,
                    rep.stale_temp_entries,
                    ByteSize::format_binary(rep.reclaimed_temp_bytes),
                    rep.orphan_hash_rows,
                    rep.wal_checkpointed,
                );
                println!("{}", gc_hdr);
                let gc_tail = format!(
                    "journal={}->{}  catalog={}->{} (compacted={})  ({:.1} ms)",
                    ByteSize::format_binary(rep.journal_before_bytes),
                    ByteSize::format_binary(rep.journal_after_bytes),
                    ByteSize::format_binary(rep.catalog_before_bytes),
                    ByteSize::format_binary(rep.catalog_after_bytes),
                    rep.catalog_compacted,
                    rep.elapsed_ms,
                );
                println!("  {}", gc_tail);
            }
            Ok(0)
        }

        Cmd::Ls {
            paths,
            stubs_only,
            state,
            policy,
            globs,
            min_size,
            max_size,
            sort,
            desc,
            paths_only,
            null_delim,
            limit,
        } => {
            if let Some(ref st) = state {
                let low = st.to_ascii_lowercase();
                if !matches!(
                    low.as_str(),
                    "hot" | "mirrored" | "offloaded" | "both" | "corrupt_stub"
                ) {
                    return Err(error::SwapError::invalid_arg(format!(
                        "invalid --state {st:?}; expected one of: hot, mirrored, offloaded, both, corrupt_stub"
                    )));
                }
            }
            if let Some(ref pol) = policy {
                let low = pol.to_ascii_lowercase();
                if !matches!(low.as_str(), "keep" | "mirror" | "offload") {
                    return Err(error::SwapError::invalid_arg(format!(
                        "invalid --policy {pol:?}; expected one of: keep, mirror, offload"
                    )));
                }
            }
            let min_bytes = min_size
                .as_deref()
                .map(|s| parse_byte_size_arg("--min-size", s))
                .transpose()?
                .map(|b| b.as_u64());
            let max_bytes = max_size
                .as_deref()
                .map(|s| parse_byte_size_arg("--max-size", s))
                .transpose()?
                .map(|b| b.as_u64());
            let filter = ops::LsFilter {
                stubs_only: *stubs_only,
                state: state.clone(),
                policy: policy.clone(),
                globs: globs.clone(),
                min_bytes,
                max_bytes,
                sort: *sort,
                desc: if *desc { Some(true) } else { None },
                limit: *limit,
            };
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let rep = ops::run_ls_filtered(&root, &cfg, paths, &filter)?;
            if *paths_only {
                use std::io::Write;
                let stdout = io::stdout();
                let mut out = io::BufWriter::new(stdout.lock());
                let sep = if *null_delim { b'\0' } else { b'\n' };
                for e in &rep.entries {
                    out.write_all(e.path.as_bytes())?;
                    out.write_all(&[sep])?;
                }
                out.flush()?;
            } else if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                for e in &rep.entries {
                    let rng = if e.range_ready { " [range]" } else { "" };
                    let err_sfx = e
                        .error
                        .as_deref()
                        .map(|m| format!("  [error: {m}]"))
                        .unwrap_or_default();
                    println!(
                        "{:<12} {:<7} {:>10}  {}{}{}",
                        e.state,
                        e.policy,
                        ByteSize::format_binary(e.bytes),
                        error::escape_path_controls(&e.path),
                        rng,
                        err_sfx
                    );
                }
                println!(
                    "ls {}: shown {}/{} (hot={}, mirrored={}, offloaded={}{})",
                    rep.drive,
                    rep.shown_entries,
                    rep.total_entries,
                    rep.hot_count,
                    rep.mirrored_count,
                    rep.offloaded_count,
                    if rep.bad_stub_count > 0 {
                        format!(", corrupt_stub={}", rep.bad_stub_count)
                    } else {
                        String::new()
                    }
                );
                if rep.unreadable_paths > 0 {
                    println!(
                        "warning: {} unreadable path(s) skipped (permission denied)",
                        rep.unreadable_paths
                    );
                }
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
                let disp_path = if rep.state == "missing" {
                    error::redact_sensitive(&rep.path)
                } else {
                    rep.path.clone()
                };
                println!("path:       {}", format_display_key(&disp_path, 84));
                println!("state:      {}", rep.state);
                println!("policy:     {}", &format!("{} ({})", rep.policy, rep.policy_reason));
                if let Some(ref w) = rep.why_keep {
                    println!("why_keep:   {}", w);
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
                    let remote_line = format!(
                        "{} (encoding={}, range_ready={})",
                        format_display_key(k, 56),
                        rep.encoding.as_deref().unwrap_or("?"),
                        rep.range_ready
                    );
                    println!("remote:     {}", remote_line);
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
                if rep.state == "missing" {
                    let safe_path = error::redact_sensitive(&rep.path);
                    eprintln!("swapdrive: {}", &format!("info {}: path not found ({})", rep.drive, safe_path));
                    eprintln!("hint: Inspect tracked files and stubs with `swapdrive ls`.");
                    eprintln!("try:  swapdrive ls --json");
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
                let line = format!(
                    "moved {} -> {} (file={}, stub={})",
                    rep.from, rep.to, rep.moved_file, rep.moved_stub
                );
                if line.len() <= 96 {
                    println!("{line}");
                } else {
                    println!(
                        "moved (file={}, stub={}):",
                        rep.moved_file, rep.moved_stub
                    );
                    println!("  from: {}", format_display_key(&rep.from, 88));
                    println!("  to:   {}", format_display_key(&rep.to, 88));
                }
            }
            Ok(0)
        }

        Cmd::Rm {
            paths,
            execute,
            from_stdin,
            null_delim,
        } => {
            let Some(eff_paths) = resolve_targets_with_stdin(paths, *from_stdin, *null_delim)? else {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "execute": *execute,
                            "removed_files": [],
                            "removed_stubs": [],
                            "missing": [],
                            "note": "stdin provided zero target paths; nothing to remove",
                        }))?
                    );
                } else {
                    println!("rm: 0 target paths from stdin (no-op)");
                }
                return Ok(0);
            };
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let rep = ops::run_rm(&root, &cfg, &eff_paths, *execute)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let tag = if rep.execute { "EXECUTE" } else { "DRY-RUN" };
                let rm_hdr = format!(
                    "rm {tag} {}: files={} stubs={} missing={} (remote objects retained)",
                    rep.drive,
                    rep.removed_files.len(),
                    rep.removed_stubs.len(),
                    rep.missing.len(),
                );
                println!("{}", rm_hdr);
                if !rep.missing.is_empty() {
                    eprintln!("swapdrive: {}", &format!(
                                "rm {}: {} path(s) not found ({})",
                                rep.drive,
                                rep.missing.len(),
                                rep.missing.join(", ")
                            ));
                    eprintln!("hint: Inspect tracked files and stubs with `swapdrive ls`.");
                    eprintln!("try:  swapdrive ls --json");
                }
            }
            Ok(if rep.missing.is_empty() { 0 } else { 1 })
        }

        Cmd::Onboard {
            path,
            name,
            bucket,
            preset,
            write,
            apply,
            force,
            register,
            mirrors,
            hot_cap,
            gdrive_profile,
        } => {
            if cli.config.is_some() {
                return Err(error::SwapError::invalid_arg(
                    "`onboard` always inspects/writes `<dir>/swapdrive.toml` and does not accept `-c/--config`; pass the target directory path directly or use `swapdrive init --output <path>`",
                ));
            }
            let hc = hot_cap
                .as_deref()
                .map(|s| parse_byte_size_arg("--hot-cap", s))
                .transpose()?;
            let rep = if *apply {
                onboard::run_onboard_apply(
                    path,
                    name.as_deref(),
                    bucket.as_deref(),
                    *preset,
                    *force,
                    mirrors,
                    hc,
                    gdrive_profile.as_deref(),
                )
                .await?
            } else {
                onboard::run_onboard(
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
                )?
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let banner = if *apply {
                    "[APPLIED]"
                } else if rep.read_only {
                    "[READ-ONLY PREVIEW]"
                } else {
                    "[WRITTEN]"
                };
                let header = format!(
                    "{banner} onboard {} (preset={}, backend={}, git={}, harnesses={})",
                    rep.drive_name,
                    rep.suggested_preset,
                    rep.backend_kind,
                    rep.is_git_repo,
                    if rep.detected_harnesses.is_empty() {
                        "none".to_string()
                    } else {
                        rep.detected_harnesses.join(",")
                    }
                );
                println!("{}", header);
                if let Some(ref ex) = rep.existing_config {
                    let note = if let Some(clean_ex) = ex
                        .strip_prefix("enclosing drive: ")
                        .or_else(|| ex.strip_suffix(" (enclosing parent drive)"))
                    {
                        if let Some(ref written) = rep.written_config {
                            format!("enclosing drive: {clean_ex} (nested drive written to {written})")
                        } else {
                            format!(
                                "enclosing drive: {clean_ex} (backend={}; manage from the drive root)",
                                rep.backend_kind
                            )
                        }
                    } else if let Some(ref written) = rep.written_config {
                        format!("existing config: {ex} (overwritten at {written})")
                    } else {
                        format!(
                            "existing config: {ex} (backend={}; run `swapdrive doctor` or pass --force to overwrite)",
                            rep.backend_kind
                        )
                    };
                    println!("  {}", note);
                }
                let cost_note = match rep.backend_kind.as_str() {
                    "gdrive" => " ($0 included quota)".to_string(),
                    "local" => " (local disk)".to_string(),
                    "r2" => " ($0 egress)".to_string(),
                    _ => String::new(),
                };
                println!(
                    "  local={} private ({} logical)  offload={}  mirror={}",
                    ByteSize::format_binary(rep.total_private_bytes),
                    ByteSize::format_binary(rep.total_logical_bytes),
                    ByteSize::format_binary(rep.estimated_offload_bytes),
                    ByteSize::format_binary(rep.estimated_mirror_bytes),
                );
                println!(
                    "  est_cost=${:.4}/mo{cost_note}  confidence={}",
                    rep.estimated_monthly_usd, rep.confidence
                );
                for ev in &rep.evidence {
                    if ev.starts_with("Warning:") {
                        println!("  {}", ev);
                    }
                }
                if rep.root_files_count > 0 {
                    println!(
                        "  root files: {} file(s), {} private ({} logical)",
                        rep.root_files_count,
                        ByteSize::format_binary(rep.root_files_private_bytes),
                        ByteSize::format_binary(rep.root_files_logical_bytes),
                    );
                }
                if rep.is_empty_repo {
                    println!(
                        "  empty folder detected: suggested hot_cap=0 B (budget disabled until files exist)"
                    );
                } else {
                    println!(
                        "  suggested cap={} / low_water={}",
                        ByteSize::format_binary(rep.suggested_hot_cap_bytes),
                        ByteSize::format_binary(rep.suggested_low_water_bytes)
                    );
                }
                if !rep.folders.is_empty() {
                    println!("  folders:");
                    for f in rep.folders.iter().take(15) {
                        println!(
                            "    {:<8} {:>10}  {:>6} files  [{:<6}] {}",
                            f.suggested_role,
                            ByteSize::format_binary(if f.private_bytes == 0 && f.logical_bytes > 0 {
                                f.logical_bytes
                            } else {
                                f.private_bytes
                            }),
                            f.files,
                            f.confidence,
                            format_display_key(&f.path, 52),
                        );
                        println!("             {}", f.reason);
                    }
                }
                if !rep.questions.is_empty() && rep.read_only {
                    println!("\nQuestions to confirm before writing:");
                    for (idx, q) in rep.questions.iter().enumerate() {
                        let prefix = format!("  {}. ", idx + 1);
                        println!("{}{}", prefix, &format!("{} [recommended: {}]", q.question, q.recommended));
                        if !q.options.is_empty() {
                            println!("     options: {}", q.options.join(" | "));
                        }
                    }
                }
                if let Some(ref w) = rep.written_config {
                    let clean_w = error::escape_path_controls(w);
                    if clean_w.len() + 14 <= 96 {
                        println!("\nwrote config: {clean_w}");
                    } else {
                        println!("\nwrote config:\n  {}", format_display_key(&clean_w, 92));
                    }
                } else if !rep.planned_writes.is_empty() {
                    println!("\nPlanned writes (none modified yet):");
                    for pw in &rep.planned_writes {
                        println!("  - {}", format_display_key(pw, 92));
                    }
                }
                if let Some(ref ag) = rep.applied_agent_setup {
                    println!("wired agent harnesses: {}", &format!("[{}]", ag.written_paths.join(", ")));
                }
                if let Some(ref doc) = rep.doctor_report {
                    println!(
                        "doctor: {} ok, {} warn, {} fail (healthy={})",
                        doc.ok_count, doc.warn_count, doc.fail_count, doc.healthy
                    );
                }
                if !rep.next_steps.is_empty() {
                    println!("\nNext steps:");
                    for (idx, step) in rep.next_steps.iter().enumerate() {
                        let tag = if step.mutates { "mutates" } else { "read-only" };
                        let prefix = format!("  {}. [{tag}] ", idx + 1);
                        println!("{}{}", prefix, step.command);
                        println!("     {}", step.reason);
                    }
                }
                if rep.show_telemetry_notice {
                    println!("\n{}", rep.telemetry_disclosure);
                }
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
                let clean_cfg_path = error::escape_path_controls(&rep.config_path);
                let full_hdr = format!(
                    "doctor {} ({}): {} ok, {} warn, {} fail",
                    rep.drive, clean_cfg_path, rep.ok_count, rep.warn_count, rep.fail_count
                );
                if full_hdr.len() <= 96 {
                    println!("{full_hdr}");
                } else {
                    let doc_hdr = format!(
                        "doctor {}: {} ok, {} warn, {} fail",
                        rep.drive, rep.ok_count, rep.warn_count, rep.fail_count
                    );
                    println!("{}", doc_hdr);
                    println!("  config: {}", format_display_key(&clean_cfg_path, 86));
                }
                for c in &rep.checks {
                    let prefix =
                        format!("  [{:<4}] {:<16} ", c.status.to_ascii_uppercase(), c.name);
                    println!("{}{}", prefix, c.detail);
                    if let Some(ref fx) = c.fix {
                        let safe_fx = fx
                            .split_whitespace()
                            .map(|tok| format_display_key(tok, 82))
                            .collect::<Vec<_>>()
                            .join(" ");
                        println!("         fix: {}", safe_fx);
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
                    .collect();
                if hlist.is_empty() || hlist.iter().any(|h| h.is_empty()) {
                    return Err(error::SwapError::invalid_arg(
                        "--harnesses must not be empty; pass `auto` or a comma-separated list of: agents, claude, cursor, copilot, skill, gitignore",
                    ));
                }
                let rep = onboard::run_agent_setup(&root, &cfg, &hlist, *write, *force)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else if *write {
                    let line = format!("updated [{}]", rep.written_paths.join(", "));
                    let prefix = format!("agent setup {}: ", rep.drive);
                    println!("{}{}", prefix, line);
                } else {
                    let hdr = format!(
                        "agent setup DRY-RUN {} (detected=[{}], targets=[{}]):",
                        rep.drive,
                        rep.detected_harnesses.join(", "),
                        rep.targets.join(", "),
                    );
                    println!("{}", hdr);
                    println!("\n{}\n---\n{}", rep.agents_md_snippet, rep.skill_md);
                }
                Ok(0)
            }
            AgentAction::Prompt { mode } => {
                let prompt = onboard::render_thread_prompt(*mode);
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "mode": mode.as_str(),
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
            from_stdin,
            null_delim,
        } => {
            let Some(eff_paths) = resolve_targets_with_stdin(paths, *from_stdin, *null_delim)? else {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "stubs_checked": 0,
                            "stubs_ok": 0,
                            "stubs_bad": [],
                            "stubs_relocated": [],
                            "note": "stdin provided zero target paths; nothing to verify",
                        }))?
                    );
                } else {
                    println!("verify: 0 target paths from stdin (no-op)");
                }
                return Ok(0);
            };
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            let rep = engine::run_verify(
                &root,
                &cfg,
                &eff_paths,
                *remote,
                *deep,
                *check_faststart,
                ignore_stub_globs,
                *warn_relocated,
            )
            .await?;
            if let Some(why) = engine::forged_stub_refusal(&rep) {
                return Err(error::SwapError::refused(why));
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let ver_hdr = format!(
                    "verify {}: stubs={}/{} ok ({} bad, {} relocated, {} ignored)",
                    rep.drive,
                    rep.stubs_ok,
                    rep.stubs_checked,
                    rep.stubs_bad.len(),
                    rep.stubs_relocated.len(),
                    rep.stubs_ignored,
                );
                println!("{}", ver_hdr);
                println!(
                    "  mp4_faststart={}/{} ({} moov-at-end)  ({:.1} ms)",
                    rep.mp4_faststart,
                    rep.mp4_checked,
                    rep.mp4_moov_at_end,
                    rep.elapsed_ms
                );
                for b in rep.stubs_bad.iter().take(20) {
                    let line = format!("{}: {}", format_display_key(&b.path, 60), b.why);
                    println!("  BAD STUB  {}", line);
                }
                for r in rep.stubs_relocated.iter().take(20) {
                    let line = format!("{}: {}", format_display_key(&r.path, 60), r.why);
                    println!("  RELOCATED {}", line);
                }
                for m in &rep.mp4_moov_at_end_sample {
                    println!(
                        "  MOOV_END  {:>10}  {}",
                        ByteSize::format_binary(m.bytes),
                        format_display_key(&m.path, 72)
                    );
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
                    if id.trim().is_empty()
                        || id.chars().any(apfs::is_unsafe_control_or_bidi)
                        || reason.chars().any(apfs::is_unsafe_control_or_bidi)
                        || holder
                            .as_deref()
                            .is_some_and(|h| h.chars().any(apfs::is_unsafe_control_or_bidi))
                    {
                        return Err(error::SwapError::invalid_arg(
                            "pin id, reason, and holder must not contain control characters or bidi overrides",
                        ));
                    }
                    if !ttl_hours.is_finite()
                        || *ttl_hours <= 0.0
                        || *ttl_hours > MAX_PIN_TTL_HOURS
                    {
                        return Err(error::SwapError::invalid_arg(format!(
                            "--ttl-hours must be finite and between (0, {}]",
                            MAX_PIN_TTL_HOURS
                        )));
                    }
                    let clean_pin_path = path.trim_end_matches('/');
                    let Some((norm, abs)) = apfs::safe_rel_path(&root, clean_pin_path) else {
                        return Err(error::SwapError::refused("pin path must be inside drive root with no symlinks"));
                    };
                    if !abs.exists() {
                        return Err(error::SwapError::missing(format!(
                            "no file or directory at {norm}"
                        )));
                    }
                    let bytes = path_private_size(&abs, cfg.scan.tiny_file_delayed_alloc_bytes.as_u64());
                    let now = Utc::now();
                    let secs = (*ttl_hours * 3600.0).round() as i64;
                    if secs < 1 {
                        return Err(error::SwapError::invalid_arg(
                            "--ttl-hours is too small; minimum duration is 1 second",
                        ));
                    }
                    let exp = now
                        .checked_add_signed(ChronoDuration::seconds(secs))
                        .ok_or_else(|| {
                            error::SwapError::invalid_arg("--ttl-hours overflows timestamp range")
                        })?;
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
                        let line = format!(
                            "pinned {} ({}, {}) until {}",
                            pin.id,
                            format_display_key(&pin.path, 52),
                            ByteSize::format_binary(pin.bytes),
                            pin.expires_at
                        );
                        println!("{}", line);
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
                            let pid = error::escape_path_controls(&p.id);
                            let ppath = error::escape_path_controls(&p.path);
                            let preason = error::escape_path_controls(&p.reason);
                            let head = format!(
                                "{:<20} {:>10}  until {}",
                                pid,
                                ByteSize::format_binary(p.bytes),
                                p.expires_at
                            );
                            let full = format!("{head}  {}  ({})", ppath, preason);
                            if full.chars().count() <= 96 {
                                println!("{full}");
                            } else {
                                println!("{head}");
                                let detail =
                                    format!("{} ({})", format_display_key(&ppath, 72), preason);
                                println!("  {}", detail);
                            }
                        }
                    }
                }
                PinAction::Rm { id } => {
                    let ok = db.pin_rm(id)?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "id": id,
                                "removed": ok,
                            }))?
                        );
                    } else {
                        println!(
                            "{}",
                            if ok {
                                format!("unpinned {id}")
                            } else {
                                format!("pin {id} not found")
                            }
                        );
                    }
                }
                PinAction::Gc => {
                    let n = db.pin_gc(&stub::now_iso())?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "removed_expired_pins": n,
                            }))?
                        );
                    } else {
                        println!("removed {n} expired pin(s)");
                    }
                }
            }
            Ok(0)
        }

        Cmd::Reconcile { execute } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            let _write_lock = if *execute {
                if cfg.is_stop_present(&root) {
                    return Err(error::SwapError::stopped(format!(
                        "STOP file is present at {}; reconcile refused",
                        cfg.stop_file_display()
                    )));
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
                        let pid_str = st
                            .pid
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "none".to_string());
                        let line = format!(
                            "started mount at {} (pid={pid_str}, ro={})",
                            st.mount_dir, st.read_only
                        );
                        if line.len() <= 96 {
                            println!("{line}");
                        } else {
                            println!("started mount (pid={pid_str}, ro={}):", st.read_only);
                            println!("  mount_dir: {}", format_display_key(&st.mount_dir, 83));
                        }
                    }
                    Ok(0)
                }
                MountAction::Stop => {
                    let st = mount::stop_mount(&root, &cfg)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&st)?);
                    } else {
                        let line = format!("stopped mount at {}", st.mount_dir);
                        if line.len() <= 96 {
                            println!("{line}");
                        } else {
                            println!("stopped mount:");
                            println!("  mount_dir: {}", format_display_key(&st.mount_dir, 83));
                        }
                    }
                    Ok(0)
                }
                MountAction::Status => {
                    let st = mount::mount_status(&root, &cfg);
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&st)?);
                    } else if st.mounted {
                        let pid_str = st
                            .pid
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "none".to_string());
                        let line = format!(
                            "mounted at {} (engine={}, pid={pid_str}, ro={}, STOP={})",
                            st.mount_dir, st.engine, st.read_only, st.stop_present
                        );
                        if line.len() <= 96 {
                            println!("{line}");
                        } else {
                            println!(
                                "mounted (engine={}, pid={pid_str}, ro={}, STOP={}):",
                                st.engine, st.read_only, st.stop_present
                            );
                            println!("  mount_dir: {}", format_display_key(&st.mount_dir, 83));
                        }
                    } else {
                        let line = format!("not mounted at {}", st.mount_dir);
                        if line.len() <= 96 {
                            println!("{line}");
                        } else {
                            println!("not mounted:");
                            println!("  mount_dir: {}", format_display_key(&st.mount_dir, 83));
                        }
                    }
                    Ok(if st.mounted { 0 } else { 1 })
                }
                MountAction::CheckStop => {
                    let stopped = mount::check_stop(&root, &cfg)?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "drive": cfg.drive.name,
                                "stop_present": stopped,
                                "status": if stopped { "stopped" } else { "clear" },
                                "exit_code": if stopped { 2 } else { 0 },
                            }))?
                        );
                    } else if stopped {
                        println!("STOP present; mount stopped/refused");
                    } else {
                        println!("STOP absent");
                    }
                    Ok(if stopped { 2 } else { 0 })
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
                let sz = parse_byte_size_arg("--size", tune_size)?.as_u64();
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
                force,
            }) = action
            {
                if let Some(ref html_path) = html {
                    check_global_output_path_guard(cli, html_path, &[], "compare --html")?;
                    ops::check_output_file_writable(html_path, *force, "compare --html", None)?;
                }
                if *rounds == 0 {
                    return Err(error::SwapError::invalid_arg("--rounds must be >= 1"));
                }
                if *small_count == 0 {
                    return Err(error::SwapError::invalid_arg("--small-count must be >= 1"));
                }
                if *small_kib == 0 {
                    return Err(error::SwapError::invalid_arg("--small-kib must be >= 1"));
                }
                if *big_mib == 0 {
                    return Err(error::SwapError::invalid_arg("--big-mib must be >= 1"));
                }
                let tlist: Vec<String> = tools
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if tlist.is_empty() {
                    return Err(error::SwapError::invalid_arg(
                        "--tools must not be empty; pass `auto` or a comma-separated list of: swapdrive, swapdrive-mirror, rclone, s5cmd, restic, rustic",
                    ));
                }
                let rep = compare::run_compare(compare::CompareOptions {
                    rounds: *rounds,
                    small_count: *small_count,
                    small_kib: *small_kib,
                    big_mib: *big_mib,
                    tools: tlist,
                    bins_dir: bins_dir.clone(),
                    html_out: html.clone(),
                    force: *force,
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
            let sz = parse_byte_size_arg("--size", size)?.as_u64();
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
                    let line = format!(
                        "{:.2} ms ({} files, {:.0} files/s, {} threads, private={}, stubs={}, pruned_mounts={})",
                        s.rust_elapsed_ms,
                        s.files,
                        s.files_per_sec,
                        s.threads,
                        ByteSize::format_binary(s.private_bytes),
                        s.stubs,
                        s.mount_boundaries_pruned
                    );
                    println!("  scan:     {}", line);
                    if let (Some(pm), Some(sp)) = (s.python_elapsed_ms, s.speedup_vs_python) {
                        println!("  vs py:    {pm:.2} ms  ({sp:.2}x faster in Rust)");
                    }
                }
                if let Some(ref h) = rep.hash {
                    let line = format!(
                        "{}  SHA-256={:.1} MiB/s ({:.1} ms)  BLAKE3-rayon={:.1} MiB/s ({:.1} ms, {:.2}x)",
                        ByteSize::format_binary(h.size_bytes),
                        h.sha256_mib_per_sec,
                        h.sha256_ms,
                        h.blake3_rayon_mib_per_sec,
                        h.blake3_rayon_ms,
                        h.blake3_speedup
                    );
                    println!("  hash:     {}", line);
                }
                if let Some(ref io_r) = rep.local_io {
                    let clone_str = match io_r.apfs_clone_zero_private_ok {
                        Some(true) => "ok",
                        Some(false) => "fail",
                        None => "n/a",
                    };
                    println!(
                        "  local-io: {} files ({})  push+evict={:.1} MiB/s ({:.1} ms)",
                        io_r.files,
                        ByteSize::format_binary(io_r.total_bytes),
                        io_r.push_evict_mib_per_sec,
                        io_r.push_evict_ms,
                    );
                    println!(
                        "            pull+sha={:.1} MiB/s ({:.1} ms)  wal_rb={} wal_cm={} apfs_clone={clone_str}",
                        io_r.pull_verify_mib_per_sec,
                        io_r.pull_verify_ms,
                        io_r.wal_rollback_ok,
                        io_r.wal_commit_ok,
                    );
                }
                if let Some(ref rm) = rep.remote {
                    let head_str = rm
                        .head_ms
                        .map(|ms| format!("{ms:.1} ms"))
                        .unwrap_or_else(|| "n/a".to_string());
                    let range_str = rm
                        .range_64k_ms
                        .map(|ms| format!("{ms:.1} ms"))
                        .unwrap_or_else(|| "n/a".to_string());
                    println!(
                        "  remote:   list={:.1} ms ({} objs, {})  head={head_str}  range64k={range_str}",
                        rm.list_ms,
                        rm.objects,
                        ByteSize::format_binary(rm.total_bytes),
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
                            "connected Google Drive profile {} ({}){} -> {}",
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
                        println!("removed Google Drive profile {resolved}");
                    } else {
                        println!("Google Drive profile {resolved} was not logged in");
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
                    println!("no Google Drive profiles logged in. Run `swapdrive auth login gdrive`");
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
            AuthAction::Status {
                refresh,
                verify,
                write_canary,
            } => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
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
                                let line = format!(
                                    "gdrive available=true profile={} account={}{} 24h_headroom={} scope={}",
                                    prof,
                                    row["account_email"].as_str().unwrap_or("unknown"),
                                    q,
                                    ByteSize::format_binary(
                                        row["daily_upload_headroom_bytes"].as_u64().unwrap_or(0)
                                    ),
                                    row["scope"].as_str().unwrap_or("")
                                );
                                println!("{}", line);
                            } else {
                                let base = format!("gdrive available=false profile={prof}");
                                let note = row["note"].as_str().unwrap_or("unavailable");
                                let combined = format!("{base} ({note})");
                                if combined.len() <= 96 {
                                    println!("{combined}");
                                } else {
                                    println!("{base}");
                                    println!("  note: {}", note);
                                }
                            }
                        }
                    }
                    return Ok(if all_ok { 0 } else { 3 });
                }
                let exp_bucket = matches!(
                    cfg.backend.kind,
                    config::BackendKind::R2 | config::BackendKind::S3
                )
                .then_some(cfg.backend.bucket.as_str());
                let ro = auth::check_auth_for_bucket(
                    "ro",
                    &cfg.auth.ro,
                    cfg.backend.endpoint.as_deref(),
                    exp_bucket,
                    Some(&cfg.drive.name),
                );
                let rw = auth::check_auth_for_bucket(
                    "rw",
                    &cfg.auth.rw,
                    cfg.backend.endpoint.as_deref(),
                    exp_bucket,
                    Some(&cfg.drive.name),
                );

                let do_verify = *verify || *write_canary;
                let mut live_ro_ok: Option<bool> = None;
                let mut live_ro_note: Option<String> = None;
                let mut live_rw_ok: Option<bool> = None;
                let mut live_rw_note: Option<String> = None;
                let mut canary_ok: Option<bool> = None;
                let mut canary_note: Option<String> = None;

                if do_verify {
                    if *write_canary && cfg.is_stop_present(&root) {
                        return Err(error::SwapError::stopped(format!(
                            "STOP file is present at {}; refusing auth write-canary",
                            cfg.stop_file_display()
                        )));
                    }
                    let probe_head_key =
                        format!("{}_swapdrive_bench_tune_auth_ro_probe", cfg.normalized_prefix());
                    let ro_client_opt = if ro.available {
                        match remote::RemoteClient::connect_ro(&root, &cfg) {
                            Ok(cli) => match cli.head(&probe_head_key).await {
                                Ok(_) => {
                                    live_ro_ok = Some(true);
                                    Some(cli)
                                }
                                Err(e) => {
                                    live_ro_ok = Some(false);
                                    live_ro_note = Some(error::redact_sensitive(&format!("{e:#}")));
                                    None
                                }
                            },
                            Err(e) => {
                                live_ro_ok = Some(false);
                                live_ro_note = Some(error::redact_sensitive(&format!("{e:#}")));
                                None
                            }
                        }
                    } else {
                        live_ro_ok = Some(false);
                        live_ro_note = ro.note.clone();
                        None
                    };

                    if rw.available {
                        match remote::RemoteClient::connect_rw(&root, &cfg) {
                            Ok(rw_cli) => {
                                match rw_cli.head(&probe_head_key).await {
                                    Ok(_) => live_rw_ok = Some(true),
                                    Err(e) => {
                                        live_rw_ok = Some(false);
                                        live_rw_note =
                                            Some(error::redact_sensitive(&format!("{e:#}")));
                                    }
                                }
                                if *write_canary {
                                    use sha2::Digest;
                                    let ckey = format!(
                                        "{}_swapdrive_bench_tune_auth_canary_{}",
                                        cfg.normalized_prefix(),
                                        uuid::Uuid::new_v4().simple()
                                    );
                                    let payload = bytes::Bytes::from_static(
                                        b"swapdrive-bucket-scoped-auth-canary-v1\n",
                                    );
                                    let exp_sha = hex::encode(sha2::Sha256::digest(&payload));
                                    let put_res = rw_cli
                                        .put_bytes_with_spec(
                                            payload.clone(),
                                            &ckey,
                                            &exp_sha,
                                            "text/plain",
                                            remote::UploadSpec {
                                                pinned_profile: None,
                                                conflict_policy: remote::ConflictPolicy::Overwrite,
                                                storage_class: cfg.backend.storage_class,
                                            },
                                        )
                                        .await;
                                    match put_res {
                                        Ok(_) => {
                                            let reader = ro_client_opt.as_ref().unwrap_or(&rw_cli);
                                            let rb = reader
                                                .readback_sha256_on_profile(
                                                    &ckey,
                                                    Some(payload.len() as u64),
                                                    None,
                                                )
                                                .await;
                                            let del = rw_cli.delete_probe_object(&ckey, None).await;
                                            match (rb, del) {
                                                (Ok((got_sha, got_len)), Ok(()))
                                                    if got_sha == exp_sha
                                                        && got_len == payload.len() as u64 =>
                                                {
                                                    let gone =
                                                        rw_cli.head(&ckey).await.ok().flatten().is_none();
                                                    if gone {
                                                        canary_ok = Some(true);
                                                        live_rw_ok = Some(true);
                                                        live_rw_note = None;
                                                    } else {
                                                        canary_ok = Some(false);
                                                        canary_note = Some(
                                                            "canary object still present after delete"
                                                                .into(),
                                                        );
                                                    }
                                                }
                                                (Ok((got_sha, got_len)), Ok(())) => {
                                                    canary_ok = Some(false);
                                                    canary_note = Some(format!(
                                                        "canary readback mismatch ({got_len}B, sha={})",
                                                        &got_sha[..12.min(got_sha.len())]
                                                    ));
                                                }
                                                (Err(e), _) => {
                                                    canary_ok = Some(false);
                                                    canary_note = Some(format!(
                                                        "canary readback failed: {}",
                                                        error::redact_sensitive(&format!("{e:#}"))
                                                    ));
                                                }
                                                (_, Err(e)) => {
                                                    canary_ok = Some(false);
                                                    canary_note = Some(format!(
                                                        "canary cleanup failed: {}",
                                                        error::redact_sensitive(&format!("{e:#}"))
                                                    ));
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            let _ = rw_cli.delete_probe_object(&ckey, None).await;
                                            canary_ok = Some(false);
                                            live_rw_ok = Some(false);
                                            canary_note = Some(format!(
                                                "canary put failed: {}",
                                                error::redact_sensitive(&format!("{e:#}"))
                                            ));
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                live_rw_ok = Some(false);
                                live_rw_note = Some(error::redact_sensitive(&format!("{e:#}")));
                                if *write_canary {
                                    canary_ok = Some(false);
                                    canary_note = live_rw_note.clone();
                                }
                            }
                        }
                    } else {
                        live_rw_ok = Some(false);
                        live_rw_note = rw.note.clone();
                        if *write_canary {
                            canary_ok = Some(false);
                            canary_note = rw.note.clone();
                        }
                    }
                }

                let read_ready = live_ro_ok.unwrap_or(ro.available);
                let write_ready = if *write_canary {
                    canary_ok.unwrap_or(false)
                } else {
                    live_rw_ok.unwrap_or(rw.available)
                };
                let provisioning_hint = if !write_ready && exp_bucket.is_some() {
                    let store_cmd = if cfg.auth.rw.env_file.as_deref().is_some_and(|s| !s.is_empty())
                    {
                        "swapdrive auth set-env --role rw"
                    } else if cfg
                        .auth
                        .rw
                        .keychain_prefix
                        .as_deref()
                        .is_some_and(|s| !s.is_empty())
                    {
                        "swapdrive auth set-keychain --role rw"
                    } else {
                        "swapdrive auth set-env --role rw"
                    };
                    Some(format!(
                        "Create a bucket-scoped R2/S3 Object Read & Write token limited strictly to bucket {:?} (never reuse another bucket's token), store it with `{store_cmd}`, then run `swapdrive auth status --verify --write-canary`.",
                        cfg.backend.bucket
                    ))
                } else {
                    None
                };

                if cli.json {
                    let mut obj = serde_json::json!({
                        "bucket": cfg.backend.bucket,
                        "read_ready": read_ready,
                        "write_ready": write_ready,
                        "ro": ro,
                        "rw": rw,
                    });
                    if do_verify {
                        obj["live"] = serde_json::json!({
                            "ro_ok": live_ro_ok,
                            "ro_note": live_ro_note,
                            "rw_ok": live_rw_ok,
                            "rw_note": live_rw_note,
                            "write_canary_ok": canary_ok,
                            "write_canary_note": canary_note,
                        });
                    }
                    if let Some(ref hint) = provisioning_hint {
                        obj["provisioning_hint"] = serde_json::json!(hint);
                    }
                    println!("{}", serde_json::to_string_pretty(&obj)?);
                } else {
                    for c in [&ro, &rw] {
                        let bound_sfx = match (&c.bucket_bound, c.bucket_isolated) {
                            (Some(b), Some(true)) => format!(" bucket={b}"),
                            (Some(b), Some(false)) => format!(" bucket={b}(MISMATCH)"),
                            _ => String::new(),
                        };
                        let base = format!(
                            "{:<3} available={:<5} source={} resolved={}{}",
                            c.role,
                            c.available,
                            c.configured_source,
                            c.resolved_from.as_deref().unwrap_or("-"),
                            bound_sfx,
                        );
                        if let Some(ref n) = c.note {
                            let combined = format!("{base} ({n})");
                            if combined.len() <= 96 {
                                println!("{combined}");
                            } else {
                                println!("{}", base);
                                println!("    note: {}", n);
                            }
                        } else {
                            println!("{}", base);
                        }
                    }
                    if do_verify {
                        println!(
                            "live ro_ok={} rw_ok={}{}",
                            live_ro_ok.unwrap_or(false),
                            live_rw_ok.unwrap_or(false),
                            canary_ok
                                .map(|b| format!(" write_canary_ok={b}"))
                                .unwrap_or_default()
                        );
                        if let Some(ref n) = live_ro_note {
                            println!("  ro live note: {n}");
                        }
                        if let Some(ref n) = live_rw_note {
                            println!("  rw live note: {n}");
                        }
                        if let Some(ref n) = canary_note {
                            println!("  canary note:  {n}");
                        }
                    }
                    if let Some(ref hint) = provisioning_hint {
                        println!("next: {hint}");
                    }
                }
                let ok = if *write_canary {
                    read_ready && write_ready
                } else {
                    read_ready
                };
                Ok(if ok { 0 } else { 3 })
            }
            AuthAction::SetEnv { role } => {
                let (cfg, _, _) = load_cfg_hook(cli, hook)?;
                let role_str = role.as_str();
                let spec = match role {
                    AuthRole::Ro => &cfg.auth.ro,
                    AuthRole::Rw => &cfg.auth.rw,
                };
                let raw_env_path = spec
                    .env_file
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        error::SwapError::config(format!(
                            "env_file is not set for [auth.{role_str}] in swapdrive.toml"
                        ))
                    })?;
                if cfg.backend.bucket.trim().is_empty() {
                    return Err(error::SwapError::config(
                        "backend.bucket must be set in swapdrive.toml before writing a bucket-scoped env file",
                    ));
                }
                if !cli.json {
                    eprintln!(
                        "Enter 3 lines on stdin: ACCESS_KEY_ID, SECRET_ACCESS_KEY, ENDPOINT (https://...)"
                    );
                }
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
                auth::ensure_no_cross_bucket_key_reuse(
                    &ak,
                    &cfg.backend.bucket,
                    Some(&cfg.drive.name),
                )?;
                let env_path = auth::expand_tilde(raw_env_path);
                let region_opt = (!cfg.backend.region.trim().is_empty())
                    .then_some(cfg.backend.region.as_str());
                auth::write_env_file_scoped(
                    &env_path,
                    &ak,
                    &sk,
                    &ep,
                    &cfg.backend.bucket,
                    region_opt,
                )?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "stored": true,
                            "role": role_str,
                            "env_file": env_path.display().to_string(),
                            "bucket": cfg.backend.bucket,
                            "mode": "0600",
                        }))?
                    );
                } else {
                    println!(
                        "wrote chmod 0600 bucket-scoped env file {} (role={}, bucket={})",
                        env_path.display(),
                        role_str,
                        cfg.backend.bucket
                    );
                }
                Ok(0)
            }
            AuthAction::SetKeychain { role } => {
                let (cfg, _, _) = load_cfg_hook(cli, hook)?;
                let role_str = role.as_str();
                let spec = match role {
                    AuthRole::Ro => &cfg.auth.ro,
                    AuthRole::Rw => &cfg.auth.rw,
                };
                let pfx = spec
                    .keychain_prefix
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        error::SwapError::config(format!(
                            "keychain_prefix is not set for [auth.{role_str}] in swapdrive.toml"
                        ))
                    })?;
                if !cli.json {
                    eprintln!(
                        "Enter 3 lines on stdin: ACCESS_KEY_ID, SECRET_ACCESS_KEY, ENDPOINT (https://...)"
                    );
                }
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
                auth::ensure_no_cross_bucket_key_reuse(
                    &ak,
                    &cfg.backend.bucket,
                    Some(&cfg.drive.name),
                )?;
                auth::keychain_set(&format!("{pfx}-access-key-id"), &ak)?;
                auth::keychain_set(&format!("{pfx}-secret-access-key"), &sk)?;
                auth::keychain_set(&format!("{pfx}-endpoint"), &ep)?;
                let mut items = 3usize;
                if !cfg.backend.bucket.trim().is_empty() {
                    auth::keychain_set(&format!("{pfx}-bucket"), &cfg.backend.bucket)?;
                    items = 4;
                }
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "stored": true,
                            "role": role_str,
                            "keychain_prefix": pfx,
                            "bucket": cfg.backend.bucket,
                            "items": items,
                        }))?
                    );
                } else {
                    println!(
                        "stored {items} bucket-scoped items in macOS Keychain under {pfx}-* (bucket={})",
                        cfg.backend.bucket
                    );
                }
                Ok(0)
            }
        },

        Cmd::Schedule { action } => match action {
            ScheduleAction::Print { format } => {
                let (cfg, can, _) = load_cfg_hook(cli, hook)?;
                let bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("swapdrive"));
                let fmt = format.to_ascii_lowercase();
                if !matches!(fmt.as_str(), "auto" | "launchd" | "systemd") {
                    return Err(error::SwapError::invalid_arg(format!(
                        "invalid --format \"{format}\"; expected auto, launchd, or systemd"
                    )));
                }
                if fmt == "systemd" || (fmt == "auto" && cfg!(target_os = "linux")) {
                    let (svc, tmr) = onboard::render_systemd_units(&cfg, &can, &bin);
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "platform": "systemd",
                                "drive": cfg.drive.name,
                                "label": cfg.schedule.launchd_label,
                                "service": svc,
                                "timer": tmr,
                            }))?
                        );
                    } else {
                        println!(
                            "# {}.service\n{}\n# {}.timer\n{}",
                            cfg.schedule.launchd_label, svc, cfg.schedule.launchd_label, tmr
                        );
                    }
                } else {
                    let plist = engine::render_launchd_plist(&cfg, &can, &bin);
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "platform": "launchd",
                                "drive": cfg.drive.name,
                                "label": cfg.schedule.launchd_label,
                                "content": plist,
                            }))?
                        );
                    } else {
                        print!("{plist}");
                    }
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
                    let line = format!(
                        "schedule {} ({}): installed={} loaded={} ({})",
                        st.drive, st.platform, st.installed, st.loaded, st.detail
                    );
                    println!("{}", line);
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
                force,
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
                if want_zstd && output.is_none() {
                    if cli.json {
                        return Err(error::SwapError::invalid_arg(
                            "cannot combine --zstd with --json without --output <path.json.zst>",
                        ));
                    }
                    use std::io::IsTerminal;
                    if io::stdout().is_terminal() {
                        return Err(error::SwapError::invalid_arg(
                            "refusing to write raw binary --zstd stream to a terminal; pass -o <path.json.zst> or pipe stdout",
                        ));
                    }
                }
                if let Some(out_p) = output {
                    if ops::is_protected_output_path(&root, &cfg, out_p) {
                        return Err(error::SwapError::refused(format!(
                            "refusing manifest export --output on protected control/metadata path: {}",
                            out_p.display()
                        )));
                    }
                    ops::check_output_file_writable(
                        out_p,
                        *force,
                        "manifest export --output",
                        Some(&cfg.drive.stub_suffix),
                    )?;
                }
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
                            let one = format!(
                                "wrote manifest to {} ({}, compressed={}, sha256={})",
                                out_p.display(),
                                ByteSize::format_binary(out_bytes.len() as u64),
                                want_zstd,
                                &doc.manifest_sha256[..12.min(doc.manifest_sha256.len())]
                            );
                            if one.len() <= 96 {
                                println!("{one}");
                            } else {
                                println!(
                                    "wrote manifest ({}, compressed={}, sha256={})",
                                    ByteSize::format_binary(out_bytes.len() as u64),
                                    want_zstd,
                                    &doc.manifest_sha256[..12.min(doc.manifest_sha256.len())]
                                );
                                println!(
                                    "  path: {}",
                                    format_display_key(&out_p.display().to_string(), 88)
                                );
                            }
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
                                "format": format.as_str(),
                                "compressed": want_zstd,
                                "bytes": out_bytes.len(),
                                "manifest_sha256": val.get("manifest_sha256"),
                                "count": val.get("count"),
                            }))?
                        );
                    } else {
                        let sha_short = val
                            .get("manifest_sha256")
                            .and_then(|v| v.as_str())
                            .map(|s| &s[..12.min(s.len())])
                            .unwrap_or("n/a");
                        let one = format!(
                            "wrote manifest to {} ({}, compressed={}, sha256={sha_short})",
                            out_p.display(),
                            ByteSize::format_binary(out_bytes.len() as u64),
                            want_zstd,
                        );
                        if one.len() <= 96 {
                            println!("{one}");
                        } else {
                            println!(
                                "wrote manifest ({}, compressed={}, sha256={sha_short})",
                                ByteSize::format_binary(out_bytes.len() as u64),
                                want_zstd,
                            );
                            println!(
                                "  path: {}",
                                format_display_key(&out_p.display().to_string(), 88)
                            );
                        }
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
                    let mv_hdr = format!(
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
                    println!("{}", mv_hdr);
                    for e in &doc.entries {
                        let sc = e
                            .storage_class
                            .as_deref()
                            .map(|s| format!("  class={s}"))
                            .unwrap_or_default();
                        let sha_short = &e.sha256[..12.min(e.sha256.len())];
                        let line = format!(
                            "{:>10}  {}  sha={}  key={}{}",
                            ByteSize::format_binary(e.bytes),
                            e.path,
                            sha_short,
                            e.key,
                            sc
                        );
                        if line.len() <= 96 {
                            println!("{line}");
                        } else {
                            println!(
                                "{:>10}  {}",
                                ByteSize::format_binary(e.bytes),
                                format_display_key(&e.path, 84)
                            );
                            let meta = format!(
                                "sha={}  key={}{}",
                                sha_short,
                                format_display_key(&e.key, 60),
                                sc
                            );
                            println!("            {}", meta);
                        }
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
                        "manifest verify: valid={} entries={} sha256={} issues={}",
                        rep.valid,
                        rep.entry_count,
                        &rep.manifest_sha256[..12.min(rep.manifest_sha256.len())],
                        rep.issues.len(),
                    );
                    println!(
                        "  remote: checked={} ok={}",
                        rep.remote_checked, rep.remote_ok,
                    );
                    println!("  source: {}", format_display_key(&rep.source, 86));
                    for issue in &rep.issues {
                        println!("  ISSUE: {}", issue);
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
                    let md_hdr = format!(
                        "manifest diff {}..{}: identical={} +{} ~{} -{} (showing {}/{})",
                        &rep.old_manifest_sha256[..12.min(rep.old_manifest_sha256.len())],
                        &rep.new_manifest_sha256[..12.min(rep.new_manifest_sha256.len())],
                        rep.identical,
                        rep.added_count,
                        rep.changed_count,
                        rep.removed_count,
                        rep.count,
                        rep.total_changes,
                    );
                    println!("{}", md_hdr);
                    let meta_line = format!(
                        "diff_sha256={}{}",
                        &rep.diff_sha256[..12.min(rep.diff_sha256.len())],
                        rep.next_cursor
                            .as_deref()
                            .map(|c| format!("  next_cursor={c}"))
                            .unwrap_or_default(),
                    );
                    println!("  {}", meta_line);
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
                        let sha_s = &sha[..12.min(sha.len())];
                        let row = format!(
                            "  {tag} {:>10}  {}  sha={sha_s}",
                            ByteSize::format_binary(bytes),
                            c.path
                        );
                        if row.len() <= 96 {
                            println!("{row}");
                        } else {
                            println!(
                                "  {tag} {:>10}  {}  sha={sha_s}",
                                ByteSize::format_binary(bytes),
                                format_display_key(&c.path, 60)
                            );
                        }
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
                    let hdr = format!(
                        "{} archive put {}: {} ({}) -> {}",
                        if rec.execute { "[EXECUTE]" } else { "[DRY-RUN]" },
                        rec.drive,
                        rec.logical_path,
                        ByteSize::format_binary(rec.bytes),
                        rec.key,
                    );
                    println!("{}", hdr);
                    let details = format!(
                        "class={}  policy={}  existed={}  indexed={}  sha={}  ({:.1} ms)",
                        rec.storage_class,
                        rec.conflict_policy,
                        rec.already_existed,
                        rec.indexed,
                        &rec.sha256[..12.min(rec.sha256.len())],
                        rec.elapsed_ms,
                    );
                    println!("  {}", details);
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
                force,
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
                    force: *force,
                };
                let rec = archive::archive_snapshot_sqlite(&root, &cfg, db, &opts).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rec)?);
                } else {
                    let line = format!(
                        "{} archive snapshot-sqlite {}: raw={} stored={} compressed={} quick_check={} published={}",
                        if rec.execute { "[EXECUTE]" } else { "[DRY-RUN]" },
                        rec.drive,
                        ByteSize::format_binary(rec.raw_bytes),
                        ByteSize::format_binary(rec.stored_bytes),
                        rec.compressed,
                        rec.quick_check_ok,
                        rec.published,
                    );
                    println!("{}", line);
                    if let Some(ref p) = rec.output_path {
                        println!("  out: {p}");
                    }
                    if let Some(ref k) = rec.key {
                        println!("  key: {k}");
                    }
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
                    let line1 = format!(
                        "remote inventory {}: {} objects ({}, est=${:.4}/mo) under {}/{}",
                        rep.drive,
                        rep.object_count,
                        ByteSize::format_binary(rep.total_bytes),
                        rep.est_monthly_storage_usd,
                        rep.bucket,
                        rep.prefix,
                    );
                    println!("{}", line1);
                    println!(
                        "  sha256={}  captured={}",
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
                        let meta = format!("{lm}{et}{ver}{sc}");
                        let line = format!(
                            "{:>10}  {}{}",
                            ByteSize::format_binary(object.size),
                            object.key,
                            meta
                        );
                        if line.len() <= 96 {
                            println!("{line}");
                        } else {
                            println!(
                                "{:>10}  {}",
                                ByteSize::format_binary(object.size),
                                format_display_key(&object.key, 84)
                            );
                            let trimmed_meta = meta.trim();
                            if !trimmed_meta.is_empty() {
                                println!("            {}", trimmed_meta);
                            }
                        }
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
                    let cat_hdr = format!(
                        "catalog {}: state={}  schema=v{}  sqlite={}  wal={}  journal={}",
                        rep.drive,
                        rep.state,
                        rep.schema_version,
                        ByteSize::format_binary(rep.local_sqlite_bytes),
                        ByteSize::format_binary(rep.local_wal_bytes),
                        ByteSize::format_binary(rep.local_journal_bytes),
                    );
                    println!("{}", cat_hdr);
                    let rows_line = format!(
                        "rows: objects={}  blobs={} (hot={})  mirrors={} (hot={})",
                        rep.objects, rep.blobs, rep.blobs_hot, rep.mirrors, rep.mirror_hot
                    );
                    println!("  {}", rows_line);
                    if let Some(ref st) = rep.offloaded_stub {
                        println!(
                            "  offloaded: compressed={}  raw={}  at={}",
                            ByteSize::format_binary(st.compressed_bytes),
                            ByteSize::format_binary(st.raw_bytes),
                            st.offloaded_at
                        );
                        println!("  key: {}", format_display_key(&st.key, 88));
                    }
                }
                Ok(0)
            }
            CatalogAction::Compact { execute } => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                if *execute && cfg.is_stop_present(&root) {
                    return Err(error::SwapError::stopped(format!(
                        "STOP file is present at {}; refusing catalog compact",
                        cfg.stop_file_display()
                    )));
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
                    let hdr = format!(
                        "catalog compact {tag} {}: v{}->v{}  {} -> {} (saved {}) ({:.1} ms)",
                        cfg.drive.name,
                        rep.from_schema,
                        rep.to_schema,
                        ByteSize::format_binary(rep.before_bytes),
                        ByteSize::format_binary(rep.after_bytes),
                        ByteSize::format_binary(rep.saved_bytes),
                        rep.elapsed_ms,
                    );
                    println!("{}", hdr);
                    let detail = format!(
                        "objects={}  blobs={} ({} pages)  mirrors={} ({} ct / {} mt trees)",
                        rep.objects,
                        rep.blobs,
                        rep.blob_pages,
                        rep.mirrors,
                        rep.unique_content_trees,
                        rep.unique_meta_trees,
                    );
                    println!("  {}", detail);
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
                    let hdr = format!(
                        "catalog offload {tag} {}: raw={}  zstd={}  stub={}  ({:.1} ms)",
                        rep.drive,
                        ByteSize::format_binary(rep.raw_sqlite_bytes),
                        ByteSize::format_binary(rep.compressed_bytes),
                        ByteSize::format_binary(rep.local_stub_bytes),
                        rep.elapsed_ms,
                    );
                    println!("{}", hdr);
                    println!("  key: {}", format_display_key(&rep.remote_key, 88));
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
                    let hdr = format!(
                        "catalog hydrate {tag} {}: already_local={}  restored={}  ({:.1} ms)",
                        rep.drive,
                        rep.already_local,
                        ByteSize::format_binary(rep.restored_bytes),
                        rep.elapsed_ms,
                    );
                    println!("{}", hdr);
                    if let Some(ref k) = rep.remote_key {
                        println!("  key: {}", format_display_key(k, 88));
                    }
                }
                Ok(0)
            }
        },

        Cmd::Insights {
            local: _,
            all,
            html,
            force,
        } => {
            if *all {
                if let Some(html_path) = html {
                    check_global_output_path_guard(cli, html_path, &[], "insights --html")?;
                    ops::check_output_file_writable(html_path, *force, "insights --html", None)?;
                }
                let t0 = std::time::Instant::now();
                let reg = DriveRegistry::load()?;
                let mut reports = Vec::new();
                let mut skipped = Vec::new();
                let mut loaded_drives: Vec<(PathBuf, SwapConfig)> = Vec::new();
                for (name, raw_path) in &reg.drives {
                    let expanded = auth::expand_tilde(raw_path);
                    match SwapConfig::load_with_overrides(&expanded, &cli.overrides) {
                        Ok((cfg, can)) => {
                            let root = cfg.resolve_root(&can);
                            match insights::run_insights(&root, &cfg) {
                                Ok(rep) => {
                                    loaded_drives.push((root, cfg));
                                    reports.push(rep);
                                }
                                Err(e) => {
                                    loaded_drives.push((root, cfg));
                                    skipped.push(insights::SkippedDrive {
                                        drive: name.clone(),
                                        config_path: expanded.display().to_string(),
                                        reason: error::redact_sensitive(&format!("{e:#}")),
                                    });
                                }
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
                    check_global_output_path_guard(
                        cli,
                        html_path,
                        &loaded_drives,
                        "insights --html",
                    )?;
                    ops::check_output_file_writable(html_path, *force, "insights --html", None)?;
                    let html_body = insights::render_all_insights_html(&agg);
                    apfs::write_file_atomic_nofollow(html_path, html_body.as_bytes())?;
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
                    let overall_line = format!(
                        "{} (hot_private={} clone_savings={} ({:.2}x) offloaded={})",
                        ByteSize::format_binary(saved),
                        ByteSize::format_binary(ov.local_private_bytes),
                        ByteSize::format_binary(ov.clone_savings_bytes),
                        ov.clone_savings_ratio,
                        ByteSize::format_binary(ov.offloaded_bytes),
                    );
                    println!("  overall SSD saved: {}", overall_line);
                    let traffic_line = format!(
                        "out={} in={} (7d: out={} in={}) est_${:.4}/mo",
                        ByteSize::format_binary(ov.traffic.uploaded_bytes_30d),
                        ByteSize::format_binary(ov.traffic.downloaded_bytes_30d),
                        ByteSize::format_binary(ov.traffic.uploaded_bytes_7d),
                        ByteSize::format_binary(ov.traffic.downloaded_bytes_7d),
                        ov.est_monthly_storage_usd,
                    );
                    println!("  traffic 30d: {}", traffic_line);
                    if !agg.drives.is_empty() {
                        println!("  per-project breakdown:");
                        for d in &agg.drives {
                            let d_saved = d.offloaded_bytes.saturating_add(d.clone_savings_bytes);
                            let line = format!(
                                "{:<16} {:<8} saved={:<9} hot={:<9} off={:<9} files={}",
                                d.drive,
                                d.provider,
                                ByteSize::format_binary(d_saved),
                                ByteSize::format_binary(d.local_private_bytes),
                                ByteSize::format_binary(d.offloaded_bytes),
                                d.total_tracked_files,
                            );
                            println!("    {}", line);
                        }
                    }
                    if !agg.skipped_drives.is_empty() {
                        println!("  skipped drives:");
                        for s in &agg.skipped_drives {
                            let line = format!(
                                "{} ({}): {}",
                                s.drive,
                                format_display_key(&s.config_path, 48),
                                s.reason
                            );
                            println!("    {}", line);
                        }
                    }
                    if agg.overall.unreadable_paths > 0 {
                        println!(
                            "  warning: {} unreadable path(s) skipped across drives (permission denied)",
                            agg.overall.unreadable_paths
                        );
                    }
                    if let Some(ref hp) = written_html {
                        println!("  html report written: {}", format_display_key(hp, 73));
                    }
                }
                return Ok(0);
            }

            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            if let Some(html_path) = html {
                if ops::is_protected_output_path(&root, &cfg, html_path) {
                    return Err(error::SwapError::refused(format!(
                        "refusing insights --html on protected control/metadata path: {}",
                        html_path.display()
                    )));
                }
                ops::check_output_file_writable(
                    html_path,
                    *force,
                    "insights --html",
                    Some(&cfg.drive.stub_suffix),
                )?;
            }
            let rep = insights::run_insights(&root, &cfg)?;
            let mut written_html: Option<String> = None;
            if let Some(html_path) = html {
                let html_body = insights::render_insights_html(&rep);
                apfs::write_file_atomic_nofollow(html_path, html_body.as_bytes())?;
                written_html = Some(html_path.display().to_string());
            }
            if cli.json {
                let mut val = serde_json::to_value(&rep)?;
                if let Some(ref hp) = written_html {
                    val["html_path"] = serde_json::Value::String(hp.clone());
                }
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let ins_hdr = format!(
                    "insights {} (provider={}, local-only, {:.1} ms):",
                    rep.drive, rep.provider, rep.elapsed_ms
                );
                println!("{}", ins_hdr);
                let local_line = format!(
                    "{} files  private={}  logical={}  clone_savings={} ({:.2}x)",
                    rep.local_files,
                    ByteSize::format_binary(rep.local_private_bytes),
                    ByteSize::format_binary(rep.local_logical_bytes),
                    ByteSize::format_binary(rep.clone_savings_bytes),
                    rep.clone_savings_ratio
                );
                println!("  local SSD: {}", local_line);
                let off_line = format!(
                    "{} files  bytes={}  packs={} ({} entries, {:.2}x pack reduction)  est_${:.4}/mo ({})",
                    rep.offloaded_files,
                    ByteSize::format_binary(rep.offloaded_bytes),
                    rep.unique_pack_objects,
                    rep.packed_entries,
                    rep.pack_object_reduction,
                    rep.est_monthly_storage_usd,
                    rep.provider
                );
                println!("  offloaded: {}", off_line);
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
                    let prefix = format!(
                        "   {marker} {:<23} ${:>7.4}/mo (${:>6.2}/36mo) ",
                        p.label, p.est_monthly_usd, p.est_36mo_usd
                    );
                    println!("{prefix}{}", p.egress_note);
                }
                if !rep.categories.is_empty() {
                    println!("  categories (sorted by logical bytes):");
                    for c in &rep.categories {
                        let prefix = format!(
                            "    {:<16} {:>5.1}% (~{:>3}%) {:>9} ",
                            c.category.as_str(),
                            c.byte_share_pct,
                            c.byte_share_pct_5,
                            ByteSize::format_binary(c.total_logical_bytes),
                        );
                        let detail = format!(
                            "(local={} / offloaded={}, {} files)",
                            ByteSize::format_binary(c.local_logical_bytes),
                            ByteSize::format_binary(c.offloaded_bytes),
                            c.total_files
                        );
                        println!("{}{}", prefix, detail);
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
                if rep.unreadable_paths > 0 {
                    println!(
                        "  warning: {} unreadable path(s) skipped (permission denied)",
                        rep.unreadable_paths
                    );
                }
                if let Some(ref hp) = written_html {
                    println!("  html report written: {}", format_display_key(hp, 73));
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
                    let line = format!(
                        "telemetry disabled (wrote telemetry = false to {})",
                        format_display_key(&st.config_path, 72)
                    );
                    println!("{}", line);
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
                    let line = format!(
                        "telemetry enabled in {}{}",
                        format_display_key(&st.config_path, 72),
                        note
                    );
                    println!("{}", line);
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
                    println!("  config:     {}", format_display_key(&st.config_path, 82));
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
                category.as_str(),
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
            if *ttl == 0 || *ttl > 604_800 {
                return Err(error::SwapError::invalid_arg(format!(
                    "--ttl must be between 1 and 604800 seconds (got {ttl})"
                )));
            }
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

pub(crate) fn path_private_size(path: &Path, tiny_fallback: u64) -> u64 {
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
