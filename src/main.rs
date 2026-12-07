mod apfs;
mod auth;
mod bench;
mod compare;
mod config;
mod db;
mod engine;
mod error;
mod hash;
mod mount;
mod onboard;
mod ops;
mod pack;
mod remote;
mod s3mock;
mod scan;
mod size;
mod stub;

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
    },
    /// Enforce budget.hot_cap_bytes down to low_water_bytes (dry-run unless --execute)
    Enforce {
        #[arg(long)]
        execute: bool,
        #[arg(long)]
        max_bytes: Option<String>,
    },
    /// Concurrently restore offloaded files or folders from .offloaded stubs and verify SHA-256
    Pull {
        #[arg(required = true)]
        paths: Vec<String>,
        #[arg(short = 'j', long)]
        concurrency: Option<usize>,
        /// Preview stub count, unique deduped bytes, pack Range count, and disk-floor check without downloading
        #[arg(long)]
        dry_run: bool,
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
    },
    /// One-shot idempotent maintenance: reconcile WAL, sync mirror folders, enforce hot cap, and run local GC
    Auto {
        /// Apply changes (default is dry-run)
        #[arg(long)]
        execute: bool,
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
    /// Export a zero-LIST JSON manifest from local SQLite remote_index and .offloaded stubs
    Manifest {
        #[command(subcommand)]
        action: ManifestAction,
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
    Status,
    /// Store access key, secret key, and endpoint in macOS Keychain reading 3 lines from stdin
    SetKeychain {
        #[arg(long, default_value = "ro")]
        role: String,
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
    Export {
        #[arg(long, value_enum, default_value_t = engine::ManifestFormat::Standard)]
        format: engine::ManifestFormat,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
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
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let code = match rt.block_on(run(cli)) {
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

async fn run(cli: Cli) -> Result<i32> {
    match &cli.cmd {
        Cmd::Init {
            preset,
            name,
            bucket,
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
            let cfg = SwapConfig::from_preset(*preset, &drv_name, &bkt);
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
                        "registered": register,
                    }))?
                );
            } else {
                println!(
                    "initialized {} (drive={}, preset={:?}, bucket={})",
                    can.display(),
                    cfg.drive.name,
                    preset,
                    cfg.backend.bucket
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
                let (cfg, can, _) = load_cfg(&cli)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&cfg)?);
                } else {
                    println!("# effective config from {}", can.display());
                    print!("{}", toml::to_string_pretty(&cfg)?);
                }
                Ok(0)
            }
            ConfigAction::Validate => {
                let (cfg, can, root) = load_cfg(&cli)?;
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
            let (cfg, _, root) = load_cfg(&cli)?;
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
            let (cfg, _, root) = load_cfg(&cli)?;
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
        } => {
            let (cfg, _, root) = load_cfg(&cli)?;
            let rep = engine::run_push(
                &root,
                &cfg,
                paths,
                *execute,
                *evict,
                *pack,
                *force_keep_local,
                *skip_keep,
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
            let (cfg, _, root) = load_cfg(&cli)?;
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
        } => {
            let (cfg, _, root) = load_cfg(&cli)?;
            if *dry_run {
                let rep = ops::run_pull_dry_run(&root, &cfg, paths)?;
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
                    println!(
                        "  host_free={} -> after={}  floor={}  [{}]",
                        ByteSize::format_binary(rep.host_free_bytes),
                        ByteSize::format_binary(rep.free_after_bytes),
                        ByteSize::format_binary(rep.min_host_free_bytes),
                        if rep.within_floor { "OK" } else { "WOULD BREACH FLOOR" }
                    );
                }
                return Ok(0);
            }
            let rep = engine::run_pull(&root, &cfg, paths, *concurrency).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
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
            }
            Ok(if rep.failed == 0 { 0 } else { 1 })
        }

        Cmd::Sync {
            paths,
            execute,
            restore_missing,
            concurrency,
        } => {
            let (cfg, _, root) = load_cfg(&cli)?;
            let rep = ops::run_sync(&root, &cfg, paths, *execute, *restore_missing, *concurrency).await?;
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
            max_bytes,
            stale_secs,
        } => {
            let (cfg, _, root) = load_cfg(&cli)?;
            let mb = max_bytes
                .as_deref()
                .map(ByteSize::from_str)
                .transpose()?
                .map(|b| b.as_u64());
            let rep = ops::run_auto(&root, &cfg, *execute, mb, *stale_secs).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let tag = if rep.execute { "EXECUTE" } else { "DRY-RUN" };
                let sync_msg = match &rep.sync {
                    Some(s) => match &s.push {
                        Some(p) => format!("mirror_uploaded={} ({})", p.uploaded_objects, ByteSize::format_binary(p.uploaded_bytes)),
                        None => "mirror=none".into(),
                    },
                    None => "mirror=off".into(),
                };
                println!(
                    "auto {tag} {}: reconciled={}  {}  enforce_freed={}  gc(pins={}, temp={}, orphans={})  ({:.1} ms)",
                    rep.drive,
                    rep.reconciled.len(),
                    sync_msg,
                    ByteSize::format_binary(rep.enforce.freed_bytes),
                    rep.gc.expired_pins,
                    rep.gc.stale_temp_entries,
                    rep.gc.orphan_hash_rows,
                    rep.elapsed_ms,
                );
            }
            Ok(0)
        }

        Cmd::Gc {
            execute,
            stale_secs,
        } => {
            let (cfg, _, root) = load_cfg(&cli)?;
            let rep = ops::run_gc(&root, &cfg, *execute, *stale_secs)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let tag = if rep.execute { "EXECUTE" } else { "DRY-RUN" };
                println!(
                    "gc {tag} {}: expired_pins={}  stale_temp={} ({})  orphan_hashes={}  wal_checkpointed={}  ({:.1} ms)",
                    rep.drive,
                    rep.expired_pins,
                    rep.stale_temp_entries,
                    ByteSize::format_binary(rep.reclaimed_temp_bytes),
                    rep.orphan_hash_rows,
                    rep.wal_checkpointed,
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
            let (cfg, _, root) = load_cfg(&cli)?;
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
            let (cfg, _, root) = load_cfg(&cli)?;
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
            let (cfg, _, root) = load_cfg(&cli)?;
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
            let (cfg, _, root) = load_cfg(&cli)?;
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
            }
            Ok(0)
        }

        Cmd::Doctor { remote } => {
            let (cfg, can, root) = load_cfg(&cli)?;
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
                let (cfg, _, root) = load_cfg(&cli)?;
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
            let (cfg, _, root) = load_cfg(&cli)?;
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
            let (cfg, _, root) = load_cfg(&cli)?;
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
            let (cfg, _, root) = load_cfg(&cli)?;
            let actions = stub::reconcile_journal(
                &root,
                &cfg.journal_file_path(&root),
                &cfg.drive.stub_suffix,
                !*execute,
            )?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&actions)?);
            } else if actions.is_empty() {
                println!("no unfinished offload transactions");
            } else {
                for a in &actions {
                    println!("{}  {} ({} members)", a.tx_id, a.action, a.members);
                }
            }
            Ok(0)
        }

        Cmd::Mount { action } => {
            let (cfg, can, root) = load_cfg(&cli)?;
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
            let loaded = load_cfg(&cli).ok();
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

        Cmd::Auth { action } => {
            let (cfg, _, _) = load_cfg(&cli)?;
            match action {
                AuthAction::Status => {
                    let ro = auth::check_auth("ro", &cfg.auth.ro, cfg.backend.endpoint.as_deref());
                    let rw = auth::check_auth("rw", &cfg.auth.rw, cfg.backend.endpoint.as_deref());
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({"ro": ro, "rw": rw}))?);
                    } else {
                        for c in [&ro, &rw] {
                            println!(
                                "{:<3} available={:<5} source={} resolved={}{}",
                                c.role,
                                c.available,
                                c.configured_source,
                                c.resolved_from.as_deref().unwrap_or("-"),
                                c.note.as_deref().map(|n| format!(" ({n})")).unwrap_or_default()
                            );
                        }
                    }
                    Ok(if ro.available { 0 } else { 2 })
                }
                AuthAction::SetKeychain { role } => {
                    let spec = match role.as_str() {
                        "ro" => &cfg.auth.ro,
                        "rw" => &cfg.auth.rw,
                        _ => return Err(error::SwapError::refused("--role must be \"ro\" or \"rw\"")),
                    };
                    let pfx = spec
                        .keychain_prefix
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| error::SwapError::refused("keychain_prefix is not set for that role"))?;
                    eprintln!("Enter 3 lines on stdin: ACCESS_KEY_ID, SECRET_ACCESS_KEY, ENDPOINT (https://...)");
                    let mut lines = io::stdin().lock().lines();
                    let ak = lines.next().transpose()?.unwrap_or_default().trim().to_string();
                    let sk = lines.next().transpose()?.unwrap_or_default().trim().to_string();
                    let ep = lines.next().transpose()?.unwrap_or_default().trim().to_string();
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
            }
        }

        Cmd::Schedule { action } => match action {
            ScheduleAction::Print { format } => {
                let (cfg, can, _) = load_cfg(&cli)?;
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
                let (cfg, can, _) = load_cfg(&cli)?;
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
                let (cfg, _, _) = load_cfg(&cli)?;
                let st = onboard::schedule_uninstall(&cfg)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!("schedule uninstalled {} ({})", st.drive, st.platform);
                }
                Ok(0)
            }
            ScheduleAction::Status => {
                let (cfg, _, _) = load_cfg(&cli)?;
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
            ManifestAction::Export { format, output } => {
                let (cfg, _, root) = load_cfg(&cli)?;
                let val = engine::export_manifest(&root, &cfg, *format)?;
                let pretty = serde_json::to_string_pretty(&val)?;
                if let Some(out_p) = output {
                    if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
                        fs::create_dir_all(parent)?;
                    }
                    let tmp = out_p.with_extension("json.tmp");
                    fs::write(&tmp, format!("{pretty}\n"))?;
                    fs::rename(&tmp, out_p)?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "written": out_p.display().to_string(),
                                "format": format!("{format:?}").to_ascii_lowercase(),
                            }))?
                        );
                    } else {
                        println!("wrote manifest to {}", out_p.display());
                    }
                } else {
                    println!("{pretty}");
                }
                Ok(0)
            }
        },

        Cmd::Url { target, ttl } => {
            let (cfg, _, root) = load_cfg(&cli)?;
            let key = engine::resolve_remote_key(&root, &cfg, target)?;
            let url = remote::RemoteClient::presign_get(&cfg, &key, *ttl).await?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "key": key,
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
