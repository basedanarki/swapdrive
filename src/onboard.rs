use crate::apfs::{host_free_bytes, private_bytes};
use crate::auth::check_auth_for_bucket;
use crate::config::{DriveRegistry, Preset, SwapConfig};
use crate::db::StateDb;
#[cfg(target_os = "macos")]
use crate::engine::render_launchd_plist;
use crate::engine::run_verify;
use crate::error::SwapError;
use crate::ops::render_agent_docs;
use crate::size::ByteSize;
use crate::stub::reconcile_journal;
use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

// ---------- Repo Onboarding Analyzer (`swapdrive onboard`) ----------

#[derive(Clone, Debug, Serialize)]
pub struct FolderRecommendation {
    pub path: String,
    pub files: u64,
    pub private_bytes: u64,
    pub logical_bytes: u64,
    pub clone_savings_bytes: u64,
    pub git_tracked_files: u64,
    pub heavy_media_files: u64,
    pub suggested_role: String,
    pub reason: String,
    pub confidence: String,
    pub evidence: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct HumanQuestion {
    pub id: String,
    pub question: String,
    pub recommended: String,
    pub options: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NextStep {
    pub step: String,
    pub command: String,
    pub reason: String,
    pub mutates: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct OnboardReport {
    pub root: String,
    pub drive_name: String,
    pub read_only: bool,
    pub is_empty_repo: bool,
    pub is_git_repo: bool,
    pub backend_kind: String,
    pub detected_harnesses: Vec<String>,
    pub existing_config: Option<String>,
    pub total_private_bytes: u64,
    pub total_logical_bytes: u64,
    pub root_files_count: u64,
    pub root_files_private_bytes: u64,
    pub root_files_logical_bytes: u64,
    pub estimated_offload_bytes: u64,
    pub estimated_mirror_bytes: u64,
    pub estimated_monthly_usd: f64,
    pub estimated_r2_monthly_usd: f64,
    pub suggested_preset: String,
    pub suggested_hot_cap_bytes: u64,
    pub suggested_low_water_bytes: u64,
    pub suggested_mirror_paths: Vec<String>,
    pub suggested_offload_paths: Vec<String>,
    pub suggested_exclude_paths: Vec<String>,
    pub confidence: String,
    pub evidence: Vec<String>,
    pub planned_writes: Vec<String>,
    pub next_steps: Vec<NextStep>,
    pub folders: Vec<FolderRecommendation>,
    pub questions: Vec<HumanQuestion>,
    pub telemetry_disclosure: String,
    pub show_telemetry_notice: bool,
    pub written_config: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied_agent_setup: Option<AgentSetupReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doctor_report: Option<DoctorReport>,
}

const EXCLUDE_DIR_NAMES: &[&str] = &[
    ".git",
    ".swapdrive",
    ".cold",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".cache",
    "dist",
    "build",
    ".turbo",
    ".pytest_cache",
];

const KEEP_DIR_NAMES: &[&str] = &[
    "src",
    "lib",
    "scripts",
    "tests",
    "test",
    "cmd",
    "pkg",
    "internal",
    ".github",
    ".agents",
    ".claude",
    ".cursor",
];

const MIRROR_DIR_HINTS: &[&str] = &[
    "docs",
    "versions",
    "releases",
    "deliverables",
    "final",
    "finals",
    "exports",
    "pilot",
    "season",
    "notes",
    "papers",
    "designs",
];

const OFFLOAD_DIR_HINTS: &[&str] = &[
    "work",
    "scratch",
    "renders",
    "frames",
    "bakeoff",
    "datasets",
    "checkpoints",
    "models",
    "weights",
    "raw",
    "archive",
    "archives",
    "runs",
    "recordings",
    "captures",
    "media",
    "videos",
    "audio",
    "footage",
    "cache",
];

const HEAVY_EXTS: &[&str] = &[
    "mp4", "mov", "mkv", "avi", "webm", "wav", "flac", "aif", "aiff", "mp3", "png", "jpg", "jpeg",
    "exr", "tif", "tiff", "psd", "blend", "fbx", "glb", "parquet", "arrow", "safetensors", "pt",
    "pth", "ckpt", "onnx", "gguf", "bin", "tar", "zip", "gz", "zst", "dmg", "iso", "h5", "npz",
];

fn git_tracked_top_counts(root: &Path) -> (bool, BTreeMap<String, u64>) {
    if !root.join(".git").exists() {
        return (false, BTreeMap::new());
    }
    let out = Command::new("git")
        .args(["-C", &root.to_string_lossy(), "ls-files"])
        .output();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    if let Ok(o) = out {
        if o.status.success() {
            let txt = String::from_utf8_lossy(&o.stdout);
            for line in txt.lines() {
                if let Some((top, _)) = line.split_once('/') {
                    *counts.entry(top.to_string()).or_insert(0) += 1;
                }
            }
        }
    }
    (true, counts)
}

pub fn detect_harnesses(root: &Path) -> Vec<String> {
    let exists_or_sym = |p: PathBuf| fs::symlink_metadata(&p).is_ok();
    let mut out = Vec::new();
    if exists_or_sym(root.join("AGENTS.md")) {
        out.push("agents_md".into());
    }
    if exists_or_sym(root.join("CLAUDE.md")) || exists_or_sym(root.join(".claude")) {
        out.push("claude".into());
    }
    if exists_or_sym(root.join(".agents")) {
        out.push("agent_skills".into());
    }
    if exists_or_sym(root.join(".cursor")) || exists_or_sym(root.join(".cursorrules")) {
        out.push("cursor".into());
    }
    if exists_or_sym(root.join(".github/copilot-instructions.md")) {
        out.push("copilot".into());
    }
    if exists_or_sym(root.join(".codex")) {
        out.push("codex".into());
    }
    if exists_or_sym(root.join(".gitignore")) {
        out.push("gitignore".into());
    }
    out
}

fn scan_subtree_stats(dir: &Path, stub_suffix: &str) -> (u64, u64, u64, u64, u64, u64, Vec<String>) {
    let mut files = 0u64;
    let mut priv_b = 0u64;
    let mut log_b = 0u64;
    let mut heavy = 0u64;
    let mut off_files = 0u64;
    let mut off_bytes = 0u64;
    let mut unreadable_dirs: Vec<String> = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let rd = match fs::read_dir(&d) {
            Ok(r) => r,
            Err(_) => {
                unreadable_dirs.push(d.display().to_string());
                continue;
            }
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let name = ent.file_name();
            let ns = name.to_string_lossy();
            if ns.eq_ignore_ascii_case(".git")
                || ns.eq_ignore_ascii_case(".swapdrive")
                || ns.eq_ignore_ascii_case(".cold")
                || ns.eq_ignore_ascii_case("node_modules")
            {
                continue;
            }
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                stack.push(p);
            } else if md.is_file() {
                if crate::ops::strip_suffix_ci(&ns, stub_suffix).is_some() {
                    off_files += 1;
                    if let Some(st) = crate::stub::OffloadStub::read(&p) {
                        off_bytes = off_bytes.saturating_add(st.bytes);
                    }
                    continue;
                }
                files += 1;
                let lb = md.len();
                let pb = private_bytes(&p, &md, 65_536);
                log_b = log_b.saturating_add(lb);
                priv_b = priv_b.saturating_add(pb);
                if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
                    if HEAVY_EXTS.contains(&ext.to_ascii_lowercase().as_str()) {
                        heavy += 1;
                    }
                }
            }
        }
    }
    (files, priv_b, log_b, heavy, off_files, off_bytes, unreadable_dirs)
}

/// Apply CLI `--gdrive-profile` (accepting either a profile slug or Google account email)
/// to a newly generated `SwapConfig`, auto-selecting the sole logged-in Google account when none was specified.
pub fn apply_gdrive_profile_selection(
    cfg: &mut SwapConfig,
    gdrive_profile: Option<&str>,
) -> Result<()> {
    if cfg.backend.kind != crate::config::BackendKind::Gdrive {
        return Ok(());
    }
    if let Some(raw_primary) = gdrive_profile {
        let clean = crate::gdrive::resolve_profile_name(raw_primary)?;
        cfg.backend.gdrive_profile = Some(clean);
    } else {
        // Smart zero-friction default: if exactly 1 Google profile is logged in, select it automatically.
        let avail = crate::gdrive::list_gdrive_profiles();
        if avail.len() == 1 {
            cfg.backend.gdrive_profile = Some(avail[0].profile.clone());
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn run_onboard(
    root: &Path,
    name_override: Option<&str>,
    bucket_override: Option<&str>,
    preset_override: Option<Preset>,
    write: bool,
    force: bool,
    register: bool,
    extra_mirrors: &[String],
    hot_cap_override: Option<ByteSize>,
    gdrive_profile: Option<&str>,
) -> Result<OnboardReport> {
    run_onboard_inner(
        root,
        name_override,
        bucket_override,
        preset_override,
        write,
        force,
        register,
        extra_mirrors,
        hot_cap_override,
        gdrive_profile,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_onboard_inner(
    root: &Path,
    name_override: Option<&str>,
    bucket_override: Option<&str>,
    preset_override: Option<Preset>,
    write: bool,
    force: bool,
    register: bool,
    extra_mirrors: &[String],
    hot_cap_override: Option<ByteSize>,
    gdrive_profile: Option<&str>,
    preflight_agent_setup: bool,
) -> Result<OnboardReport> {
    let raw_root_str = root.to_string_lossy();
    if raw_root_str.trim().is_empty() {
        return Err(SwapError::invalid_arg(
            "onboard target path must not be empty or whitespace-only",
        ));
    }
    if crate::apfs::has_windows_drive_prefix(&raw_root_str) {
        return Err(SwapError::refused(format!(
            "onboard target {:?} uses a drive-letter prefix (pass a real directory path)",
            root.display()
        )));
    }
    let root_abs = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(root)
    };
    let root_can = if let Ok(c) = root_abs.canonicalize() {
        c
    } else {
        let norm = crate::ops::normalize_path_best_effort(&root_abs);
        let mut tail = Vec::new();
        let mut cur = norm.as_path();
        let mut resolved = norm.clone();
        loop {
            if cur.exists() {
                if let Ok(c) = cur.canonicalize() {
                    let mut out = c;
                    for seg in tail.into_iter().rev() {
                        out.push(seg);
                    }
                    resolved = out;
                }
                break;
            }
            match (cur.file_name(), cur.parent()) {
                (Some(name), Some(parent)) => {
                    tail.push(name.to_os_string());
                    cur = parent;
                }
                _ => break,
            }
        }
        resolved
    };
    match fs::symlink_metadata(&root_can) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(SwapError::refused(format!(
                    "onboard target {} is a symlink; pass a real directory path",
                    root_can.display()
                )));
            }
            if !md.is_dir() {
                return Err(SwapError::invalid_arg(format!(
                    "onboard target {} is not a directory; pass a directory path",
                    root_can.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(SwapError::invalid_arg(format!(
                "onboard target directory does not exist: {}",
                root_can.display()
            )));
        }
        Err(e) => {
            return Err(anyhow::Error::new(e)
                .context(format!("cannot inspect onboard target {}", root_can.display())));
        }
    }
    if let Some(n) = name_override {
        crate::config::validate_drive_name(n)?;
    }
    let slug = name_override
        .map(String::from)
        .unwrap_or_else(|| {
            let raw = root_can
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("project");
            crate::config::sanitize_slug(raw)
        });
    let (is_git, tracked_map) = git_tracked_top_counts(&root_can);
    let harnesses = detect_harnesses(&root_can);
    let existing_cfg = if root_can.join("swapdrive.toml").is_file() {
        Some("swapdrive.toml".to_string())
    } else if root_can.join("cold.toml").is_file() {
        Some("cold.toml".to_string())
    } else {
        None
    };
    let enclosing_cfg: Option<PathBuf> = if existing_cfg.is_none() {
        let mut found = None;
        let mut cur = root_can.parent();
        while let Some(dir) = cur {
            let sd = dir.join("swapdrive.toml");
            if sd.is_file() {
                found = Some(sd);
                break;
            }
            let cd = dir.join("cold.toml");
            if cd.is_file() {
                found = Some(cd);
                break;
            }
            cur = dir.parent();
        }
        found
    } else {
        None
    };
    let direct_loaded = existing_cfg.as_deref().and_then(|name| {
        SwapConfig::load_with_overrides(&root_can.join(name), &[])
            .ok()
            .map(|(c, _)| c)
    });
    let enclosing_loaded = enclosing_cfg.as_deref().and_then(|p| {
        SwapConfig::load_with_overrides(p, &[])
            .ok()
            .map(|(c, _)| c)
    });
    let slug = if name_override.is_none() {
        direct_loaded
            .as_ref()
            .map(|c| c.drive.name.clone())
            .unwrap_or(slug)
    } else {
        slug
    };

    let mut folders = Vec::new();
    let mut total_priv = 0u64;
    let mut total_log = 0u64;
    let mut root_files_count = 0u64;
    let mut root_files_priv = 0u64;
    let mut root_files_log = 0u64;
    let mut root_stubs_count = 0u64;
    let mut root_stubs_log = 0u64;
    let mut est_offload = 0u64;
    let mut est_offload_priv = 0u64;
    let mut est_mirror = 0u64;
    let mut sug_mirror = Vec::new();
    let mut sug_offload = Vec::new();
    let mut sug_offload_hot = Vec::new();
    let mut sug_exclude = Vec::new();
    let mut unreadable_subdirs: Vec<String> = Vec::new();
    let stub_suffix = direct_loaded
        .as_ref()
        .or(enclosing_loaded.as_ref())
        .map(|c| c.drive.stub_suffix.as_str())
        .unwrap_or(".offloaded");

    if root_can.exists() {
        let rd = fs::read_dir(&root_can).map_err(|e| {
            anyhow::Error::new(e).context(format!("cannot read directory {}", root_can.display()))
        })?;
        for ent in rd.flatten() {
            let p = ent.path();
            let name = ent.file_name().to_string_lossy().into_owned();
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_file() {
                if name == "swapdrive.toml" || name == "cold.toml" || name.starts_with('.') {
                    continue;
                }
                if crate::ops::strip_suffix_ci(&name, stub_suffix).is_some() {
                    if let Some(st) = crate::stub::OffloadStub::read(&p) {
                        root_stubs_count += 1;
                        root_stubs_log = root_stubs_log.saturating_add(st.bytes);
                        total_log = total_log.saturating_add(st.bytes);
                        est_offload = est_offload.saturating_add(st.bytes);
                    }
                    continue;
                }
                let lb = md.len();
                let pb = private_bytes(&p, &md, 4096);
                root_files_count += 1;
                root_files_priv = root_files_priv.saturating_add(pb);
                root_files_log = root_files_log.saturating_add(lb);
                total_priv = total_priv.saturating_add(pb);
                total_log = total_log.saturating_add(lb);
                continue;
            }
            if !md.is_dir() {
                continue;
            }
            if name == ".git" || name == ".swapdrive" || name == ".cold" {
                continue;
            }
            let low = name.to_ascii_lowercase();
            if EXCLUDE_DIR_NAMES.contains(&low.as_str()) {
                let clean_name = crate::error::escape_path_controls(&name);
                sug_exclude.push(clean_name.clone());
                folders.push(FolderRecommendation {
                    path: clean_name,
                    files: 0,
                    private_bytes: 0,
                    logical_bytes: 0,
                    clone_savings_bytes: 0,
                    git_tracked_files: 0,
                    heavy_media_files: 0,
                    suggested_role: "exclude".into(),
                    reason: "rebuildable dependencies or build cache (excluded by default)".into(),
                    confidence: "high".into(),
                    evidence: "matched built-in cache/dependency directory name (not scanned)".into(),
                });
                continue;
            }
            let (local_files, priv_b, local_log_b, heavy, off_files, off_bytes, sub_unreadable) =
                scan_subtree_stats(&p, stub_suffix);
            let folder_had_unreadable = !sub_unreadable.is_empty();
            for u in sub_unreadable {
                let rel_u = Path::new(&u)
                    .strip_prefix(&root_can)
                    .map(|r| r.display().to_string())
                    .unwrap_or(u);
                unreadable_subdirs.push(crate::error::escape_path_controls(&rel_u));
            }
            let files = local_files.saturating_add(off_files);
            let log_b = local_log_b.saturating_add(off_bytes);
            let tracked = tracked_map.get(&name).copied().unwrap_or(0);
            total_priv = total_priv.saturating_add(priv_b);
            total_log = total_log.saturating_add(log_b);

            let (role, reason, confidence): (&str, String, &str) =
                if extra_mirrors.iter().any(|m| m.trim_end_matches('/') == name) {
                    ("mirror", "explicitly requested mirror backup folder".into(), "high")
                } else if off_files > 0 {
                    (
                        "offload",
                        format!(
                            "contains {off_files} offloaded stub(s) ({} offloaded); managed cold tier",
                            ByteSize::format_binary(off_bytes)
                        ),
                        "high",
                    )
                } else if KEEP_DIR_NAMES.contains(&low.as_str()) && priv_b < (50 << 20) {
                    ("keep", "source or tooling directory (< 50 MiB)".into(), "high")
                } else if OFFLOAD_DIR_HINTS.contains(&low.as_str()) && priv_b >= (10 << 20) {
                    (
                        "offload",
                        "heavy scratch/media/dataset folder; offload to .offloaded stubs".into(),
                        "high",
                    )
                } else if MIRROR_DIR_HINTS.contains(&low.as_str()) && priv_b > 0 {
                    (
                        "mirror",
                        "deliverables/docs/versions folder; mirror backup without eviction".into(),
                        "high",
                    )
                } else if priv_b >= (100 << 20) && heavy > 0 && tracked == 0 {
                    (
                        "offload",
                        "untracked heavy binary/media directory (>= 100 MiB)".into(),
                        "high",
                    )
                } else if priv_b >= (250 << 20) {
                    (
                        "offload",
                        "large directory (>= 250 MiB) suitable for hot/cold tiering".into(),
                        "medium",
                    )
                } else {
                    ("keep", "small working directory kept hot locally".into(), "medium")
                };

            match role {
                "mirror" => {
                    est_mirror = est_mirror.saturating_add(priv_b);
                    sug_mirror.push(name.clone());
                }
                "offload" => {
                    est_offload = est_offload.saturating_add(priv_b).saturating_add(off_bytes);
                    est_offload_priv = est_offload_priv.saturating_add(priv_b);
                    sug_offload.push(name.clone());
                    if priv_b > 0 {
                        sug_offload_hot.push(name.clone());
                    }
                }
                _ => {}
            }

            let confidence = if folder_had_unreadable {
                "low"
            } else {
                confidence
            };
            let ev = if folder_had_unreadable {
                format!(
                    "{files} files, {} private (incomplete: unreadable subdirectory skipped due to permission denied)",
                    ByteSize::format_binary(priv_b)
                )
            } else if off_files > 0 {
                format!(
                    "{local_files} local + {off_files} offloaded files, {} private ({} offloaded), {tracked} git-tracked",
                    ByteSize::format_binary(priv_b),
                    ByteSize::format_binary(off_bytes),
                )
            } else {
                format!(
                    "{files} files, {} private, {tracked} git-tracked, {heavy} heavy binary/media",
                    ByteSize::format_binary(priv_b)
                )
            };
            folders.push(FolderRecommendation {
                path: crate::error::escape_path_controls(&name),
                files,
                private_bytes: priv_b,
                logical_bytes: log_b,
                clone_savings_bytes: local_log_b.saturating_sub(priv_b),
                git_tracked_files: tracked,
                heavy_media_files: heavy,
                suggested_role: role.into(),
                reason,
                confidence: confidence.into(),
                evidence: ev,
            });
        }
    }
    folders.sort_by_key(|b| std::cmp::Reverse(b.private_bytes.max(b.logical_bytes)));

    let non_excluded_dirs = folders
        .iter()
        .filter(|f| f.suggested_role != "exclude")
        .count();
    let is_empty_repo = total_priv == 0
        && total_log == 0
        && root_files_count == 0
        && root_stubs_count == 0
        && non_excluded_dirs == 0;

    let preview_ref = direct_loaded
        .as_ref()
        .or(if write { None } else { enclosing_loaded.as_ref() });
    let preset = preset_override.unwrap_or_else(|| {
        if let Some(ex) = preview_ref {
            match ex.backend.kind {
                crate::config::BackendKind::Local => return Preset::Local,
                crate::config::BackendKind::Gdrive => return Preset::Gdrive,
                _ => {}
            }
            match ex.layout.mode {
                crate::config::LayoutMode::Cas => return Preset::Research,
                crate::config::LayoutMode::CasNamed => return Preset::Clips,
                _ => {}
            }
            if matches!(ex.layout.pack_compression, crate::config::PackCompression::Zstd) {
                return Preset::Archive;
            }
        }
        let total_heavy: u64 = folders.iter().map(|f| f.heavy_media_files).sum();
        if total_heavy > 50 {
            Preset::Media
        } else if est_offload > (2 << 30) {
            Preset::Research
        } else {
            Preset::Media
        }
    });

    let preset_str = format!("{preset:?}").to_ascii_lowercase();
    let preset_backend_kind = match preset {
        Preset::Local => crate::config::BackendKind::Local,
        Preset::Gdrive => crate::config::BackendKind::Gdrive,
        _ => crate::config::BackendKind::R2,
    };
    if let Some(b) = bucket_override {
        crate::config::validate_bucket_name(b, preset_backend_kind)?;
    }
    let bucket_name = bucket_override
        .map(String::from)
        .or_else(|| direct_loaded.as_ref().map(|c| c.backend.bucket.clone()))
        .unwrap_or_else(|| crate::config::default_bucket_for_slug(preset, &slug));
    let preview_cfg = if preset_override.is_none() {
        preview_ref
            .cloned()
            .unwrap_or_else(|| SwapConfig::from_preset(preset, &slug, &bucket_name))
    } else {
        SwapConfig::from_preset(preset, &slug, &bucket_name)
    };
    let backend_kind = match preview_cfg.backend.kind {
        crate::config::BackendKind::R2 => "r2",
        crate::config::BackendKind::S3 => "s3",
        crate::config::BackendKind::Local => "local",
        crate::config::BackendKind::Gdrive => "gdrive",
    }
    .to_string();

    let keep_plus_mirror = total_priv.saturating_sub(est_offload_priv);
    let suggested_cap = hot_cap_override
        .map(|b| b.as_u64())
        .unwrap_or_else(|| {
            if is_empty_repo {
                0
            } else {
                let headroom = keep_plus_mirror.saturating_mul(15) / 10;
                headroom.clamp(4 << 30, 32 << 30)
            }
        });
    let suggested_low = (suggested_cap * 75) / 100;
    let est_remote = est_offload.saturating_add(est_mirror);
    let est_r2_usd = ((est_remote as f64) / 1_000_000_000.0) * 0.015;
    let est_monthly_usd =
        ((est_remote as f64) / 1_000_000_000.0) * preview_cfg.backend.storage_usd_per_gb_month;

    let confidence = if is_empty_repo || !unreadable_subdirs.is_empty() {
        "low"
    } else if !sug_offload.is_empty() || !sug_mirror.is_empty() || est_offload > 0 {
        "high"
    } else {
        "medium"
    }
    .to_string();

    let mut evidence = Vec::new();
    if !unreadable_subdirs.is_empty() {
        unreadable_subdirs.sort();
        unreadable_subdirs.dedup();
        let shown: Vec<&str> = unreadable_subdirs.iter().take(5).map(String::as_str).collect();
        let noun = if unreadable_subdirs.len() == 1 {
            "subdirectory"
        } else {
            "subdirectories"
        };
        evidence.push(format!(
            "Warning: skipped {} unreadable {noun} (permission denied): {}.",
            unreadable_subdirs.len(),
            shown.join(", ")
        ));
    }
    if is_empty_repo {
        evidence.push(
            "Repository has 0 non-excluded files; hot cap is set to 0 B until data exists.".into(),
        );
    } else {
        evidence.push(format!(
            "Scanned {} folder(s) and {} top-level file(s) totaling {} private ({} logical).",
            non_excluded_dirs,
            root_files_count,
            ByteSize::format_binary(total_priv),
            ByteSize::format_binary(total_log)
        ));
    }
    if root_files_count > 0 {
        evidence.push(format!(
            "Top-level files ({} files, {}) stay local by default unless explicitly pushed.",
            root_files_count,
            ByteSize::format_binary(root_files_priv)
        ));
    }
    if root_stubs_count > 0 {
        evidence.push(format!(
            "Detected {} top-level .offloaded stub(s) representing {} already offloaded.",
            root_stubs_count,
            ByteSize::format_binary(root_stubs_log)
        ));
    }
    if !sug_exclude.is_empty() {
        evidence.push(format!(
            "Excluded {} cache/dependency folder(s) without scanning: {}.",
            sug_exclude.len(),
            sug_exclude.join(", ")
        ));
    }
    if is_git {
        evidence.push("Git repository detected; tracked source folders default to keep.".into());
    }
    if let Some(ref ex) = existing_cfg {
        if write {
            evidence.push(format!(
                "Overwrote existing config ({ex}; backend={backend_kind})."
            ));
        } else {
            evidence.push(format!(
                "Existing config detected ({ex}; backend={backend_kind}); use `swapdrive doctor` to audit it or pass --force to overwrite it."
            ));
        }
    } else if let Some(ref enc) = enclosing_cfg {
        if write {
            evidence.push(format!(
                "Created nested drive config inside enclosing SwapDrive drive ({}).",
                enc.display()
            ));
        } else {
            evidence.push(format!(
                "Folder is already inside an enclosing SwapDrive drive ({}); manage it from the drive root.",
                enc.display()
            ));
        }
    }

    let mut questions = Vec::new();
    if !sug_offload_hot.is_empty() {
        questions.push(HumanQuestion {
            id: "offload_folders".into(),
            question: format!(
                "Offload heavy folders ({}) totaling {} to .offloaded stubs?",
                sug_offload_hot.join(", "),
                ByteSize::format_binary(est_offload_priv)
            ),
            recommended: "Yes, offload with --skip-keep".into(),
            options: vec![
                "Yes, offload with --skip-keep".into(),
                "Mirror backup only (no eviction)".into(),
                "Choose specific subfolders".into(),
            ],
        });
    }
    questions.push(HumanQuestion {
        id: "mirror_folders".into(),
        question: if sug_mirror.is_empty() {
            format!(
                "Which folders should stay local and back up mirrored to {} without eviction?",
                backend_kind
            )
        } else {
            format!(
                "Back up mirrored {} ({}) to {} without ever evicting them?",
                sug_mirror.join(", "),
                ByteSize::format_binary(est_mirror),
                backend_kind
            )
        },
        recommended: if sug_mirror.is_empty() {
            "None for now".into()
        } else {
            format!("Mirror {}", sug_mirror.join(", "))
        },
        options: if sug_mirror.is_empty() {
            if is_empty_repo {
                vec![
                    "None for now (add mirror_paths later)".into(),
                    "Choose folders to mirror once files exist".into(),
                ]
            } else {
                vec![
                    "None for now (add mirror_paths later)".into(),
                    "Pick folders to mirror with --mirror <dir>".into(),
                ]
            }
        } else {
            vec![
                "Use recommended mirror_paths".into(),
                "Add more deliverables/docs folders".into(),
                "Offload-only (no mirror folders)".into(),
            ]
        },
    });
    if is_empty_repo {
        questions.push(HumanQuestion {
            id: "automation".into(),
            question: "Repository is currently empty; run manual dry-runs before installing a background timer?".into(),
            recommended: "Manual runs first (add files and re-run onboard before scheduling)".into(),
            options: vec![
                "Manual runs first (add files and re-run onboard before scheduling)".into(),
                "Write config now and tune hot_cap_bytes later".into(),
            ],
        });
    } else {
        questions.push(HumanQuestion {
            id: "automation".into(),
            question: format!(
                "Enable automatic background maintenance (`swapdrive auto --execute`, hot cap {}, low water {})?",
                ByteSize::format_binary(suggested_cap),
                ByteSize::format_binary(suggested_low),
            ),
            recommended: "Yes, install launchd/systemd timer (every 6h)".into(),
            options: vec![
                "Yes, install launchd/systemd timer (every 6h)".into(),
                "Manual runs only (no background timer)".into(),
            ],
        });
    }

    let write_blocked = !write && !force && (enclosing_cfg.is_some() || existing_cfg.is_some());
    let mut planned_writes = if write_blocked {
        Vec::new()
    } else {
        vec![root_can.join("swapdrive.toml").display().to_string()]
    };
    if register && !planned_writes.is_empty() {
        planned_writes.push(DriveRegistry::path().display().to_string());
    }

    let mut written_config = None;
    if write {
        if let Some(ref enc) = enclosing_cfg {
            if !force {
                return Err(SwapError::refused(format!(
                    "{} is already inside an existing SwapDrive drive ({}); manage it from the drive root, or pass --force only if you intentionally want a nested drive",
                    root_can.display(),
                    enc.display()
                )));
            }
        }
        let out_path = root_can.join("swapdrive.toml");
        check_no_symlink_under(&root_can, &out_path)?;
        if out_path.exists() && !force {
            return Err(SwapError::refused(
                "swapdrive.toml already exists; pass --force to overwrite",
            ));
        }
        let mut cfg = SwapConfig::from_preset(preset, &slug, &bucket_name);
        apply_gdrive_profile_selection(&mut cfg, gdrive_profile)?;
        if is_empty_repo && hot_cap_override.is_none() {
            cfg.budget.enabled = false;
            cfg.budget.hot_cap_bytes = ByteSize(0);
            cfg.budget.low_water_bytes = ByteSize(0);
        } else {
            cfg.budget.hot_cap_bytes = ByteSize(suggested_cap);
            cfg.budget.low_water_bytes = ByteSize(suggested_low);
        }
        cfg.budget.mirror_paths = sug_mirror.clone();
        if !sug_offload.is_empty() {
            cfg.layout.pack_globs = sug_offload.iter().map(|d| format!("{d}/**")).collect();
        }
        for ex in &sug_exclude {
            if !cfg.scan.exclude_paths.contains(ex) {
                cfg.scan.exclude_paths.push(ex.clone());
            }
        }
        cfg.validate().map_err(|e| {
            if e.chain().any(|c| c.downcast_ref::<SwapError>().is_some()) {
                e
            } else {
                SwapError::invalid_arg(format!("{e:#}"))
            }
        })?;
        let mut reg_opt = if register {
            Some(DriveRegistry::load()?)
        } else {
            None
        };
        if preflight_agent_setup {
            let auto_harnesses =
                resolve_agent_setup_harnesses(&root_can, &["auto".to_string()])?;
            preflight_agent_setup_targets(&root_can, &cfg.drive.name, &auto_harnesses)?;
        }
        let body = format!(
            "# swapdrive.toml - generated by `swapdrive onboard` (preset: {preset_str})\n# Docs: https://github.com/basedanarki/swapdrive\n\n{}",
            toml::to_string_pretty(&cfg)?
        );
        crate::apfs::write_file_atomic_nofollow(&out_path, body.as_bytes())?;
        if let Some(ref mut reg) = reg_opt {
            reg.drives
                .insert(cfg.drive.name.clone(), out_path.display().to_string());
            reg.save()?;
        }
        written_config = Some(out_path.display().to_string());
    }

    let shell_arg = crate::error::shell_quote;
    let shell_path = crate::error::shell_quote_path;
    let q_bucket = shell_arg(&bucket_name);
    let raw_target = root
        .to_string_lossy()
        .trim_end_matches('/')
        .to_string();
    let is_other_dir = !raw_target.is_empty()
        && raw_target != "."
        && std::env::current_dir()
            .ok()
            .and_then(|c| c.canonicalize().ok())
            .is_none_or(|cwd| cwd != root_can);
    let target_pos = if is_other_dir {
        format!(" {}", shell_path(&raw_target))
    } else {
        String::new()
    };
    let cfg_file_for_cmds = if write {
        "swapdrive.toml"
    } else {
        existing_cfg.as_deref().unwrap_or("swapdrive.toml")
    };
    let cfg_flag = if !write && existing_cfg.is_none() {
        if let Some(ref enc) = enclosing_cfg {
            format!(" -c {}", shell_path(&enc.display().to_string()))
        } else if is_other_dir {
            let joined = format!("{raw_target}/{cfg_file_for_cmds}");
            format!(" -c {}", shell_path(&joined))
        } else {
            String::new()
        }
    } else if is_other_dir {
        let joined = format!("{raw_target}/{cfg_file_for_cmds}");
        format!(" -c {}", shell_path(&joined))
    } else {
        String::new()
    };

    let mut next_steps = Vec::new();
    if !write {
        if let Some(ref ex) = existing_cfg {
            let mut replace_cmd = format!(
                "swapdrive onboard{target_pos} --preset {preset_str} --bucket {q_bucket} --apply --force"
            );
            if let Some(gp) = gdrive_profile {
                replace_cmd.push_str(&format!(" --gdrive-profile {}", shell_arg(gp)));
            }
            next_steps.push(NextStep {
                step: "audit_existing".into(),
                command: format!("swapdrive doctor{cfg_flag}"),
                reason: format!("Audit existing {ex}, auth, gitignore, and agent harnesses"),
                mutates: false,
            });
            next_steps.push(NextStep {
                step: "replace_setup".into(),
                command: replace_cmd,
                reason: format!(
                    "Overwrite existing {ex}, register drive, wire agent docs, and run doctor"
                ),
                mutates: true,
            });
        } else if let Some(ref enc) = enclosing_cfg {
            let parent_root = enc.parent().unwrap_or(&root_can);
            let enc_doc_cmd = if backend_kind == "local" {
                format!("swapdrive doctor{cfg_flag}")
            } else {
                format!("swapdrive doctor --remote{cfg_flag}")
            };
            next_steps.push(NextStep {
                step: "use_enclosing_drive".into(),
                command: enc_doc_cmd,
                reason: format!(
                    "This folder is already inside an enclosing SwapDrive drive at {}; manage it from the parent drive root",
                    crate::error::escape_path_controls(&parent_root.display().to_string())
                ),
                mutates: false,
            });
        } else {
            let mut apply_cmd = format!(
                "swapdrive onboard{target_pos} --preset {preset_str} --bucket {q_bucket} --apply"
            );
            if let Some(gp) = gdrive_profile {
                apply_cmd.push_str(&format!(" --gdrive-profile {}", shell_arg(gp)));
            }
            next_steps.push(NextStep {
                step: "apply_setup".into(),
                command: apply_cmd,
                reason: "Write swapdrive.toml, register drive, wire agent docs, and run doctor"
                    .into(),
                mutates: true,
            });
        }
    }
    match backend_kind.as_str() {
        "gdrive" => next_steps.push(NextStep {
            step: "connect_auth".into(),
            command: "swapdrive auth login gdrive".into(),
            reason: "Connect sandboxed Google Drive OAuth profile (skip if already logged in)".into(),
            mutates: true,
        }),
        "r2" | "s3" => next_steps.push(NextStep {
            step: "check_auth".into(),
            command: format!("swapdrive auth status{cfg_flag}"),
            reason: "Verify read-only and read-write R2/S3 credentials before remote operations".into(),
            mutates: false,
        }),
        _ => {}
    }
    if write {
        next_steps.push(NextStep {
            step: "wire_agents".into(),
            command: format!("swapdrive agent setup --write{cfg_flag}"),
            reason: "Update AGENTS.md, skills, and .gitignore for coding agents".into(),
            mutates: true,
        });
    }
    let verify_cmd = if backend_kind == "local" {
        format!("swapdrive doctor{cfg_flag}")
    } else {
        format!("swapdrive doctor --remote{cfg_flag}")
    };
    if !next_steps.iter().any(|s| s.command == verify_cmd) {
        next_steps.push(NextStep {
            step: "verify_ready".into(),
            command: verify_cmd,
            reason: if backend_kind == "local" {
                "Confirm config, gitignore, disk floor, WAL, and stubs".into()
            } else {
                "Confirm config, auth, gitignore, disk floor, and remote bucket connectivity".into()
            },
            mutates: false,
        });
    }
    if !is_empty_repo {
        next_steps.push(NextStep {
            step: "preview_plan".into(),
            command: if !sug_mirror.is_empty() {
                format!("swapdrive sync{cfg_flag}")
            } else {
                format!("swapdrive plan{cfg_flag}")
            },
            reason: "Dry-run preview before uploading or evicting any files".into(),
            mutates: false,
        });
    }

    let tel_st = crate::telemetry::telemetry_status();
    let show_telemetry_notice = tel_st.enabled && !tel_st.notice_shown;
    if show_telemetry_notice {
        crate::telemetry::mark_notice_disclosed();
    }

    let report_existing_cfg = existing_cfg.or_else(|| {
        enclosing_cfg
            .as_ref()
            .map(|p| format!("enclosing drive: {}", p.display()))
    });

    Ok(OnboardReport {
        root: root_can.display().to_string(),
        drive_name: slug,
        read_only: !write,
        is_empty_repo,
        is_git_repo: is_git,
        backend_kind,
        detected_harnesses: harnesses,
        existing_config: report_existing_cfg,
        total_private_bytes: total_priv,
        total_logical_bytes: total_log,
        root_files_count,
        root_files_private_bytes: root_files_priv,
        root_files_logical_bytes: root_files_log,
        estimated_offload_bytes: est_offload,
        estimated_mirror_bytes: est_mirror,
        estimated_monthly_usd: (est_monthly_usd * 10_000.0).round() / 10_000.0,
        estimated_r2_monthly_usd: (est_r2_usd * 10_000.0).round() / 10_000.0,
        suggested_preset: preset_str,
        suggested_hot_cap_bytes: suggested_cap,
        suggested_low_water_bytes: suggested_low,
        suggested_mirror_paths: sug_mirror,
        suggested_offload_paths: sug_offload,
        suggested_exclude_paths: sug_exclude,
        confidence,
        evidence,
        planned_writes,
        next_steps,
        folders,
        questions,
        telemetry_disclosure: crate::telemetry::NOTICE_LINE.to_string(),
        show_telemetry_notice,
        written_config,
        applied_agent_setup: None,
        doctor_report: None,
    })
}

/// One-shot guided onboarding apply: writes `swapdrive.toml`, registers the drive,
/// configures detected AI agent harnesses (`agent setup --write`), and runs `doctor`.
#[allow(clippy::too_many_arguments)]
pub async fn run_onboard_apply(
    root: &Path,
    name_override: Option<&str>,
    bucket_override: Option<&str>,
    preset_override: Option<Preset>,
    force: bool,
    extra_mirrors: &[String],
    hot_cap_override: Option<ByteSize>,
    gdrive_profile: Option<&str>,
) -> Result<OnboardReport> {
    let mut rep = run_onboard_inner(
        root,
        name_override,
        bucket_override,
        preset_override,
        true,
        force,
        true,
        extra_mirrors,
        hot_cap_override,
        gdrive_profile,
        true,
    )?;
    let cfg_path = PathBuf::from(
        rep.written_config
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("onboard --apply did not produce swapdrive.toml"))?,
    );
    let (cfg, can) = SwapConfig::load_with_overrides(&cfg_path, &[])?;
    let root_can = cfg.resolve_root(&can);
    let agent_rep = run_agent_setup(&root_can, &cfg, &["auto".to_string()], true, force)?;
    for wp in &agent_rep.written_paths {
        if !rep.planned_writes.contains(wp) {
            rep.planned_writes.push(wp.clone());
        }
    }
    let doc_rep = run_doctor(&root_can, &cfg, &can, false).await?;
    let local_healthy = rep.backend_kind == "local" && doc_rep.healthy;
    rep.applied_agent_setup = Some(agent_rep);
    rep.doctor_report = Some(doc_rep);
    rep.next_steps.retain(|s| s.step != "wire_agents");
    if local_healthy {
        rep.next_steps.retain(|s| s.step != "verify_ready");
    }
    Ok(rep)
}

// ---------- Multi-Harness Agent Setup (`swapdrive agent setup`) ----------

const MARK_START: &str = "<!-- swapdrive:start -->";
const MARK_END: &str = "<!-- swapdrive:end -->";

fn upsert_marked_block(existing: &str, block: &str) -> String {
    let wrapped = format!("{MARK_START}\n{block}\n{MARK_END}\n");
    if let (Some(s), Some(e)) = (existing.find(MARK_START), existing.find(MARK_END)) {
        if e > s {
            let mut out = String::with_capacity(existing.len() + wrapped.len());
            out.push_str(&existing[..s]);
            out.push_str(&wrapped);
            let after = &existing[e + MARK_END.len()..];
            out.push_str(after.strip_prefix('\n').unwrap_or(after));
            return out;
        }
    }
    let mut out = existing.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&wrapped);
    out
}

#[derive(Clone, Debug, Serialize)]
pub struct AgentSetupReport {
    pub drive: String,
    pub detected_harnesses: Vec<String>,
    pub targets: Vec<String>,
    pub written_paths: Vec<String>,
    pub agents_md_snippet: String,
    pub skill_md: String,
}

fn check_no_symlink_under(root: &Path, target: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(target) {
        if md.file_type().is_symlink() {
            return Err(SwapError::refused(format!(
                "refusing to write symlinked path: {}",
                target.display()
            )));
        }
    }
    if let Ok(rel) = target.strip_prefix(root) {
        let mut cur = root.to_path_buf();
        for comp in rel.components() {
            cur.push(comp.as_os_str());
            if let Ok(md) = fs::symlink_metadata(&cur) {
                if md.file_type().is_symlink() {
                    return Err(SwapError::refused(format!(
                        "refusing to write through symlinked path component: {}",
                        cur.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

const VALID_HARNESSES: &[&str] = &[
    "auto",
    "agents",
    "claude",
    "cursor",
    "copilot",
    "skill",
    "gitignore",
];

fn resolve_agent_setup_harnesses(root: &Path, harnesses_arg: &[String]) -> Result<HashSet<String>> {
    let mut normalized = Vec::with_capacity(harnesses_arg.len());
    for raw in harnesses_arg {
        let low = raw.trim().to_ascii_lowercase();
        if !VALID_HARNESSES.contains(&low.as_str()) {
            return Err(SwapError::invalid_arg(format!(
                "unknown harness {raw:?}; expected one of: {}",
                VALID_HARNESSES.join(", ")
            )));
        }
        normalized.push(low);
    }
    let want_auto = normalized.is_empty() || normalized.iter().any(|h| h == "auto");
    let mut chosen: HashSet<String> = HashSet::new();
    if want_auto {
        let exists_or_sym = |p: PathBuf| fs::symlink_metadata(&p).is_ok();
        chosen.insert("agents".to_string());
        chosen.insert("skill".to_string());
        chosen.insert("gitignore".to_string());
        if exists_or_sym(root.join("CLAUDE.md")) || exists_or_sym(root.join(".claude")) {
            chosen.insert("claude".to_string());
        }
        if exists_or_sym(root.join(".cursor")) || exists_or_sym(root.join(".cursorrules")) {
            chosen.insert("cursor".to_string());
        }
        if exists_or_sym(root.join(".github/copilot-instructions.md")) {
            chosen.insert("copilot".to_string());
        }
    }
    for h in normalized {
        if h != "auto" {
            chosen.insert(h);
        }
    }
    Ok(chosen)
}

fn preflight_agent_setup_targets(
    root: &Path,
    drive_name: &str,
    chosen: &HashSet<String>,
) -> Result<()> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if chosen.contains("skill") {
        paths.push(root.join(format!(".agents/skills/{drive_name}-swapdrive/SKILL.md")));
    }
    if chosen.contains("agents") {
        paths.push(root.join("AGENTS.md"));
    }
    if chosen.contains("claude") {
        paths.push(root.join("CLAUDE.md"));
    }
    if chosen.contains("cursor") {
        paths.push(root.join(".cursor/rules/swapdrive.mdc"));
    }
    if chosen.contains("copilot") {
        paths.push(root.join(".github/copilot-instructions.md"));
    }
    if chosen.contains("gitignore") {
        paths.push(root.join(".gitignore"));
    }
    for p in &paths {
        check_no_symlink_under(root, p)?;
        if let Ok(md) = fs::symlink_metadata(p) {
            if md.is_dir() {
                return Err(SwapError::refused(format!(
                    "refusing to write harness file over directory: {}",
                    p.display()
                )));
            }
        }
        if let Ok(rel) = p.strip_prefix(root) {
            if let Some(parent_rel) = rel.parent() {
                let mut cur = root.to_path_buf();
                for comp in parent_rel.components() {
                    cur.push(comp.as_os_str());
                    if let Ok(md) = fs::symlink_metadata(&cur) {
                        if !md.is_dir() {
                            return Err(SwapError::refused(format!(
                                "refusing to write harness file through non-directory path component: {}",
                                cur.display()
                            )));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn run_agent_setup(
    root: &Path,
    cfg: &SwapConfig,
    harnesses_arg: &[String],
    write: bool,
    force: bool,
) -> Result<AgentSetupReport> {
    let detected = detect_harnesses(root);
    let (snippet, skill) = render_agent_docs(cfg);
    let chosen = resolve_agent_setup_harnesses(root, harnesses_arg)?;
    if write {
        preflight_agent_setup_targets(root, &cfg.drive.name, &chosen)?;
    }

    let mut targets = Vec::new();
    let mut written = Vec::new();

    if chosen.contains("skill") {
        let rel = format!(".agents/skills/{}-swapdrive/SKILL.md", cfg.drive.name);
        targets.push(rel.clone());
        if write {
            let p = root.join(&rel);
            check_no_symlink_under(root, &p)?;
            if p.exists() && !force {
                // Overwrite only if already swapdrive-generated or --force; check header.
                let cur = fs::read_to_string(&p).unwrap_or_default();
                if cur.contains("swapdrive") {
                    crate::apfs::write_file_atomic_nofollow(&p, skill.as_bytes())?;
                    written.push(rel);
                }
            } else {
                crate::apfs::write_file_atomic_nofollow(&p, skill.as_bytes())?;
                written.push(rel);
            }
        }
    }

    if chosen.contains("agents") {
        targets.push("AGENTS.md".into());
        if write {
            let p = root.join("AGENTS.md");
            check_no_symlink_under(root, &p)?;
            let cur = if p.is_file() {
                fs::read_to_string(&p)?
            } else {
                "# Agent Instructions\n".to_string()
            };
            let next = upsert_marked_block(&cur, snippet.trim_end());
            crate::apfs::write_file_atomic_nofollow(&p, next.as_bytes())?;
            written.push("AGENTS.md".into());
        }
    }

    if chosen.contains("claude") {
        targets.push("CLAUDE.md".into());
        if write {
            let p = root.join("CLAUDE.md");
            check_no_symlink_under(root, &p)?;
            let cur = if p.is_file() {
                fs::read_to_string(&p)?
            } else {
                "# Claude Instructions\n".to_string()
            };
            let next = upsert_marked_block(&cur, snippet.trim_end());
            crate::apfs::write_file_atomic_nofollow(&p, next.as_bytes())?;
            written.push("CLAUDE.md".into());
        }
    }

    if chosen.contains("cursor") {
        let rel = ".cursor/rules/swapdrive.mdc".to_string();
        targets.push(rel.clone());
        if write {
            let p = root.join(&rel);
            check_no_symlink_under(root, &p)?;
            let mdc = format!(
                "---\ndescription: SwapDrive hot/cold storage and .offloaded stub rules for {}\nalwaysApply: true\n---\n\n{}",
                cfg.drive.name, snippet
            );
            crate::apfs::write_file_atomic_nofollow(&p, mdc.as_bytes())?;
            written.push(rel);
        }
    }

    if chosen.contains("copilot") {
        let rel = ".github/copilot-instructions.md".to_string();
        targets.push(rel.clone());
        if write {
            let p = root.join(&rel);
            check_no_symlink_under(root, &p)?;
            let cur = if p.is_file() {
                fs::read_to_string(&p)?
            } else {
                "# Copilot Instructions\n".to_string()
            };
            let next = upsert_marked_block(&cur, snippet.trim_end());
            crate::apfs::write_file_atomic_nofollow(&p, next.as_bytes())?;
            written.push(rel);
        }
    }

    if chosen.contains("gitignore") {
        targets.push(".gitignore".into());
        if write {
            let p = root.join(".gitignore");
            check_no_symlink_under(root, &p)?;
            let mut cur = if p.is_file() {
                fs::read_to_string(&p)?
            } else {
                String::new()
            };
            let mut changed = false;
            for line in [".swapdrive/", ".cold/"] {
                if !cur.lines().any(|l| l.trim() == line) {
                    if !cur.is_empty() && !cur.ends_with('\n') {
                        cur.push('\n');
                    }
                    cur.push_str(line);
                    cur.push('\n');
                    changed = true;
                }
            }
            if changed {
                crate::apfs::write_file_atomic_nofollow(&p, cur.as_bytes())?;
                written.push(".gitignore".into());
            }
        }
    }

    Ok(AgentSetupReport {
        drive: cfg.drive.name.clone(),
        detected_harnesses: detected,
        targets,
        written_paths: written,
        agents_md_snippet: snippet,
        skill_md: skill,
    })
}

// ---------- Cross-Thread Agent Prompts (`swapdrive agent prompt`) ----------

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub enum PromptMode {
    Onboard,
    Migrate,
}

impl PromptMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Onboard => "onboard",
            Self::Migrate => "migrate",
        }
    }
}

pub fn render_thread_prompt(mode: PromptMode) -> String {
    match mode {
        PromptMode::Onboard => r#"Set up SwapDrive (`swapdrive` CLI) for this repository and align with me on the storage
policy before modifying heavy files:

1. Check `swapdrive --version`. If missing, install via `brew install basedanarki/tap/swapdrive`
   or:
   `curl -fsSL https://github.com/basedanarki/swapdrive/releases/latest/download/install.sh | sh`
2. Run `swapdrive onboard --json` (read-only) to inspect top-level folders, APFS/reflink clone
   savings, git-tracked vs untracked heavy folders, and estimated R2/S3 storage cost.
3. Show me a short table of the largest folders and ask me 3 concise questions first:
   - Which folders should be `keep` (local only), `mirror` (backed up to R2/S3 and never
     evicted), or `offload` (evicted to `.offloaded` stubs when cold)?
   - What `hot_cap_bytes` / `low_water_bytes` and bucket/auth config should we use?
   - Should we install automatic background `swapdrive auto --execute`
     (`swapdrive schedule install`)?
4. Once I confirm, write `swapdrive.toml`, register the drive
   (`swapdrive drives add <name> swapdrive.toml`), and run `swapdrive agent setup --write`
   so agent docs (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, `.agents/skills/`, `.gitignore`)
   stay in sync.
5. Run `swapdrive doctor --remote --json` to verify config, credentials, `.gitignore`,
   free-disk floor, and agent files.
6. Dry-run first (`swapdrive sync`, `swapdrive push <targets> --skip-keep --evict`), verify
   zero broken previews/tests, then execute and install the background schedule if approved.
7. Never commit or print credentials, API keys, presigned URLs, or 32-hex account IDs."#
            .to_string(),
        PromptMode::Migrate => r#"Update this repository to `swapdrive` (`https://github.com/basedanarki/swapdrive`):

1. Verify `swapdrive --version` works (`swapdrive` reads both `swapdrive.toml` and legacy
   `cold.toml`, and keeps existing `.cold/state/cold.sqlite` intact).
2. Run `swapdrive agent setup --write` to update our agent instructions (`AGENTS.md`,
   `CLAUDE.md`, `.agents/skills/`, `.cursor/rules/`, `.gitignore`) with
   `swapdrive pull --dry-run`, `swapdrive ls/info/mv/rm`, `swapdrive sync`, and
   `swapdrive auto`.
3. Ask me whether any folders in this repo should be added to `budget.mirror_paths` (backed
   up to R2/S3 without eviction) and whether to enable `swapdrive schedule install` for
   automatic 6-hour `auto --execute` runs.
4. Run `swapdrive doctor --remote --json` and fix any warnings before finishing."#
            .to_string(),
    }
}

// ---------- Readiness Self-Check (`swapdrive doctor`) ----------

#[derive(Clone, Debug, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DoctorReport {
    pub drive: String,
    pub config_path: String,
    pub healthy: bool,
    pub ok_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub checks: Vec<DoctorCheck>,
}

pub async fn run_doctor(
    root: &Path,
    cfg: &SwapConfig,
    cfg_path: &Path,
    check_remote: bool,
) -> Result<DoctorReport> {
    let mut checks = Vec::new();
    let mut push = |name: &str, status: &str, detail: String, fix: Option<String>| {
        checks.push(DoctorCheck {
            name: name.into(),
            status: status.into(),
            detail,
            fix,
        });
    };

    // 1. Config valid (already loaded/validated)
    let layout_str = match cfg.layout.mode {
        crate::config::LayoutMode::Readable => "readable",
        crate::config::LayoutMode::Cas => "cas",
        crate::config::LayoutMode::CasNamed => "cas_named",
        crate::config::LayoutMode::Hybrid => "hybrid",
    };
    push(
        "config",
        "ok",
        format!(
            "valid {} (drive={}, layout={}, mirror_paths={})",
            cfg_path.file_name().and_then(|s| s.to_str()).unwrap_or("swapdrive.toml"),
            cfg.drive.name,
            layout_str,
            cfg.budget.mirror_paths.len()
        ),
        None,
    );
    if !cfg.unknown_key_warnings.is_empty() {
        push(
            "config_keys",
            "warn",
            format!(
                "unknown key(s) in {}: {}",
                cfg_path.display(),
                cfg.unknown_key_warnings.join(", ")
            ),
            Some("Check spelling with `swapdrive describe config` or remove unrecognized keys".into()),
        );
    }
    if cfg.backend.kind == crate::config::BackendKind::Local {
        if let Some(ref raw_lp) = cfg.backend.local_path {
            let lp_dir = cfg.resolve_under_root(root, raw_lp);
            if let Err(e) = crate::remote::check_local_remote_no_symlinks(&lp_dir) {
                push(
                    "local_remote",
                    "fail",
                    crate::error::redact_sensitive(&format!("{e:#}")),
                    Some(
                        "Remove symlinks inside backend.local_path before running remote operations"
                            .into(),
                    ),
                );
            }
        }
    }

    // 2. Drive registry (scoped strictly to the active drive so unrelated drives never fail this repo)
    match DriveRegistry::load() {
        Ok(reg) => {
            if let Some(raw_reg_path) = reg.drives.get(&cfg.drive.name) {
                let expanded = crate::auth::expand_tilde(raw_reg_path);
                if !expanded.is_file() {
                    push(
                        "registry",
                        "fail",
                        format!(
                            "registered path for '{}' is not a config file: {}",
                            cfg.drive.name,
                            expanded.display()
                        ),
                        Some(format!(
                            "swapdrive drives add {} {}",
                            crate::error::shell_quote(&cfg.drive.name),
                            crate::error::shell_quote_path(&cfg_path.display().to_string())
                        )),
                    );
                } else if let Err(e) = SwapConfig::load_with_overrides(&expanded, &[]) {
                    push(
                        "registry",
                        "fail",
                        format!(
                            "registered config for '{}' failed to load ({}): {}",
                            cfg.drive.name,
                            expanded.display(),
                            crate::error::redact_sensitive(&format!("{e:#}"))
                        ),
                        Some(format!(
                            "swapdrive drives add {} {}",
                            crate::error::shell_quote(&cfg.drive.name),
                            crate::error::shell_quote_path(&cfg_path.display().to_string())
                        )),
                    );
                } else {
                    push(
                        "registry",
                        "ok",
                        format!("drive '{}' registered", cfg.drive.name),
                        None,
                    );
                }
            } else {
                push(
                    "registry",
                    "warn",
                    format!("drive '{}' not in ~/.config/swapdrive/drives.toml", cfg.drive.name),
                    Some(format!(
                        "swapdrive drives add {} {}",
                        crate::error::shell_quote(&cfg.drive.name),
                        crate::error::shell_quote_path(&cfg_path.display().to_string())
                    )),
                );
            }
        }
        Err(e) => {
            push(
                "registry",
                "fail",
                format!(
                    "cannot parse ~/.config/swapdrive/drives.toml: {}",
                    crate::error::redact_sensitive(&format!("{e:#}"))
                ),
                Some("Fix the TOML syntax error in ~/.config/swapdrive/drives.toml".into()),
            );
        }
    }

    // 3. Gitignore protects local state dir
    if root.join(".git").exists() {
        let gi = fs::read_to_string(root.join(".gitignore")).unwrap_or_default();
        let state_top = cfg
            .drive
            .state_dir
            .split('/')
            .next()
            .unwrap_or(".swapdrive");
        let ignored = gi.lines().any(|l| {
            let t = l.trim().trim_end_matches('/');
            t == state_top || t == ".swapdrive" || t == ".cold"
        });
        if ignored {
            push("gitignore", "ok", format!("{state_top}/ is ignored by git"), None);
        } else {
            push(
                "gitignore",
                "fail",
                format!("{state_top}/ is not listed in .gitignore"),
                Some("swapdrive agent setup --write --harnesses gitignore".into()),
            );
        }
    }

    // 4. Agent harness docs
    let agents_ok = root
        .join("AGENTS.md")
        .is_file()
        && fs::read_to_string(root.join("AGENTS.md"))
            .map(|t| t.contains("swapdrive") || t.contains("cold pull"))
            .unwrap_or(false);
    let skill_ok = root
        .join(format!(".agents/skills/{}-swapdrive/SKILL.md", cfg.drive.name))
        .is_file()
        || root
            .join(format!(".agents/skills/{}-cold-storage/SKILL.md", cfg.drive.name))
            .is_file();
    if agents_ok && skill_ok {
        push("agent_docs", "ok", "AGENTS.md and SKILL.md present".into(), None);
    } else {
        push(
            "agent_docs",
            "warn",
            format!("missing harness docs (AGENTS.md={agents_ok}, SKILL.md={skill_ok})"),
            Some("swapdrive agent setup --write".into()),
        );
    }

    // 5. STOP kill switch
    if cfg.is_stop_present(root) {
        push(
            "stop_file",
            "warn",
            "STOP kill switch is active; all writes/evictions are paused".into(),
            None,
        );
    } else {
        push("stop_file", "ok", "kill switch clear".into(), None);
    }

    // 6. Free disk floor
    let free = host_free_bytes(root).unwrap_or(0);
    let floor = cfg.budget.min_host_free_bytes.as_u64();
    if free >= floor {
        push(
            "host_free_disk",
            "ok",
            format!(
                "{} free >= {} floor",
                ByteSize::format_binary(free),
                ByteSize::format_binary(floor)
            ),
            None,
        );
    } else {
        push(
            "host_free_disk",
            "fail",
            format!(
                "{} free < {} floor",
                ByteSize::format_binary(free),
                ByteSize::format_binary(floor)
            ),
            Some("swapdrive enforce --execute".into()),
        );
    }

    // 7. WAL journal reconcile state
    let wal = reconcile_journal(
        root,
        &cfg.journal_file_path(root),
        &cfg.drive.stub_suffix,
        true,
    )
    .unwrap_or_default();
    if wal.is_empty() {
        push("wal_journal", "ok", "0 unfinished offload transactions".into(), None);
    } else {
        push(
            "wal_journal",
            "fail",
            format!("{} unfinished offload WAL transaction(s)", wal.len()),
            Some("swapdrive reconcile --execute".into()),
        );
    }

    // 8. Stub health
    let ver = run_verify(root, cfg, &[], check_remote, false, false, &[], false).await?;
    if ver.stubs_bad.is_empty() && ver.stubs_relocated.is_empty() {
        push(
            "stubs",
            "ok",
            format!(
                "{}/{} stubs ok (remote_checked={})",
                ver.stubs_ok, ver.stubs_checked, check_remote
            ),
            None,
        );
    } else {
        let bad_n = ver.stubs_bad.len() + ver.stubs_relocated.len();
        push(
            "stubs",
            "fail",
            format!("{bad_n} bad/mismatched stub(s) out of {}", ver.stubs_checked),
            Some("swapdrive verify --remote".into()),
        );
    }

    // 9. Auth availability
    if cfg.backend.kind == crate::config::BackendKind::Gdrive {
        let profiles = cfg.all_gdrive_profiles();
        let mut ok_parts = Vec::new();
        let mut missing = Vec::new();
        for prof in &profiles {
            match crate::gdrive::load_gdrive_token(prof) {
                Ok(tok) => {
                    let free_str = match (tok.quota_limit_bytes, tok.quota_usage_bytes) {
                        (Some(lim), Some(used)) => {
                            format!(", {} free", ByteSize::format_binary(lim.saturating_sub(used)))
                        }
                        _ => String::new(),
                    };
                    ok_parts.push(format!(
                        "{} ({}{})",
                        tok.profile,
                        tok.account_email.as_deref().unwrap_or("account"),
                        free_str
                    ));
                }
                Err(e) => missing.push((prof.clone(), e.to_string())),
            }
        }
        if missing.is_empty() {
            push(
                "auth",
                "ok",
                format!(
                    "gdrive {} profile(s) ready: {}",
                    ok_parts.len(),
                    ok_parts.join("; ")
                ),
                None,
            );
        } else {
            let (first_prof, first_err) = &missing[0];
            push(
                "auth",
                "fail",
                format!(
                    "{}/{} gdrive profile(s) missing ({first_prof}: {first_err})",
                    missing.len(),
                    profiles.len()
                ),
                Some(format!("swapdrive auth login gdrive --profile {first_prof}")),
            );
        }
    } else {
        let exp_bucket = matches!(
            cfg.backend.kind,
            crate::config::BackendKind::R2 | crate::config::BackendKind::S3
        )
        .then_some(cfg.backend.bucket.as_str());
        let ro = check_auth_for_bucket(
            "ro",
            &cfg.auth.ro,
            cfg.backend.endpoint.as_deref(),
            exp_bucket,
            Some(&cfg.drive.name),
        );
        let rw = check_auth_for_bucket(
            "rw",
            &cfg.auth.rw,
            cfg.backend.endpoint.as_deref(),
            exp_bucket,
            Some(&cfg.drive.name),
        );
        let rw_fix = if cfg.auth.rw.env_file.as_deref().is_some_and(|s| !s.is_empty()) {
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
            "swapdrive auth status"
        };
        if ro.available && rw.available {
            push(
                "auth",
                "ok",
                format!("ro={} rw={}", ro.configured_source, rw.configured_source),
                None,
            );
        } else if ro.available && rw.bucket_isolated == Some(false) {
            push(
                "auth",
                "fail",
                format!(
                    "ro={} ok; rw failed bucket isolation ({})",
                    ro.configured_source,
                    rw.note.unwrap_or_default()
                ),
                Some(rw_fix.into()),
            );
        } else if ro.available {
            push(
                "auth",
                "warn",
                format!(
                    "ro={} ok (read-only fallback active); rw unavailable ({})",
                    ro.configured_source,
                    rw.note.unwrap_or_default()
                ),
                Some(rw_fix.into()),
            );
        } else {
            push(
                "auth",
                "fail",
                format!("ro auth unavailable ({})", ro.note.unwrap_or_default()),
                Some("swapdrive auth status".into()),
            );
        }
    }

    // 10. Background schedule status
    let sched = schedule_status(cfg);
    if sched.installed && sched.loaded {
        push(
            "schedule",
            "ok",
            format!("{} active ({})", sched.platform, sched.unit_path),
            None,
        );
    } else {
        push(
            "schedule",
            "warn",
            format!("background auto schedule not installed ({})", sched.platform),
            Some("swapdrive schedule install".into()),
        );
    }

    // 11. Check for unreadable subdirectories inside the drive root
    if let Ok(scan) = crate::scan::scan_drive(root, cfg, false, false, 0) {
        if scan.excluded.unreadable > 0 {
            let sample: Vec<String> = scan
                .unreadable_dirs
                .iter()
                .take(5)
                .map(|(p, _)| p.clone())
                .collect();
            let detail = if sample.is_empty() {
                format!(
                    "{} unreadable path(s) skipped due to permission denied",
                    scan.excluded.unreadable
                )
            } else {
                format!(
                    "{} unreadable path(s) skipped due to permission denied: {}",
                    scan.excluded.unreadable,
                    sample.join(", ")
                )
            };
            push(
                "permissions",
                "warn",
                detail,
                Some("Fix directory permissions (e.g. `chmod u+rx <dir>`) so SwapDrive can inspect all subdirectories".into()),
            );
        }
    }

    // Also verify SQLite DB if present
    if StateDb::exists_in(&cfg.state_dir_path(root)) {
        match StateDb::open_readonly_if_exists(&cfg.state_dir_path(root)) {
            Ok(Some(db)) => {
                let mut invalid_paths: Vec<String> = Vec::new();
                let scan_res = db.for_each_remote_shape(|rel_opt, _, _, _| {
                    if let Some(rel) = rel_opt {
                        if crate::archive::validate_logical_rel_path(rel).is_err()
                            && invalid_paths.len() < 5
                        {
                            invalid_paths.push(rel.to_string());
                        }
                    }
                });
                match scan_res {
                    Err(e) => push(
                        "sqlite_index",
                        "fail",
                        format!("cannot scan local SQLite index: {e}"),
                        None,
                    ),
                    Ok(()) if !invalid_paths.is_empty() => push(
                        "sqlite_index",
                        "fail",
                        format!(
                            "local SQLite index contains invalid/escaping path(s): {}",
                            invalid_paths.join(", ")
                        ),
                        Some("Inspect or remove invalid entries before exporting manifests".into()),
                    ),
                    Ok(()) => push("sqlite_index", "ok", "local SQLite index readable".into(), None),
                }
            }
            Ok(None) => {}
            Err(e) => push(
                "sqlite_index",
                "fail",
                format!("cannot open local SQLite index: {e}"),
                None,
            ),
        }
    }

    let ok_count = checks.iter().filter(|c| c.status == "ok").count();
    let warn_count = checks.iter().filter(|c| c.status == "warn").count();
    let fail_count = checks.iter().filter(|c| c.status == "fail").count();

    Ok(DoctorReport {
        drive: cfg.drive.name.clone(),
        config_path: cfg_path.display().to_string(),
        healthy: fail_count == 0,
        ok_count,
        warn_count,
        fail_count,
        checks,
    })
}

// ---------- Background Schedule Install / Uninstall / Status ----------

#[derive(Clone, Debug, Serialize)]
pub struct ScheduleStatusReport {
    pub drive: String,
    pub label: String,
    pub platform: String,
    pub unit_path: String,
    pub installed: bool,
    pub loaded: bool,
    pub detail: String,
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn systemd_exec_arg(s: &str) -> String {
    let clean = crate::error::escape_path_controls(s);
    let needs_quote = clean.is_empty()
        || !clean.bytes().all(|b| {
            matches!(
                b,
                b'A'..=b'Z'
                    | b'a'..=b'z'
                    | b'0'..=b'9'
                    | b'.'
                    | b'_'
                    | b'/'
                    | b'@'
                    | b':'
                    | b'+'
                    | b'-'
            )
        });
    if !needs_quote {
        return clean;
    }
    let mut out = String::with_capacity(clean.len() + 2);
    out.push('"');
    for c in clean.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn render_systemd_units(cfg: &SwapConfig, cfg_path: &Path, bin_path: &Path) -> (String, String) {
    let service = format!(
        "[Unit]\nDescription=SwapDrive auto maintenance ({name})\n\n[Service]\nType=oneshot\nExecStart={bin} --config {cfg} auto --execute\n",
        name = cfg.drive.name,
        bin = systemd_exec_arg(&bin_path.display().to_string()),
        cfg = systemd_exec_arg(&cfg_path.display().to_string())
    );
    let timer = format!(
        "[Unit]\nDescription=SwapDrive periodic maintenance ({name})\n\n[Timer]\nOnBootSec=10m\nOnUnitActiveSec={secs}s\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n",
        name = cfg.drive.name,
        secs = cfg.schedule.interval_seconds.max(300)
    );
    (service, timer)
}

pub fn schedule_status(cfg: &SwapConfig) -> ScheduleStatusReport {
    let label = cfg.schedule.launchd_label.clone();
    #[cfg(target_os = "macos")]
    {
        let plist = home_dir()
            .join("Library/LaunchAgents")
            .join(format!("{label}.plist"));
        let installed = plist.is_file();
        let uid = unsafe { libc::getuid() };
        let target = format!("gui/{uid}/{label}");
        let loaded = Command::new("/bin/launchctl")
            .args(["print", &target])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        ScheduleStatusReport {
            drive: cfg.drive.name.clone(),
            label,
            platform: "macos-launchd".into(),
            unit_path: plist.display().to_string(),
            installed,
            loaded,
            detail: if loaded {
                format!("loaded in {target}")
            } else if installed {
                "plist exists but not loaded".into()
            } else {
                "not installed".into()
            },
        }
    }
    #[cfg(target_os = "linux")]
    {
        let timer = home_dir()
            .join(".config/systemd/user")
            .join(format!("{label}.timer"));
        let installed = timer.is_file();
        let loaded = Command::new("systemctl")
            .args(["--user", "is-active", "--quiet", &format!("{label}.timer")])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        ScheduleStatusReport {
            drive: cfg.drive.name.clone(),
            label,
            platform: "linux-systemd-user".into(),
            unit_path: timer.display().to_string(),
            installed,
            loaded,
            detail: if loaded { "timer active".into() } else { "timer inactive".into() },
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        ScheduleStatusReport {
            drive: cfg.drive.name.clone(),
            label,
            platform: std::env::consts::OS.into(),
            unit_path: String::new(),
            installed: false,
            loaded: false,
            detail: "unsupported OS for automatic scheduler install".into(),
        }
    }
}

pub fn schedule_install(cfg: &SwapConfig, cfg_path: &Path, bin_path: &Path) -> Result<ScheduleStatusReport> {
    let label = &cfg.schedule.launchd_label;
    #[cfg(target_os = "macos")]
    {
        let root = cfg.resolve_root(cfg_path);
        let log_dir = cfg.resolve_under_root(
            &root,
            &format!("{}/logs", cfg.drive.state_dir.trim_end_matches('/')),
        );
        fs::create_dir_all(&log_dir)?;
        let agents_dir = home_dir().join("Library/LaunchAgents");
        fs::create_dir_all(&agents_dir)?;
        let plist_path = agents_dir.join(format!("{label}.plist"));
        let body = render_launchd_plist(cfg, cfg_path, bin_path);
        fs::write(&plist_path, body)
            .with_context(|| format!("failed writing {}", plist_path.display()))?;
        let uid = unsafe { libc::getuid() };
        let domain = format!("gui/{uid}");
        let service = format!("{domain}/{label}");
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &service])
            .output();
        let boot = Command::new("/bin/launchctl")
            .args(["bootstrap", &domain, &plist_path.to_string_lossy()])
            .output()
            .context("failed running launchctl bootstrap")?;
        if !boot.status.success() {
            let err = String::from_utf8_lossy(&boot.stderr);
            return Err(SwapError::refused(format!(
                "launchctl bootstrap failed: {}",
                err.trim()
            )));
        }
        Ok(schedule_status(cfg))
    }
    #[cfg(target_os = "linux")]
    {
        let udir = home_dir().join(".config/systemd/user");
        fs::create_dir_all(&udir)?;
        let (svc, tmr) = render_systemd_units(cfg, cfg_path, bin_path);
        fs::write(udir.join(format!("{label}.service")), svc)?;
        fs::write(udir.join(format!("{label}.timer")), tmr)?;
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        let st = Command::new("systemctl")
            .args(["--user", "enable", "--now", &format!("{label}.timer")])
            .output()
            .context("failed running systemctl enable --now")?;
        if !st.status.success() {
            return Err(SwapError::refused(format!(
                "systemctl enable failed: {}",
                String::from_utf8_lossy(&st.stderr).trim()
            )));
        }
        Ok(schedule_status(cfg))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (label, cfg_path, bin_path);
        Err(SwapError::refused(
            "automatic schedule install is supported on macOS (launchd) and Linux (systemd --user)",
        ))
    }
}

pub fn schedule_uninstall(cfg: &SwapConfig) -> Result<ScheduleStatusReport> {
    let label = &cfg.schedule.launchd_label;
    #[cfg(target_os = "macos")]
    {
        let plist_path = home_dir()
            .join("Library/LaunchAgents")
            .join(format!("{label}.plist"));
        let uid = unsafe { libc::getuid() };
        let service = format!("gui/{uid}/{label}");
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &service])
            .output();
        if plist_path.exists() {
            fs::remove_file(&plist_path)?;
        }
        Ok(schedule_status(cfg))
    }
    #[cfg(target_os = "linux")]
    {
        let udir = home_dir().join(".config/systemd/user");
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", &format!("{label}.timer")])
            .output();
        let _ = fs::remove_file(udir.join(format!("{label}.timer")));
        let _ = fs::remove_file(udir.join(format!("{label}.service")));
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        Ok(schedule_status(cfg))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = label;
        Ok(schedule_status(cfg))
    }
}
