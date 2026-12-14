use crate::apfs::{host_free_bytes, private_bytes};
use crate::auth::check_auth;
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
}

#[derive(Clone, Debug, Serialize)]
pub struct HumanQuestion {
    pub id: String,
    pub question: String,
    pub recommended: String,
    pub options: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct OnboardReport {
    pub root: String,
    pub drive_name: String,
    pub is_git_repo: bool,
    pub detected_harnesses: Vec<String>,
    pub existing_config: Option<String>,
    pub total_private_bytes: u64,
    pub total_logical_bytes: u64,
    pub estimated_offload_bytes: u64,
    pub estimated_mirror_bytes: u64,
    pub estimated_r2_monthly_usd: f64,
    pub suggested_preset: String,
    pub suggested_hot_cap_bytes: u64,
    pub suggested_low_water_bytes: u64,
    pub suggested_mirror_paths: Vec<String>,
    pub suggested_offload_paths: Vec<String>,
    pub suggested_exclude_paths: Vec<String>,
    pub folders: Vec<FolderRecommendation>,
    pub questions: Vec<HumanQuestion>,
    pub telemetry_disclosure: String,
    pub written_config: Option<String>,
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
    let mut out = Vec::new();
    if root.join("AGENTS.md").is_file() {
        out.push("agents_md".into());
    }
    if root.join("CLAUDE.md").is_file() || root.join(".claude").is_dir() {
        out.push("claude".into());
    }
    if root.join(".agents").is_dir() {
        out.push("agent_skills".into());
    }
    if root.join(".cursor").is_dir() || root.join(".cursorrules").is_file() {
        out.push("cursor".into());
    }
    if root.join(".github/copilot-instructions.md").is_file() {
        out.push("copilot".into());
    }
    if root.join(".codex").is_dir() {
        out.push("codex".into());
    }
    if root.join(".gitignore").is_file() {
        out.push("gitignore".into());
    }
    out
}

fn scan_subtree_stats(dir: &Path) -> (u64, u64, u64, u64) {
    let mut files = 0u64;
    let mut priv_b = 0u64;
    let mut log_b = 0u64;
    let mut heavy = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for ent in rd.flatten() {
            let p = ent.path();
            let name = ent.file_name();
            let ns = name.to_string_lossy();
            if ns == ".git" || ns == ".swapdrive" || ns == ".cold" || ns == "node_modules" {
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
                if ns.ends_with(".offloaded") {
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
    (files, priv_b, log_b, heavy)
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
    let root_can = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let slug = name_override
        .map(String::from)
        .unwrap_or_else(|| {
            root_can
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("project")
                .to_ascii_lowercase()
                .replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "-")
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

    let mut folders = Vec::new();
    let mut total_priv = 0u64;
    let mut total_log = 0u64;
    let mut est_offload = 0u64;
    let mut est_mirror = 0u64;
    let mut sug_mirror = Vec::new();
    let mut sug_offload = Vec::new();
    let mut sug_exclude = Vec::new();

    if let Ok(rd) = fs::read_dir(&root_can) {
        for ent in rd.flatten() {
            let p = ent.path();
            let name = ent.file_name().to_string_lossy().into_owned();
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            if md.file_type().is_symlink() || !md.is_dir() {
                continue;
            }
            if name == ".git" || name == ".swapdrive" || name == ".cold" {
                continue;
            }
            let low = name.to_ascii_lowercase();
            if EXCLUDE_DIR_NAMES.contains(&low.as_str()) {
                sug_exclude.push(name.clone());
                folders.push(FolderRecommendation {
                    path: name,
                    files: 0,
                    private_bytes: 0,
                    logical_bytes: 0,
                    clone_savings_bytes: 0,
                    git_tracked_files: 0,
                    heavy_media_files: 0,
                    suggested_role: "exclude".into(),
                    reason: "rebuildable dependencies or build cache".into(),
                });
                continue;
            }
            let (files, priv_b, log_b, heavy) = scan_subtree_stats(&p);
            let tracked = tracked_map.get(&name).copied().unwrap_or(0);
            total_priv = total_priv.saturating_add(priv_b);
            total_log = total_log.saturating_add(log_b);

            let (role, reason) = if extra_mirrors.iter().any(|m| m.trim_end_matches('/') == name) {
                ("mirror", "explicitly requested mirror backup folder")
            } else if KEEP_DIR_NAMES.contains(&low.as_str()) && priv_b < (50 << 20) {
                ("keep", "source or tooling directory (< 50 MiB)")
            } else if OFFLOAD_DIR_HINTS.contains(&low.as_str()) && priv_b >= (10 << 20) {
                ("offload", "heavy scratch/media/dataset folder; offload to .offloaded stubs")
            } else if MIRROR_DIR_HINTS.contains(&low.as_str()) && priv_b > 0 {
                ("mirror", "deliverables/docs/versions folder; mirror backup without eviction")
            } else if priv_b >= (100 << 20) && heavy > 0 && tracked == 0 {
                ("offload", "untracked heavy binary/media directory (>= 100 MiB)")
            } else if priv_b >= (250 << 20) {
                ("offload", "large directory (>= 250 MiB) suitable for hot/cold tiering")
            } else {
                ("keep", "small working directory kept hot locally")
            };

            match role {
                "mirror" => {
                    est_mirror = est_mirror.saturating_add(priv_b);
                    sug_mirror.push(name.clone());
                }
                "offload" => {
                    est_offload = est_offload.saturating_add(priv_b);
                    sug_offload.push(name.clone());
                }
                _ => {}
            }

            folders.push(FolderRecommendation {
                path: name,
                files,
                private_bytes: priv_b,
                logical_bytes: log_b,
                clone_savings_bytes: log_b.saturating_sub(priv_b),
                git_tracked_files: tracked,
                heavy_media_files: heavy,
                suggested_role: role.into(),
                reason: reason.into(),
            });
        }
    }
    folders.sort_by_key(|b| std::cmp::Reverse(b.private_bytes));

    let preset = preset_override.unwrap_or_else(|| {
        let total_heavy: u64 = folders.iter().map(|f| f.heavy_media_files).sum();
        if total_heavy > 50 {
            Preset::Media
        } else if est_offload > (2 << 30) {
            Preset::Research
        } else {
            Preset::Media
        }
    });

    let keep_plus_mirror = total_priv.saturating_sub(est_offload);
    let suggested_cap = hot_cap_override
        .map(|b| b.as_u64())
        .unwrap_or_else(|| {
            let headroom = keep_plus_mirror.saturating_mul(15) / 10;
            headroom.clamp(4 << 30, 32 << 30)
        });
    let suggested_low = (suggested_cap * 75) / 100;
    let est_remote = est_offload.saturating_add(est_mirror);
    let est_r2_usd = ((est_remote as f64) / 1_000_000_000.0) * 0.015;

    let mut questions = Vec::new();
    if !sug_offload.is_empty() {
        questions.push(HumanQuestion {
            id: "offload_folders".into(),
            question: format!(
                "Offload heavy folders ({}) totaling {} to .offloaded stubs?",
                sug_offload.join(", "),
                ByteSize::format_binary(est_offload)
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
            "Which folders should stay local AND mirror-backed up to R2/S3 (Google Drive style, never evicted)?".into()
        } else {
            format!(
                "Mirror-backup {} ({}) to R2/S3 without ever evicting them?",
                sug_mirror.join(", "),
                ByteSize::format_binary(est_mirror)
            )
        },
        recommended: if sug_mirror.is_empty() {
            "None for now".into()
        } else {
            format!("Mirror {}", sug_mirror.join(", "))
        },
        options: vec![
            "Use recommended mirror_paths".into(),
            "Add more deliverables/docs folders".into(),
            "Offload-only (no mirror folders)".into(),
        ],
    });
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

    let mut written_config = None;
    if write {
        let out_path = root_can.join("swapdrive.toml");
        if out_path.exists() && !force {
            return Err(SwapError::refused(
                "swapdrive.toml already exists; pass --force to overwrite",
            ));
        }
        let bucket = bucket_override
            .map(String::from)
            .unwrap_or_else(|| format!("swapdrive-{slug}"));
        let mut cfg = SwapConfig::from_preset(preset, &slug, &bucket);
        apply_gdrive_profile_selection(&mut cfg, gdrive_profile)?;
        cfg.budget.hot_cap_bytes = ByteSize(suggested_cap);
        cfg.budget.low_water_bytes = ByteSize(suggested_low);
        cfg.budget.mirror_paths = sug_mirror.clone();
        if !sug_offload.is_empty() {
            cfg.layout.pack_globs = sug_offload.iter().map(|d| format!("{d}/**")).collect();
        }
        for ex in &sug_exclude {
            if !cfg.scan.exclude_paths.contains(ex) {
                cfg.scan.exclude_paths.push(ex.clone());
            }
        }
        cfg.validate()?;
        let body = format!(
            "# swapdrive.toml - generated by `swapdrive onboard` (preset: {:?})\n# Docs: https://github.com/basedanarki/swapdrive\n\n{}",
            preset,
            toml::to_string_pretty(&cfg)?
        );
        fs::write(&out_path, body)?;
        if register {
            let mut reg = DriveRegistry::load()?;
            reg.drives
                .insert(cfg.drive.name.clone(), out_path.display().to_string());
            reg.save()?;
        }
        written_config = Some(out_path.display().to_string());
    }

    crate::telemetry::mark_notice_disclosed();
    Ok(OnboardReport {
        root: root_can.display().to_string(),
        drive_name: slug,
        is_git_repo: is_git,
        detected_harnesses: harnesses,
        existing_config: existing_cfg,
        total_private_bytes: total_priv,
        total_logical_bytes: total_log,
        estimated_offload_bytes: est_offload,
        estimated_mirror_bytes: est_mirror,
        estimated_r2_monthly_usd: (est_r2_usd * 10_000.0).round() / 10_000.0,
        suggested_preset: format!("{preset:?}").to_ascii_lowercase(),
        suggested_hot_cap_bytes: suggested_cap,
        suggested_low_water_bytes: suggested_low,
        suggested_mirror_paths: sug_mirror,
        suggested_offload_paths: sug_offload,
        suggested_exclude_paths: sug_exclude,
        folders,
        questions,
        telemetry_disclosure: crate::telemetry::NOTICE_LINE.to_string(),
        written_config,
    })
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

pub fn run_agent_setup(
    root: &Path,
    cfg: &SwapConfig,
    harnesses_arg: &[String],
    write: bool,
    force: bool,
) -> Result<AgentSetupReport> {
    let detected = detect_harnesses(root);
    let (snippet, skill) = render_agent_docs(cfg);

    let want_all_auto = harnesses_arg.is_empty() || harnesses_arg.iter().any(|h| h == "auto");
    let chosen: HashSet<String> = if want_all_auto {
        let mut s: HashSet<String> = HashSet::from([
            "agents".to_string(),
            "skill".to_string(),
            "gitignore".to_string(),
        ]);
        if root.join("CLAUDE.md").is_file() || root.join(".claude").is_dir() {
            s.insert("claude".to_string());
        }
        if root.join(".cursor").is_dir() || root.join(".cursorrules").is_file() {
            s.insert("cursor".to_string());
        }
        if root.join(".github/copilot-instructions.md").is_file() {
            s.insert("copilot".to_string());
        }
        s
    } else {
        harnesses_arg.iter().map(|h| h.to_ascii_lowercase()).collect()
    };

    let mut targets = Vec::new();
    let mut written = Vec::new();

    if chosen.contains("skill") {
        let rel = format!(".agents/skills/{}-swapdrive/SKILL.md", cfg.drive.name);
        targets.push(rel.clone());
        if write {
            let p = root.join(&rel);
            if p.exists() && !force {
                // Overwrite only if already swapdrive-generated or --force; check header.
                let cur = fs::read_to_string(&p).unwrap_or_default();
                if cur.contains("swapdrive") {
                    fs::write(&p, &skill)?;
                    written.push(rel);
                }
            } else {
                if let Some(par) = p.parent() {
                    fs::create_dir_all(par)?;
                }
                fs::write(&p, &skill)?;
                written.push(rel);
            }
        }
    }

    if chosen.contains("agents") {
        targets.push("AGENTS.md".into());
        if write {
            let p = root.join("AGENTS.md");
            let cur = if p.is_file() {
                fs::read_to_string(&p)?
            } else {
                "# Agent Instructions\n".to_string()
            };
            let next = upsert_marked_block(&cur, snippet.trim_end());
            fs::write(&p, next)?;
            written.push("AGENTS.md".into());
        }
    }

    if chosen.contains("claude") {
        targets.push("CLAUDE.md".into());
        if write {
            let p = root.join("CLAUDE.md");
            let cur = if p.is_file() {
                fs::read_to_string(&p)?
            } else {
                "# Claude Instructions\n".to_string()
            };
            let next = upsert_marked_block(&cur, snippet.trim_end());
            fs::write(&p, next)?;
            written.push("CLAUDE.md".into());
        }
    }

    if chosen.contains("cursor") {
        let rel = ".cursor/rules/swapdrive.mdc".to_string();
        targets.push(rel.clone());
        if write {
            let p = root.join(&rel);
            if let Some(par) = p.parent() {
                fs::create_dir_all(par)?;
            }
            let mdc = format!(
                "---\ndescription: SwapDrive hot/cold storage and .offloaded stub rules for {}\nalwaysApply: true\n---\n\n{}",
                cfg.drive.name, snippet
            );
            fs::write(&p, mdc)?;
            written.push(rel);
        }
    }

    if chosen.contains("copilot") {
        let rel = ".github/copilot-instructions.md".to_string();
        targets.push(rel.clone());
        if write {
            let p = root.join(&rel);
            if let Some(par) = p.parent() {
                fs::create_dir_all(par)?;
            }
            let cur = if p.is_file() {
                fs::read_to_string(&p)?
            } else {
                "# Copilot Instructions\n".to_string()
            };
            let next = upsert_marked_block(&cur, snippet.trim_end());
            fs::write(&p, next)?;
            written.push(rel);
        }
    }

    if chosen.contains("gitignore") {
        targets.push(".gitignore".into());
        if write {
            let p = root.join(".gitignore");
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
                fs::write(&p, cur)?;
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

pub fn render_thread_prompt(mode: PromptMode) -> String {
    match mode {
        PromptMode::Onboard => r#"Set up SwapDrive (`swapdrive` CLI) for this repository and align with me on the storage policy before modifying heavy files:

1. Check that `swapdrive --version` is available. If missing, install it with `brew install basedanarki/tap/swapdrive` (macOS/Linux Homebrew) or `curl -fsSL https://github.com/basedanarki/swapdrive/releases/latest/download/install.sh | sh`.
2. Run `swapdrive onboard --json` (read-only) to inspect top-level directories, APFS/reflink clone savings, git-tracked vs untracked heavy folders, and estimated R2/S3 storage cost.
3. Show me a short table of the largest folders and ask me 3 concise questions before writing config:
   - Which folders should be `keep` (local only), `mirror` (backed up to R2/S3 and never evicted), or `offload` (evicted to `.offloaded` stubs when cold)?
   - What `hot_cap_bytes` / `low_water_bytes` and bucket/auth config should we use?
   - Should we install the automatic background `swapdrive auto --execute` schedule (`swapdrive schedule install`)?
4. Once I confirm, write `swapdrive.toml`, register the drive (`swapdrive drives add <name> swapdrive.toml`), and run `swapdrive agent setup --write` so our agent instructions (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, `.agents/skills/`, `.gitignore`) stay in sync.
5. Run `swapdrive doctor --remote --json` to verify config, credentials, `.gitignore`, free-disk floor, and agent files.
6. Dry-run first (`swapdrive sync`, `swapdrive push <targets> --skip-keep --evict`), verify zero broken previews/tests, then execute and install the background schedule if approved.
7. Never commit or print credentials, API keys, presigned URLs, or 32-hex Cloudflare account IDs."#
            .to_string(),
        PromptMode::Migrate => r#"Update this repository to `swapdrive` (`https://github.com/basedanarki/swapdrive`):

1. Verify `swapdrive --version` works (`swapdrive` reads both `swapdrive.toml` and legacy `cold.toml`, and keeps existing `.cold/state/cold.sqlite` intact).
2. Run `swapdrive agent setup --write` to update our agent instructions (`AGENTS.md`, `CLAUDE.md`, `.agents/skills/`, `.cursor/rules/`, `.gitignore`) with `swapdrive pull --dry-run`, `swapdrive ls/info/mv/rm`, `swapdrive sync`, and `swapdrive auto`.
3. Ask me whether any folders in this repo should be added to `budget.mirror_paths` (backed up to R2/S3 without eviction) and whether to enable `swapdrive schedule install` for automatic 6-hour `auto --execute` runs.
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
    push(
        "config",
        "ok",
        format!(
            "valid {} (drive={}, layout={:?}, mirror_paths={})",
            cfg_path.file_name().and_then(|s| s.to_str()).unwrap_or("swapdrive.toml"),
            cfg.drive.name,
            cfg.layout.mode,
            cfg.budget.mirror_paths.len()
        ),
        None,
    );

    // 2. Drive registry
    let reg = DriveRegistry::load().unwrap_or_default();
    if reg.drives.contains_key(&cfg.drive.name) {
        push(
            "registry",
            "ok",
            format!("drive '{}' registered", cfg.drive.name),
            None,
        );
    } else {
        push(
            "registry",
            "warn",
            format!("drive '{}' not in ~/.config/swapdrive/drives.toml", cfg.drive.name),
            Some(format!(
                "swapdrive drives add {} {}",
                cfg.drive.name,
                cfg_path.display()
            )),
        );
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
    let ver = run_verify(root, cfg, &[], check_remote, false, false, &[], true).await?;
    if ver.stubs_bad.is_empty() {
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
        push(
            "stubs",
            "fail",
            format!("{} bad stub(s) out of {}", ver.stubs_bad.len(), ver.stubs_checked),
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
        let ro = check_auth("ro", &cfg.auth.ro, cfg.backend.endpoint.as_deref());
        let rw = check_auth("rw", &cfg.auth.rw, cfg.backend.endpoint.as_deref());
        if ro.available && rw.available {
            push(
                "auth",
                "ok",
                format!("ro={} rw={}", ro.configured_source, rw.configured_source),
                None,
            );
        } else if ro.available {
            push(
                "auth",
                "warn",
                format!(
                    "ro={} ok; rw unavailable ({})",
                    ro.configured_source,
                    rw.note.unwrap_or_default()
                ),
                Some("swapdrive auth status".into()),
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

    // Also verify SQLite DB if present
    if StateDb::exists_in(&cfg.state_dir_path(root)) {
        match StateDb::open_readonly_if_exists(&cfg.state_dir_path(root)) {
            Ok(Some(_)) => push("sqlite_index", "ok", "local SQLite index readable".into(), None),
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

pub fn render_systemd_units(cfg: &SwapConfig, cfg_path: &Path, bin_path: &Path) -> (String, String) {
    let service = format!(
        "[Unit]\nDescription=SwapDrive auto maintenance ({name})\n\n[Service]\nType=oneshot\nExecStart={bin} --config {cfg} auto --execute\n",
        name = cfg.drive.name,
        bin = bin_path.display(),
        cfg = cfg_path.display()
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
