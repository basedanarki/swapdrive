//! Lean Clap-derived CLI introspection (`search`, `describe`, `explain`, grouped `--help`).
//!
//! Command flags, positionals, defaults, enums, aliases, and summaries are extracted directly
//! from `crate::Cli::command()` at runtime so schemas never drift from the parser.

use crate::config::SwapConfig;
use crate::error::SwapError;
use crate::ops::{run_info, InfoReport};
use anyhow::Result;
use clap::CommandFactory;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

pub const INTROSPECT_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug)]
pub struct CommandSpec {
    pub path: &'static str,
    pub group: &'static str,
    pub tags: &'static [&'static str],
    pub mutates_local: bool,
    pub mutates_remote: bool,
    pub dry_run_default: bool,
    pub execute_flag: Option<&'static str>,
    pub auth_role: &'static str,
    pub respects_stop: bool,
    pub examples: &'static [&'static str],
}

macro_rules! spec {
    ($path:expr, $grp:expr, $tags:expr, $ml:expr, $mr:expr, $dry:expr, $exec:expr, $auth:expr, $stop:expr, $ex:expr) => {
        CommandSpec {
            path: $path,
            group: $grp,
            tags: $tags,
            mutates_local: $ml,
            mutates_remote: $mr,
            dry_run_default: $dry,
            execute_flag: $exec,
            auth_role: $auth,
            respects_stop: $stop,
            examples: $ex,
        }
    };
}

pub const COMMAND_SPECS: &[CommandSpec] = &[
    // Discovery
    spec!("search", "Discovery", &["discover", "find", "help"], false, false, false, None, "none", false, &["swapdrive search evict --json", "swapdrive search --capability read-only --json"]),
    spec!("describe", "Discovery", &["discover", "schema", "flags", "config"], false, false, false, None, "none", false, &["swapdrive describe --json", "swapdrive describe push --json", "swapdrive describe config budget --json"]),
    spec!("explain", "Discovery", &["discover", "guide", "policy", "mental-model"], false, false, false, None, "none", false, &["swapdrive explain policies", "swapdrive explain path renders/clip.mp4 --json"]),
    // Setup & Config
    spec!("onboard", "Setup & Config", &["setup", "init", "analyze", "wizard"], true, false, true, Some("--apply"), "none", false, &["swapdrive onboard --json", "swapdrive onboard --apply --preset local --json"]),
    spec!("init", "Setup & Config", &["setup", "config"], true, false, false, None, "none", false, &["swapdrive init --preset media --bucket my-bucket"]),
    spec!("config show", "Setup & Config", &["config", "inspect"], false, false, false, None, "none", false, &["swapdrive config show --json"]),
    spec!("config validate", "Setup & Config", &["config", "check", "validate"], false, false, false, None, "none", false, &["swapdrive config validate --json"]),
    spec!("config presets", "Setup & Config", &["config", "presets"], false, false, false, None, "none", false, &["swapdrive config presets --json"]),
    spec!("config tuning", "Setup & Config", &["config", "perf", "tuning"], false, false, false, None, "none", false, &["swapdrive config tuning --json"]),
    spec!("drives list", "Setup & Config", &["drives", "registry"], false, false, false, None, "none", false, &["swapdrive drives list --json"]),
    spec!("drives add", "Setup & Config", &["drives", "registry"], true, false, false, None, "none", false, &["swapdrive drives add my-drive ./swapdrive.toml"]),
    spec!("drives rm", "Setup & Config", &["drives", "registry"], true, false, false, None, "none", false, &["swapdrive drives rm my-drive"]),
    spec!("auth status", "Setup & Config", &["auth", "credentials", "verify", "bucket"], false, false, false, None, "ro", false, &["swapdrive auth status --json", "swapdrive auth status --verify --json"]),
    spec!("auth set-env", "Setup & Config", &["auth", "env", "credentials", "bucket"], true, false, false, None, "none", false, &["swapdrive auth set-env --role rw"]),
    spec!("auth set-keychain", "Setup & Config", &["auth", "keychain", "credentials", "bucket"], true, false, false, None, "none", false, &["swapdrive auth set-keychain --role ro"]),
    spec!("auth login gdrive", "Setup & Config", &["auth", "gdrive", "oauth"], true, false, false, None, "rw", false, &["swapdrive auth login gdrive --profile default"]),
    spec!("auth logout gdrive", "Setup & Config", &["auth", "gdrive", "oauth"], true, false, false, None, "none", false, &["swapdrive auth logout gdrive --profile default"]),
    spec!("auth gdrive-profiles", "Setup & Config", &["auth", "gdrive", "quota"], false, false, false, None, "ro", false, &["swapdrive auth gdrive-profiles --json"]),
    spec!("agent setup", "Setup & Config", &["agent", "claude", "cursor", "setup"], true, false, true, Some("--write"), "none", false, &["swapdrive agent setup --json", "swapdrive agent setup --write"]),
    spec!("agent prompt", "Setup & Config", &["agent", "prompt", "docs"], false, false, false, None, "none", false, &["swapdrive agent prompt"]),
    spec!("doctor", "Setup & Config", &["health", "check", "diagnose"], false, false, false, None, "ro", false, &["swapdrive doctor --json"]),
    // Inspect
    spec!("status", "Inspect", &["status", "usage", "budget", "disk"], false, false, false, None, "none", false, &["swapdrive status --json", "swapdrive status --remote --json"]),
    spec!("plan", "Inspect", &["plan", "evict", "budget", "preview"], false, false, true, None, "none", false, &["swapdrive plan --json"]),
    spec!("ls", "Inspect", &["list", "files", "stubs", "filter", "pipe"], false, false, false, None, "none", false, &["swapdrive ls --json", "swapdrive ls --state hot --policy offload --sort size --limit 10 --paths-only"]),
    spec!("info", "Inspect", &["info", "inspect", "stub", "policy"], false, false, false, None, "none", false, &["swapdrive info renders/clip.mp4 --json"]),
    spec!("insights", "Inspect", &["analytics", "savings", "costs"], false, false, false, None, "none", false, &["swapdrive insights --json"]),
    spec!("remote inventory", "Inspect", &["remote", "bucket", "inventory"], false, false, false, None, "ro", false, &["swapdrive remote inventory --json"]),
    // Transfers & Stubs
    spec!("push", "Transfers & Stubs", &["upload", "offload", "evict", "pipe"], true, true, true, Some("--execute"), "rw", true, &["swapdrive push renders/ --json", "swapdrive push renders/ --evict --execute --json", "swapdrive ls --state hot --policy offload --sort size --limit 5 --paths-only | swapdrive push --from-stdin --evict --execute --json"]),
    spec!("pull", "Transfers & Stubs", &["download", "restore", "hydrate", "pipe"], true, false, false, None, "ro", false, &["swapdrive pull renders/ --dry-run --json", "swapdrive pull renders/clip.mp4 --json", "swapdrive ls renders/ --stubs-only --paths-only | swapdrive pull --from-stdin --json"]),
    spec!("sync", "Transfers & Stubs", &["mirror", "backup", "restore", "pipe"], true, true, true, Some("--execute"), "rw", true, &["swapdrive sync --json", "swapdrive sync --execute --json"]),
    spec!("mv", "Transfers & Stubs", &["move", "rename", "stub"], true, false, false, None, "none", true, &["swapdrive mv old.mp4 new.mp4"]),
    spec!("rm", "Transfers & Stubs", &["remove", "delete", "stub", "pipe"], true, false, true, Some("--execute"), "none", true, &["swapdrive rm renders/old.mp4 --json", "swapdrive rm renders/old.mp4 --execute"]),
    spec!("pin add", "Transfers & Stubs", &["pin", "protect", "keep"], true, false, false, None, "none", false, &["swapdrive pin add active renders/ --ttl-hours 72 --reason \"in progress\""]),
    spec!("pin list", "Transfers & Stubs", &["pin", "list"], false, false, false, None, "none", false, &["swapdrive pin list --json"]),
    spec!("pin rm", "Transfers & Stubs", &["pin", "unpin"], true, false, false, None, "none", false, &["swapdrive pin rm active"]),
    spec!("pin gc", "Transfers & Stubs", &["pin", "cleanup"], true, false, false, None, "none", false, &["swapdrive pin gc"]),
    // Autopilot & Maintenance
    spec!("auto", "Autopilot & Maintenance", &["autopilot", "maintenance", "budget"], true, true, true, Some("--execute"), "rw", true, &["swapdrive auto --json", "swapdrive auto --execute --json"]),
    spec!("enforce", "Autopilot & Maintenance", &["budget", "evict", "cap"], true, false, true, Some("--execute"), "ro", true, &["swapdrive enforce --json", "swapdrive enforce --execute --json"]),
    spec!("gc", "Autopilot & Maintenance", &["cleanup", "staging", "gc"], true, false, true, Some("--execute"), "none", true, &["swapdrive gc --json", "swapdrive gc --execute"]),
    spec!("verify", "Autopilot & Maintenance", &["verify", "integrity", "stubs", "pipe"], false, false, false, None, "ro", false, &["swapdrive verify --json", "swapdrive verify --remote --json"]),
    spec!("reconcile", "Autopilot & Maintenance", &["recovery", "wal", "journal"], true, false, true, Some("--execute"), "ro", true, &["swapdrive reconcile --json", "swapdrive reconcile --execute"]),
    spec!("schedule print", "Autopilot & Maintenance", &["schedule", "cron", "launchd", "systemd"], false, false, false, None, "none", false, &["swapdrive schedule print"]),
    spec!("schedule install", "Autopilot & Maintenance", &["schedule", "install", "launchd", "systemd"], true, false, false, None, "none", false, &["swapdrive schedule install"]),
    spec!("schedule uninstall", "Autopilot & Maintenance", &["schedule", "uninstall"], true, false, false, None, "none", false, &["swapdrive schedule uninstall"]),
    spec!("schedule status", "Autopilot & Maintenance", &["schedule", "status"], false, false, false, None, "none", false, &["swapdrive schedule status --json"]),
    // Archive, Manifests & Catalog
    spec!("manifest export", "Archive, Manifests & Catalog", &["manifest", "export", "snapshot"], true, false, false, None, "ro", false, &["swapdrive manifest export -o manifest.json"]),
    spec!("manifest view", "Archive, Manifests & Catalog", &["manifest", "inspect"], false, false, false, None, "ro", false, &["swapdrive manifest view manifest.json --json"]),
    spec!("manifest verify", "Archive, Manifests & Catalog", &["manifest", "verify"], false, false, false, None, "ro", false, &["swapdrive manifest verify manifest.json --json"]),
    spec!("manifest diff", "Archive, Manifests & Catalog", &["manifest", "diff"], false, false, false, None, "ro", false, &["swapdrive manifest diff old.json new.json --json"]),
    spec!("archive put", "Archive, Manifests & Catalog", &["archive", "upload", "immutable"], false, true, true, Some("--execute"), "rw", true, &["swapdrive archive put /tmp/release.tar.gz --logical-path releases/v1.tar.gz --execute --json"]),
    spec!("archive snapshot-sqlite", "Archive, Manifests & Catalog", &["archive", "sqlite", "backup"], true, true, true, Some("--execute"), "rw", true, &["swapdrive archive snapshot-sqlite data/app.db --execute --json"]),
    spec!("catalog status", "Archive, Manifests & Catalog", &["catalog", "sqlite", "status"], false, false, false, None, "none", false, &["swapdrive catalog status --json"]),
    spec!("catalog compact", "Archive, Manifests & Catalog", &["catalog", "compact"], true, false, true, Some("--execute"), "none", true, &["swapdrive catalog compact --execute --json"]),
    spec!("catalog offload", "Archive, Manifests & Catalog", &["catalog", "offload"], true, true, true, Some("--execute"), "rw", true, &["swapdrive catalog offload --execute --json"]),
    spec!("catalog hydrate", "Archive, Manifests & Catalog", &["catalog", "hydrate"], true, false, true, Some("--execute"), "ro", false, &["swapdrive catalog hydrate --execute --json"]),
    spec!("url", "Archive, Manifests & Catalog", &["url", "presign", "share"], false, false, false, None, "ro", false, &["swapdrive url renders/clip.mp4 --expires 3600"]),
    // Mount, Bench & Telemetry
    spec!("mount start", "Mount, Bench & Telemetry", &["mount", "nfs", "vfs"], true, false, false, None, "ro", true, &["swapdrive mount start"]),
    spec!("mount stop", "Mount, Bench & Telemetry", &["mount", "unmount"], true, false, false, None, "none", false, &["swapdrive mount stop"]),
    spec!("mount status", "Mount, Bench & Telemetry", &["mount", "status"], false, false, false, None, "none", false, &["swapdrive mount status --json"]),
    spec!("mount check-stop", "Mount, Bench & Telemetry", &["mount", "stop"], false, false, false, None, "none", false, &["swapdrive mount check-stop --json"]),
    spec!("bench", "Mount, Bench & Telemetry", &["benchmark", "perf", "throughput"], true, true, false, None, "rw", true, &["swapdrive bench --json"]),
    spec!("bench compare", "Mount, Bench & Telemetry", &["benchmark", "compare", "providers"], true, true, false, None, "rw", true, &["swapdrive bench compare --json"]),
    spec!("bench tune", "Mount, Bench & Telemetry", &["benchmark", "tune", "concurrency"], true, true, true, Some("--apply"), "rw", true, &["swapdrive bench tune --apply --json"]),
    spec!("telemetry disable", "Mount, Bench & Telemetry", &["telemetry", "privacy"], true, false, false, None, "none", false, &["swapdrive telemetry disable"]),
    spec!("telemetry enable", "Mount, Bench & Telemetry", &["telemetry", "privacy"], true, false, false, None, "none", false, &["swapdrive telemetry enable"]),
    spec!("telemetry status", "Mount, Bench & Telemetry", &["telemetry", "privacy"], false, false, false, None, "none", false, &["swapdrive telemetry status --json"]),
    spec!("telemetry preview", "Mount, Bench & Telemetry", &["telemetry", "privacy"], false, false, false, None, "none", false, &["swapdrive telemetry preview --json"]),
    spec!("telemetry reset-id", "Mount, Bench & Telemetry", &["telemetry", "privacy"], true, false, false, None, "none", false, &["swapdrive telemetry reset-id"]),
    spec!("feedback", "Mount, Bench & Telemetry", &["feedback", "bug"], false, true, true, Some("--send"), "none", false, &["swapdrive feedback --message \"...\" --json"]),
];

pub fn find_command_spec(path: &str) -> Option<&'static CommandSpec> {
    let norm = normalize_cmd_query(path);
    COMMAND_SPECS.iter().find(|s| s.path == norm)
}

fn normalize_cmd_query(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let trimmed = lower
        .strip_prefix("swapdrive ")
        .or_else(|| lower.strip_prefix("cold "))
        .unwrap_or(&lower);
    trimmed.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[derive(Clone, Debug, Serialize)]
struct ClapOptionInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    short: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    long: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value_name: Option<String>,
    takes_value: bool,
    #[serde(skip_serializing_if = "is_false")]
    multiple: bool,
    #[serde(skip_serializing_if = "is_false")]
    required: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    possible_values: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    help: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct ClapPositionalInfo {
    name: String,
    #[serde(skip_serializing_if = "is_false")]
    required: bool,
    #[serde(skip_serializing_if = "is_false")]
    multiple: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    help: Option<String>,
}

#[derive(Clone, Debug)]
struct ClapLeafInfo {
    path: String,
    aliases: Vec<String>,
    summary: String,
    positionals: Vec<ClapPositionalInfo>,
    options: Vec<ClapOptionInfo>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn extract_arg_option(arg: &clap::Arg) -> ClapOptionInfo {
    let takes_value = arg.get_action().takes_values();
    let multiple = matches!(
        arg.get_action(),
        clap::ArgAction::Append | clap::ArgAction::Count
    ) || arg
        .get_num_args()
        .map(|r| r.max_values() > 1)
        .unwrap_or(false);
    let possible_values: Vec<String> = arg
        .get_possible_values()
        .into_iter()
        .filter(|pv| !pv.is_hide_set())
        .map(|pv| pv.get_name().to_string())
        .collect();
    let default = arg
        .get_default_values()
        .first()
        .map(|v| v.to_string_lossy().into_owned());
    let value_name = if takes_value {
        arg.get_value_names()
            .and_then(|v| v.first())
            .map(|s| s.to_string())
            .or_else(|| Some(arg.get_id().as_str().to_ascii_uppercase()))
    } else {
        None
    };
    ClapOptionInfo {
        short: arg.get_short().map(|c| format!("-{c}")),
        long: arg.get_long().map(|s| format!("--{s}")),
        value_name,
        takes_value,
        multiple,
        required: arg.is_required_set(),
        possible_values,
        default,
        help: arg.get_help().map(|h| h.to_string()),
    }
}

fn collect_clap_leaves(
    cmd: &clap::Command,
    prefix: &str,
    global_ids: &HashSet<String>,
    out: &mut BTreeMap<String, ClapLeafInfo>,
) {
    let visible_subs: Vec<&clap::Command> = cmd
        .get_subcommands()
        .filter(|s| !s.is_hide_set() && s.get_name() != "help")
        .collect();

    if !prefix.is_empty() && visible_subs.is_empty() {
        let mut positionals = Vec::new();
        let mut options = Vec::new();
        for arg in cmd.get_arguments() {
            if arg.is_hide_set() {
                continue;
            }
            let id = arg.get_id().as_str();
            if id == "help" || id == "version" || global_ids.contains(id) {
                continue;
            }
            if arg.is_positional() {
                let multiple = matches!(arg.get_action(), clap::ArgAction::Append)
                    || arg
                        .get_num_args()
                        .map(|r| r.max_values() > 1)
                        .unwrap_or(false);
                positionals.push(ClapPositionalInfo {
                    name: arg
                        .get_value_names()
                        .and_then(|v| v.first())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| id.to_ascii_uppercase()),
                    required: arg.is_required_set(),
                    multiple,
                    help: arg.get_help().map(|h| h.to_string()),
                });
            } else {
                options.push(extract_arg_option(arg));
            }
        }
        let aliases: Vec<String> = cmd.get_all_aliases().map(String::from).collect();
        let summary = cmd
            .get_about()
            .map(|a| a.to_string())
            .unwrap_or_default();
        out.insert(
            prefix.to_string(),
            ClapLeafInfo {
                path: prefix.to_string(),
                aliases,
                summary,
                positionals,
                options,
            },
        );
        return;
    }

    // Some commands (like `bench`) are both runnable directly AND have subcommands.
    if prefix == "bench" {
        let mut positionals = Vec::new();
        let mut options = Vec::new();
        for arg in cmd.get_arguments() {
            if arg.is_hide_set() {
                continue;
            }
            let id = arg.get_id().as_str();
            if id == "help" || id == "version" || global_ids.contains(id) {
                continue;
            }
            if arg.is_positional() {
                positionals.push(ClapPositionalInfo {
                    name: id.to_ascii_uppercase(),
                    required: arg.is_required_set(),
                    multiple: false,
                    help: arg.get_help().map(|h| h.to_string()),
                });
            } else {
                options.push(extract_arg_option(arg));
            }
        }
        out.insert(
            prefix.to_string(),
            ClapLeafInfo {
                path: prefix.to_string(),
                aliases: cmd.get_all_aliases().map(String::from).collect(),
                summary: cmd.get_about().map(|a| a.to_string()).unwrap_or_default(),
                positionals,
                options,
            },
        );
    }

    for sub in visible_subs {
        let next = if prefix.is_empty() {
            sub.get_name().to_string()
        } else {
            format!("{prefix} {}", sub.get_name())
        };
        collect_clap_leaves(sub, &next, global_ids, out);
    }
}

struct ClapRegistry {
    leaves: BTreeMap<String, ClapLeafInfo>,
    globals: Vec<ClapOptionInfo>,
}

fn clap_registry() -> &'static ClapRegistry {
    static REG: OnceLock<ClapRegistry> = OnceLock::new();
    REG.get_or_init(|| {
        let root = crate::Cli::command();
        let mut global_ids = HashSet::new();
        let mut globals = Vec::new();
        for arg in root.get_arguments() {
            if arg.is_hide_set() {
                continue;
            }
            let id = arg.get_id().as_str();
            if id == "help" || id == "version" {
                continue;
            }
            global_ids.insert(id.to_string());
            globals.push(extract_arg_option(arg));
        }
        let mut leaves = BTreeMap::new();
        collect_clap_leaves(&root, "", &global_ids, &mut leaves);
        ClapRegistry { leaves, globals }
    })
}

fn resolve_command_path(raw: &str) -> Option<&'static CommandSpec> {
    let norm = normalize_cmd_query(raw);
    if let Some(s) = COMMAND_SPECS.iter().find(|s| s.path == norm) {
        return Some(s);
    }
    let reg = clap_registry();
    for leaf in reg.leaves.values() {
        if leaf.aliases.iter().any(|a| a == &norm) {
            return find_command_spec(&leaf.path);
        }
    }
    None
}

// ---------- Grouped Root Help ----------

pub fn render_grouped_root_help() -> String {
    let reg = clap_registry();
    let mut out = String::with_capacity(4096);
    out.push_str("SwapDrive — hot/cold object storage, folder mirror backup, and agent-first swap CLI\n\n");
    out.push_str("Usage: swapdrive [OPTIONS] <COMMAND>\n\n");

    let groups: &[(&str, &[(&str, &str)])] = &[
        (
            "Start & Discover",
            &[
                ("onboard", "Analyze a folder and generate swapdrive.toml (--apply)"),
                ("init", "Create swapdrive.toml from a preset"),
                ("search", "Find commands, config keys, and topics by keyword"),
                ("describe", "Inspect flags, side effects, and config schema (--json)"),
                ("explain", "Read mental-model cards or `explain path <file>`"),
                ("doctor", "Check config, auth, registry, and local health"),
            ],
        ),
        (
            "Inspect",
            &[
                ("status", "Show local SSD usage, hot cap, and offloaded totals"),
                ("ls", "List hot, mirrored, and offloaded files (filter/sort/--paths-only)"),
                ("info", "Inspect state, policy, and remote metadata for a path"),
                ("plan", "Preview which files qualify for budget eviction"),
                ("insights", "Summarize SSD savings, traffic, and cost estimates"),
                ("remote", "Inspect remote bucket inventory"),
            ],
        ),
        (
            "Transfer & Stubs",
            &[
                ("push", "Upload files to remote (dry-run default; --evict --execute, --from-stdin)"),
                ("pull", "Restore offloaded stubs with SHA-256 check (--dry-run, --from-stdin)"),
                ("sync", "Mirror backup folders without evicting local copies (--execute)"),
                ("mv", "Rename a local file and/or stub safely"),
                ("rm", "Delete a local file and/or stub safely (--execute)"),
                ("pin", "Protect paths temporarily from budget eviction (add/list/rm/gc)"),
            ],
        ),
        (
            "Autopilot & Maintenance",
            &[
                ("auto", "Run reconcile + sync + enforce + gc (--execute)"),
                ("enforce", "Evict cold files until within hot_cap_bytes (--execute)"),
                ("verify", "Validate stub paths, bucket binding, and remote sizes (--remote)"),
                ("reconcile", "Recover incomplete crash WAL transactions (--execute)"),
                ("gc", "Clean stale temp/staging artifacts (--execute)"),
                ("schedule", "Print/install/check launchd or systemd autopilot timer"),
            ],
        ),
        (
            "Archive, Config & Ops",
            &[
                ("archive", "1-RTT single-file publish (`archive put`) and SQLite snapshots"),
                ("manifest", "Export, view, verify, and diff signed manifests"),
                ("catalog", "Inspect, compact, offload, or hydrate local SQLite catalog"),
                ("url", "Generate a read-only presigned URL for an object"),
                ("config", "Show, validate, list presets, or view transfer tuning"),
                ("drives", "List, add, or remove registered drives"),
                ("auth", "Inspect credentials, store Keychain keys, or manage Google Drive OAuth"),
                ("agent", "Generate/update CLAUDE.md, AGENTS.md, Cursor rules, and skills"),
                ("mount", "Manage optional read-only rclone NFS mount"),
                ("bench", "Benchmark throughput, compare providers, or auto-tune"),
                ("telemetry", "Inspect, preview, enable, or disable anonymous daily pings"),
                ("feedback", "Submit concise CLI/bug feedback (--send)"),
            ],
        ),
    ];

    for (title, rows) in groups {
        out.push_str(title);
        out.push_str(":\n");
        for (name, fallback) in *rows {
            let desc = reg
                .leaves
                .get(*name)
                .map(|l| l.summary.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(fallback);
            out.push_str(&format!("  {name:<12} {desc}\n"));
        }
        out.push('\n');
    }

    out.push_str("Global Options:\n");
    out.push_str("  -c, --config <PATH>      Path to swapdrive.toml\n");
    out.push_str("  -d, --drive <NAME>       Named drive from ~/.config/swapdrive/drives.toml\n");
    out.push_str("      --set <KEY=VALUE>    Inline config override (repeatable)\n");
    out.push_str("      --json               Machine-readable JSON output (or SWAPDRIVE_OUTPUT=json)\n");
    out.push_str("  -h, --help               Print help\n");
    out.push_str("  -V, --version            Print version\n\n");
    out.push_str("Tip: run `swapdrive describe <cmd> --json` for exact flags & side effects, or `swapdrive <cmd> --help`.\n");
    out
}

// ---------- Config Schema Introspection (Derived Directly from SwapConfig) ----------

#[derive(Clone, Debug, Serialize)]
pub struct ConfigKeyInfo {
    pub key: String,
    pub section: String,
    pub value_type: &'static str,
    pub default: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<&'static str>,
}

fn config_key_description(key: &str) -> Option<&'static str> {
    Some(match key {
        "version" => "Config schema version (must be 1).",
        "drive.name" => "Unique drive identifier used in registry and telemetry.",
        "drive.root" => "Drive root directory relative to swapdrive.toml (default `.`).",
        "drive.scan_root" => "Subtree scanned for budget/status relative to drive root.",
        "drive.state_dir" => "Local state directory holding swapdrive.sqlite, locks, and cache.",
        "drive.journal_path" => "Append-only crash-recovery WAL JSONL path.",
        "drive.stop_file" => "Optional kill-switch file path; when present, write commands exit 2.",
        "drive.stub_suffix" => "Filename suffix for offloaded JSON stubs (default `.offloaded`).",
        "backend.kind" => "Storage backend: `r2`, `s3`, `b2`, `local`, or `gdrive`.",
        "backend.bucket" => "Remote bucket name.",
        "backend.prefix" => "Remote object key prefix inside the bucket.",
        "backend.endpoint" => "Custom S3/R2 endpoint URL (https://...).",
        "backend.local_path" => "Filesystem directory for `backend.kind = \"local\"`.",
        "backend.storage_class" => "Default S3/R2 storage class (`standard`, `standard_ia`, `glacier_ir`).",
        "layout.mode" => "Object key layout: `hybrid`, `cas`, `cas_named`, or `readable`.",
        "layout.write_mode" => "Write conflict mode: `overwrite` or `create_only`.",
        "layout.pack_enabled" => "Pack small files into larger tar objects for fast range pulls.",
        "layout.standalone_min_bytes" => "Minimum file size uploaded standalone instead of packed.",
        "budget.enabled" => "Enable automatic hot-cap enforcement during `enforce`/`auto`.",
        "budget.hot_cap_bytes" => "Maximum local private bytes before eviction triggers.",
        "budget.low_water_bytes" => "Target local private bytes after eviction finishes.",
        "budget.min_host_free_bytes" => "Host free-disk floor enforced before pulls (exit 4 on breach).",
        "budget.keep_local" => "Glob patterns always kept local and never evicted.",
        "budget.mirror_paths" => "Paths backed up via `sync` without ever evicting local copies.",
        "budget.never_offload" => "Hardcoded/extra patterns never uploaded or evicted.",
        "budget.settle_seconds" => "Minimum seconds since mtime before a file can be pushed.",
        "budget.max_ia_restore_bytes" => "Cap on bytes restored from STANDARD_IA per pull.",
        "scan.exclude_dir_names" => "Directory basenames skipped during walks (`.git`, `node_modules`, ...).",
        "scan.exclude_paths" => "Relative paths excluded from scans.",
        "scan.exclude_globs" => "Glob patterns excluded from scans.",
        "scan.secret_name_regex" => "Regex for secret filenames excluded from uploads.",
        "scan.secret_content_regex" => "Regex for high-confidence secret tokens excluded from uploads.",
        "scan.skip_sqlite" => "Skip live SQLite database files during normal push/sync.",
        "transfer.upload_concurrency" => "Parallel uploads (0 = auto-tuned).",
        "transfer.download_concurrency" => "Parallel downloads (0 = auto-tuned).",
        "transfer.per_run_upload_cap_bytes" => "Maximum bytes uploaded in a single push run.",
        "transfer.remote_cap_bytes" => "Maximum total remote bytes allowed for this drive.",
        _ => return None,
    })
}

fn toml_value_type(v: &toml::Value) -> &'static str {
    match v {
        toml::Value::String(_) => "string",
        toml::Value::Integer(_) => "integer",
        toml::Value::Float(_) => "number",
        toml::Value::Boolean(_) => "boolean",
        toml::Value::Array(_) => "array",
        toml::Value::Table(_) => "table",
        toml::Value::Datetime(_) => "datetime",
    }
}

fn config_key_catalog() -> &'static Vec<ConfigKeyInfo> {
    static CATALOG: OnceLock<Vec<ConfigKeyInfo>> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let mut out = Vec::new();
        let populated = SwapConfig::fully_populated_for_schema();
        let defaults = SwapConfig::default();
        let Ok(toml::Value::Table(pop_tbl)) = toml::Value::try_from(&populated) else {
            return out;
        };
        let def_val = toml::Value::try_from(&defaults).ok();

        fn lookup_toml<'a>(root: Option<&'a toml::Value>, dotted: &str) -> Option<&'a toml::Value> {
            let mut cur = root?;
            for seg in dotted.split('.') {
                cur = cur.get(seg)?;
            }
            Some(cur)
        }

        fn walk(
            prefix: &str,
            tbl: &toml::map::Map<String, toml::Value>,
            def_root: Option<&toml::Value>,
            out: &mut Vec<ConfigKeyInfo>,
        ) {
            for (k, v) in tbl {
                let full = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                if let toml::Value::Table(sub) = v {
                    if full == "layout.content_type_map" {
                        let def_json = lookup_toml(def_root, &full)
                            .and_then(|dv| serde_json::to_value(dv).ok())
                            .unwrap_or(Value::Object(Default::default()));
                        out.push(ConfigKeyInfo {
                            section: "layout".to_string(),
                            description: config_key_description(&full),
                            key: full,
                            value_type: "table",
                            default: def_json,
                        });
                    } else {
                        walk(&full, sub, def_root, out);
                    }
                } else {
                    let section = full
                        .split('.')
                        .next()
                        .unwrap_or("root")
                        .to_string();
                    let def_json = lookup_toml(def_root, &full)
                        .and_then(|dv| serde_json::to_value(dv).ok())
                        .unwrap_or(Value::Null);
                    out.push(ConfigKeyInfo {
                        section,
                        description: config_key_description(&full),
                        key: full,
                        value_type: toml_value_type(v),
                        default: def_json,
                    });
                }
            }
        }

        walk("", &pop_tbl, def_val.as_ref(), &mut out);
        out
    })
}

pub fn validate_config_override_key(key: &str) -> Result<()> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err(SwapError::invalid_arg("empty --set config key"));
    }
    if trimmed.starts_with("layout.content_type_map.") && trimmed.len() > "layout.content_type_map.".len() {
        return Ok(());
    }
    let catalog = config_key_catalog();
    if catalog.iter().any(|k| k.key == trimmed) {
        return Ok(());
    }
    let best = best_fuzzy_match(trimmed, catalog.iter().map(|k| k.key.as_str()));
    let mut msg = format!("unknown --set key \"{trimmed}\"");
    if let Some(cand) = best {
        msg.push_str(&format!("; did you mean \"{cand}\"?"));
    }
    Err(SwapError::invalid_arg(msg))
}

// ---------- Fuzzy Typo Helpers ----------

fn edit_distance(a: &str, b: &str) -> usize {
    let ab: Vec<char> = a.chars().collect();
    let bb: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=bb.len()).collect();
    let mut curr = vec![0usize; bb.len() + 1];
    for (i, &ac) in ab.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in bb.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bb.len()]
}

fn best_fuzzy_match<'a>(needle: &str, candidates: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let low = needle.to_ascii_lowercase();
    let max_dist = (low.len() / 2).clamp(2, 4);
    let mut best: Option<(&'a str, usize)> = None;
    for cand in candidates {
        let d = edit_distance(&low, &cand.to_ascii_lowercase());
        if d <= max_dist && best.map(|(_, bd)| d < bd).unwrap_or(true) {
            best = Some((cand, d));
        }
    }
    best.map(|(s, _)| s)
}

pub fn suggest_subcommand_typo(parent: Option<&str>, bad: &str) -> Option<&'static str> {
    let low = bad.to_ascii_lowercase();
    if let Some(p) = parent {
        let pfx = format!("{} ", p.to_ascii_lowercase());
        let children = COMMAND_SPECS
            .iter()
            .filter(|s| s.path.starts_with(&pfx))
            .map(|s| (s.path, s.path.strip_prefix(&pfx).unwrap_or(s.path)));
        let max_dist = (low.len() / 2).clamp(1, 3);
        let mut best: Option<(&'static str, usize)> = None;
        for (full, leaf) in children {
            let d = edit_distance(&low, leaf);
            if d <= max_dist && best.map(|(_, bd)| d < bd).unwrap_or(true) {
                best = Some((full, d));
            }
        }
        return best.map(|(s, _)| s);
    }
    best_fuzzy_match(&low, COMMAND_SPECS.iter().map(|s| s.path))
}

// ---------- Explain Cards (6 Core Mental-Model Topics + Live `explain path`) ----------

#[derive(Clone, Copy, Debug, Serialize)]
pub struct ExplainRow {
    pub term: &'static str,
    pub behavior: &'static str,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct ExplainTopic {
    pub topic: &'static str,
    pub title: &'static str,
    pub overview: &'static str,
    pub rows: &'static [ExplainRow],
    pub examples: &'static [&'static str],
}

pub const EXPLAIN_TOPICS: &[ExplainTopic] = &[
    ExplainTopic {
        topic: "policies",
        title: "Storage Policies (keep vs mirror vs offload)",
        overview: "Every tracked file maps to one of three policies evaluated in order: hardcoded control/secret protection, explicit [policy.rules], budget.keep_local / mirror_paths, and default offload.",
        rows: &[
            ExplainRow { term: "keep", behavior: "Stays local on SSD; never uploaded or evicted (source code, configs, secrets, SQLite, active pins)." },
            ExplainRow { term: "mirror", behavior: "Backed up to remote via `swapdrive sync --execute`, but local copy is never evicted." },
            ExplainRow { term: "offload", behavior: "Uploaded to remote and eligible for eviction into a tiny `<path>.offloaded` JSON stub." },
        ],
        examples: &["swapdrive explain path renders/clip.mp4 --json", "swapdrive ls --policy offload --sort size --limit 10"],
    },
    ExplainTopic {
        topic: "workflows",
        title: "Core Agent & Operator Workflows",
        overview: "SwapDrive composes cleanly with standard shell pipes (`ls --paths-only | push/pull --from-stdin`) and JSON output (`--json` or `SWAPDRIVE_OUTPUT=json`).",
        rows: &[
            ExplainRow { term: "Onboard", behavior: "`swapdrive onboard --json` (read-only) -> confirm policies -> `swapdrive onboard --apply --json`." },
            ExplainRow { term: "Budget sweep", behavior: "`swapdrive ls --state hot --policy offload --sort size --limit 10 --paths-only | swapdrive push --from-stdin --evict --execute --json`." },
            ExplainRow { term: "Selective pull", behavior: "`swapdrive ls renders/ --stubs-only --glob '*.mp4' --paths-only | swapdrive pull --from-stdin --json`." },
            ExplainRow { term: "Maintenance", behavior: "`swapdrive auto --json` (dry-run) -> `swapdrive auto --execute --json`." },
        ],
        examples: &["swapdrive status --json", "swapdrive verify --json"],
    },
    ExplainTopic {
        topic: "dry-run",
        title: "Dry-Run Polarity & Exit Codes",
        overview: "Destructive or upload-mutating commands preview by default and require `--execute` (or `--apply`/`--write`/`--send`). Read/restore commands (`pull`, `mv`, `pin`) act directly.",
        rows: &[
            ExplainRow { term: "Dry-run default", behavior: "`push`, `sync`, `rm`, `auto`, `enforce`, `gc`, `reconcile`, `archive put`, `catalog compact/offload/hydrate` require `--execute`." },
            ExplainRow { term: "Immediate", behavior: "`pull` (use `--dry-run` to preview), `mv`, `pin add/rm/gc`, `init`, `drives add/rm`." },
            ExplainRow { term: "Exit codes", behavior: "0=ok, 1=runtime/missing/remote error, 2=refused/STOP/lock/config/usage, 3=auth, 4=disk floor, 5=conflict." },
        ],
        examples: &["swapdrive push renders/ --evict --json", "swapdrive pull renders/ --dry-run --json"],
    },
    ExplainTopic {
        topic: "stubs",
        title: "Offloaded Stubs (.offloaded)",
        overview: "Evicting a file replaces it atomically with `<file>.offloaded` JSON containing exact `path`, `bytes`, `sha256`, `key`, and `bucket` after a WAL-fsynced commit.",
        rows: &[
            ExplainRow { term: "Restore", behavior: "`swapdrive pull <path>` downloads, verifies SHA-256, restores mtime/mode, and removes the stub." },
            ExplainRow { term: "Move/Delete", behavior: "Always use `swapdrive mv` / `swapdrive rm --execute`; never rename `.offloaded` manually or `pull` will refuse redirected restore." },
            ExplainRow { term: "Verify", behavior: "`swapdrive verify --json` validates stub JSON, path binding, and bucket; `--remote` checks object sizes." },
        ],
        examples: &["swapdrive ls --stubs-only --json", "swapdrive verify --json"],
    },
    ExplainTopic {
        topic: "locks",
        title: "Concurrency, Reader/Writer Locks & Pins",
        overview: "Multiple readers (`status`, `ls`, `info`, `pull`, `verify`) run concurrently while writers acquire a non-blocking exclusive `write.lock`.",
        rows: &[
            ExplainRow { term: "write.lock", behavior: "Held by mutating commands (`push`, `sync`, `auto`, `enforce`, `rm`); contention returns exit 2 with `reason=lock_busy, retryable=true`." },
            ExplainRow { term: "read.lock", behavior: "Shared reader lock acquired by `pull`/`ls`/`status`; never blocks other readers." },
            ExplainRow { term: "pins", behavior: "`swapdrive pin add <id> <path>` blocks eviction for active paths (allowed even when STOP is set)." },
        ],
        examples: &["swapdrive pin add train checkpoints/ --ttl-hours 48 --reason \"active run\""],
    },
    ExplainTopic {
        topic: "stop",
        title: "Kill Switch (.swapdrive/STOP)",
        overview: "Creating `.swapdrive/STOP` (or configured `drive.stop_file`) immediately halts write/evict commands with exit 2 (`kind=stopped`).",
        rows: &[
            ExplainRow { term: "Blocked", behavior: "`push --execute`, `sync --execute`, `auto --execute`, `enforce --execute`, `rm --execute`, `mv`, `gc --execute`, `archive put --execute`." },
            ExplainRow { term: "Allowed", behavior: "All read/inspect commands (`status`, `ls`, `info`, `verify`), `pull`, and `pin add` (adding safety protection)." },
        ],
        examples: &["swapdrive status --json", "swapdrive pin add safe critical/ --reason \"protect during stop\""],
    },
];

#[derive(Clone, Debug, Serialize)]
pub struct ExplainTopicSummary {
    pub topic: &'static str,
    pub title: &'static str,
    pub overview: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExplainTopicList {
    pub schema_version: u32,
    pub topics: Vec<ExplainTopicSummary>,
    pub hint: &'static str,
}

pub fn list_explain_topics() -> ExplainTopicList {
    ExplainTopicList {
        schema_version: INTROSPECT_SCHEMA_VERSION,
        topics: EXPLAIN_TOPICS
            .iter()
            .map(|t| ExplainTopicSummary {
                topic: t.topic,
                title: t.title,
                overview: t.overview,
            })
            .collect(),
        hint: "Run `swapdrive explain <topic>` or `swapdrive explain path <file>` for a live policy trace.",
    }
}

pub fn find_explain_topic(topic: &str) -> Option<&'static ExplainTopic> {
    let low = topic.trim().to_ascii_lowercase();
    EXPLAIN_TOPICS.iter().find(|t| t.topic == low)
}

pub fn suggest_explain_topic(bad: &str) -> Option<&'static str> {
    best_fuzzy_match(bad, EXPLAIN_TOPICS.iter().map(|t| t.topic))
}

#[derive(Clone, Debug, Serialize)]
pub struct ExplainPathReport {
    pub schema_version: u32,
    #[serde(flatten)]
    pub info: InfoReport,
    pub next_commands: Vec<String>,
}

pub fn run_explain_path(
    root: &Path,
    cfg: &SwapConfig,
    raw_target: &str,
) -> Result<ExplainPathReport> {
    let info = run_info(root, cfg, raw_target)?;
    let quoted = crate::error::shell_quote_path(&info.path);
    let mut next_commands = Vec::new();
    match info.state.as_str() {
        "offloaded" => {
            next_commands.push(format!("swapdrive pull {quoted} --dry-run --json"));
            next_commands.push(format!("swapdrive pull {quoted} --json"));
        }
        "hot" | "mirrored" if info.policy == "offload" => {
            next_commands.push(format!("swapdrive push {quoted} --evict --json"));
            next_commands.push(format!("swapdrive push {quoted} --evict --execute --json"));
        }
        "hot" if info.policy == "mirror" => {
            next_commands.push(format!("swapdrive sync {quoted} --json"));
            next_commands.push(format!("swapdrive sync {quoted} --execute --json"));
        }
        "directory" => {
            next_commands.push(format!("swapdrive ls {quoted} --sort size --limit 20 --json"));
        }
        "both" => {
            next_commands.push(format!("swapdrive verify {quoted} --json"));
        }
        _ => {}
    }
    Ok(ExplainPathReport {
        schema_version: INTROSPECT_SCHEMA_VERSION,
        info,
        next_commands,
    })
}

// ---------- Search ----------

#[derive(Clone, Debug, Serialize)]
pub struct SearchHit {
    pub kind: &'static str,
    pub id: String,
    pub group: String,
    pub summary: String,
    pub score: u32,
    pub next_cmd: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SearchReport {
    pub schema_version: u32,
    pub query: String,
    pub total_matches: usize,
    pub shown: usize,
    pub hits: Vec<SearchHit>,
}

pub fn run_search(
    query: &str,
    kind: &str,
    capability: Option<&str>,
    tag: Option<&str>,
    limit: usize,
) -> Result<SearchReport> {
    let kind_low = kind.trim().to_ascii_lowercase();
    if !matches!(kind_low.as_str(), "all" | "cmd" | "config" | "topic") {
        return Err(SwapError::invalid_arg(format!(
            "invalid --kind {kind:?}; expected one of: all, cmd, config, topic"
        )));
    }
    let cap_low = capability.map(|c| c.trim().to_ascii_lowercase());
    if let Some(ref c) = cap_low {
        if !matches!(c.as_str(), "read-only" | "mutating" | "dry-run") {
            return Err(SwapError::invalid_arg(format!(
                "invalid --capability {c:?}; expected one of: read-only, mutating, dry-run"
            )));
        }
    }
    let tag_low = tag.map(|t| t.trim().to_ascii_lowercase());
    let q_low = query.trim().to_ascii_lowercase();
    let tokens: Vec<&str> = q_low.split_whitespace().collect();

    let mut hits = Vec::new();
    let reg = clap_registry();

    if kind_low == "all" || kind_low == "cmd" {
        for spec in COMMAND_SPECS {
            if let Some(ref cap) = cap_low {
                let matches_cap = match cap.as_str() {
                    "read-only" => !spec.mutates_local && !spec.mutates_remote,
                    "mutating" => spec.mutates_local || spec.mutates_remote,
                    "dry-run" => spec.dry_run_default,
                    _ => false,
                };
                if !matches_cap {
                    continue;
                }
            }
            if let Some(ref t) = tag_low {
                if !spec.tags.iter().any(|st| st.eq_ignore_ascii_case(t)) {
                    continue;
                }
            }
            let summary = reg
                .leaves
                .get(spec.path)
                .map(|l| l.summary.clone())
                .unwrap_or_default();
            let score = score_match(
                &q_low,
                &tokens,
                spec.path,
                &summary,
                spec.tags,
            );
            if score > 0 {
                hits.push(SearchHit {
                    kind: "cmd",
                    id: spec.path.to_string(),
                    group: spec.group.to_string(),
                    summary,
                    score,
                    next_cmd: format!("swapdrive describe {} --json", spec.path),
                });
            }
        }
    }

    if (kind_low == "all" || kind_low == "config") && cap_low.is_none() && tag_low.is_none() {
        for cfg_key in config_key_catalog() {
            let desc = cfg_key.description.unwrap_or(cfg_key.value_type);
            let score = score_match(&q_low, &tokens, &cfg_key.key, desc, &[&cfg_key.section]);
            if score > 0 {
                hits.push(SearchHit {
                    kind: "config",
                    id: cfg_key.key.clone(),
                    group: format!("config.{}", cfg_key.section),
                    summary: desc.to_string(),
                    score,
                    next_cmd: format!("swapdrive describe config {} --json", cfg_key.key),
                });
            }
        }
    }

    if (kind_low == "all" || kind_low == "topic") && cap_low.is_none() && tag_low.is_none() {
        for topic in EXPLAIN_TOPICS {
            let score = score_match(&q_low, &tokens, topic.topic, topic.overview, &[topic.title]);
            if score > 0 {
                hits.push(SearchHit {
                    kind: "topic",
                    id: topic.topic.to_string(),
                    group: "explain".to_string(),
                    summary: topic.title.to_string(),
                    score,
                    next_cmd: format!("swapdrive explain {}", topic.topic),
                });
            }
        }
    }

    hits.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    let total_matches = hits.len();
    if limit > 0 && hits.len() > limit {
        hits.truncate(limit);
    }

    Ok(SearchReport {
        schema_version: INTROSPECT_SCHEMA_VERSION,
        query: query.trim().to_string(),
        total_matches,
        shown: hits.len(),
        hits,
    })
}

fn score_match(
    q_low: &str,
    tokens: &[&str],
    id: &str,
    summary: &str,
    tags: &[&str],
) -> u32 {
    if q_low.is_empty() {
        return 10;
    }
    let id_low = id.to_ascii_lowercase();
    let sum_low = summary.to_ascii_lowercase();
    let mut score = 0u32;
    if id_low == q_low {
        score += 100;
    } else if id_low.starts_with(q_low) {
        score += 70;
    } else if id_low.contains(q_low) {
        score += 45;
    }
    for tok in tokens {
        let mut matched = false;
        if id_low.split([' ', '.', '_']).any(|seg| seg == *tok) {
            score += 35;
            matched = true;
        } else if id_low.contains(tok) {
            score += 20;
            matched = true;
        }
        if tags.iter().any(|t| t.eq_ignore_ascii_case(tok)) {
            score += 30;
            matched = true;
        } else if tags.iter().any(|t| t.to_ascii_lowercase().contains(tok)) {
            score += 15;
            matched = true;
        }
        if sum_low.contains(tok) {
            score += 10;
            matched = true;
        }
        if !matched {
            return 0;
        }
    }
    score
}

// ---------- Describe (Lean Clap-Derived Schema) ----------

pub enum DescribeOutput {
    Json(Value),
    Text(String),
}

pub fn run_describe(
    target: &[String],
    globals: bool,
    want_json: bool,
) -> Result<DescribeOutput> {
    let reg = clap_registry();

    if globals && target.is_empty() {
        let val = json!({
            "schema_version": INTROSPECT_SCHEMA_VERSION,
            "kind": "global_options",
            "global_options": reg.globals,
        });
        if want_json {
            return Ok(DescribeOutput::Json(val));
        }
        let mut txt = String::from("Global Options (accepted on any command):\n");
        for opt in &reg.globals {
            txt.push_str(&format_option_line(opt));
        }
        return Ok(DescribeOutput::Text(txt));
    }

    if target.is_empty() {
        let cmds: Vec<Value> = COMMAND_SPECS
            .iter()
            .map(|s| {
                let summary = reg
                    .leaves
                    .get(s.path)
                    .map(|l| l.summary.as_str())
                    .unwrap_or("");
                json!({
                    "command": s.path,
                    "group": s.group,
                    "summary": summary,
                    "mutates": s.mutates_local || s.mutates_remote,
                    "dry_run_default": s.dry_run_default,
                })
            })
            .collect();
        if want_json {
            return Ok(DescribeOutput::Json(json!({
                "schema_version": INTROSPECT_SCHEMA_VERSION,
                "kind": "command_index",
                "count": cmds.len(),
                "commands": cmds,
                "hint": "Run `swapdrive describe <cmd> --json`, `swapdrive describe config --json`, or `swapdrive describe --globals --json`.",
            })));
        }
        let mut txt = format!("SwapDrive commands ({} total):\n", COMMAND_SPECS.len());
        let mut cur_group = "";
        for s in COMMAND_SPECS {
            if s.group != cur_group {
                cur_group = s.group;
                txt.push_str(&format!("\n{cur_group}:\n"));
            }
            let summary = reg
                .leaves
                .get(s.path)
                .map(|l| l.summary.as_str())
                .unwrap_or("");
            txt.push_str(&format!("  {:<26} {summary}\n", s.path));
        }
        return Ok(DescribeOutput::Text(txt));
    }

    let joined = target.join(" ");
    let norm = normalize_cmd_query(&joined);

    // `describe config [section|key]`
    if norm == "config" || norm.starts_with("config ") {
        let rest = norm.strip_prefix("config").unwrap_or("").trim();
        let is_config_subcmd = matches!(rest, "show" | "validate" | "presets" | "tuning");
        if !is_config_subcmd {
            return describe_config(rest, want_json);
        }
    }

    let Some(spec) = resolve_command_path(&norm) else {
        // Helpful hint if caller passed a dotted config key directly (`describe budget.hot_cap_bytes`)
        if norm.contains('.') && config_key_catalog().iter().any(|k| k.key == norm) {
            return Err(SwapError::invalid_arg(format!(
                "unknown command \"{norm}\"; `{norm}` is a config key — run `swapdrive describe config {norm} --json`"
            )));
        }
        let mut msg = format!("unknown command \"{norm}\"");
        if let Some(sug) = best_fuzzy_match(&norm, COMMAND_SPECS.iter().map(|s| s.path)) {
            msg.push_str(&format!("; did you mean \"{sug}\"?"));
        }
        return Err(SwapError::invalid_arg(msg));
    };

    let leaf = reg.leaves.get(spec.path);
    let summary = leaf.map(|l| l.summary.as_str()).unwrap_or("");
    let aliases: Vec<&str> = leaf
        .map(|l| l.aliases.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let positionals = leaf.map(|l| l.positionals.as_slice()).unwrap_or(&[]);
    let options = leaf.map(|l| l.options.as_slice()).unwrap_or(&[]);

    if want_json {
        let mut obj = json!({
            "schema_version": INTROSPECT_SCHEMA_VERSION,
            "command": spec.path,
            "group": spec.group,
            "summary": summary,
            "aliases": aliases,
            "side_effects": {
                "mutates_local": spec.mutates_local,
                "mutates_remote": spec.mutates_remote,
                "dry_run_default": spec.dry_run_default,
                "execute_flag": spec.execute_flag,
                "auth_role": spec.auth_role,
                "respects_stop": spec.respects_stop,
            },
            "exit_codes": {
                "0": "success",
                "1": "runtime, missing path, or remote failure",
                "2": "policy refusal, STOP file, lock busy, config, or usage error",
                "3": "auth failure",
                "4": "host free-disk floor breach",
                "5": "conditional-create / CAS conflict",
            },
            "positionals": positionals,
            "options": options,
            "examples": spec.examples,
        });
        if globals {
            obj.as_object_mut()
                .unwrap()
                .insert("global_options".into(), json!(reg.globals));
        }
        return Ok(DescribeOutput::Json(obj));
    }

    let mut txt = format!("swapdrive {} — {summary}\n", spec.path);
    txt.push_str(&format!(
        "group: {} | mutates: local={} remote={} | dry_run_default={} | auth={} | respects_stop={}\n",
        spec.group,
        spec.mutates_local,
        spec.mutates_remote,
        spec.dry_run_default,
        spec.auth_role,
        spec.respects_stop
    ));
    if !positionals.is_empty() {
        txt.push_str("\nPositionals:\n");
        for p in positionals {
            let req = if p.required { "required" } else { "optional" };
            let h = p.help.as_deref().unwrap_or("");
            txt.push_str(&format!("  {:<20} ({req}) {h}\n", p.name));
        }
    }
    if !options.is_empty() {
        txt.push_str("\nOptions:\n");
        for opt in options {
            txt.push_str(&format_option_line(opt));
        }
    }
    if globals {
        txt.push_str("\nGlobal Options:\n");
        for opt in &reg.globals {
            txt.push_str(&format_option_line(opt));
        }
    }
    if !spec.examples.is_empty() {
        txt.push_str("\nExamples:\n");
        for ex in spec.examples {
            txt.push_str(&format!("  {ex}\n"));
        }
    }
    Ok(DescribeOutput::Text(txt))
}

fn describe_config(filter: &str, want_json: bool) -> Result<DescribeOutput> {
    let catalog = config_key_catalog();
    if filter.is_empty() {
        let mut sections: BTreeMap<&str, usize> = BTreeMap::new();
        for k in catalog {
            *sections.entry(k.section.as_str()).or_insert(0) += 1;
        }
        if want_json {
            return Ok(DescribeOutput::Json(json!({
                "schema_version": INTROSPECT_SCHEMA_VERSION,
                "kind": "config_schema",
                "total_keys": catalog.len(),
                "sections": sections,
                "hint": "Run `swapdrive describe config <section>` or `swapdrive describe config <section.key> --json`.",
            })));
        }
        let mut txt = format!("SwapDrive config sections ({} total keys):\n", catalog.len());
        for (sec, cnt) in sections {
            txt.push_str(&format!("  {sec:<14} ({cnt} keys)\n"));
        }
        return Ok(DescribeOutput::Text(txt));
    }

    let matches: Vec<&ConfigKeyInfo> = catalog
        .iter()
        .filter(|k| k.key == filter || k.section == filter || k.key.starts_with(&format!("{filter}.")))
        .collect();
    if matches.is_empty() {
        let mut msg = format!("unknown config key or section \"{filter}\"");
        if let Some(sug) = best_fuzzy_match(filter, catalog.iter().map(|k| k.key.as_str())) {
            msg.push_str(&format!("; did you mean \"{sug}\"?"));
        }
        return Err(SwapError::invalid_arg(msg));
    }

    if want_json {
        return Ok(DescribeOutput::Json(json!({
            "schema_version": INTROSPECT_SCHEMA_VERSION,
            "kind": "config_keys",
            "filter": filter,
            "keys": matches,
        })));
    }
    let mut txt = format!("Config keys matching `{filter}`:\n");
    for k in matches {
        let desc = k.description.unwrap_or("");
        txt.push_str(&format!(
            "  {:<36} {:<8} default={} {}\n",
            k.key, k.value_type, k.default, desc
        ));
    }
    Ok(DescribeOutput::Text(txt))
}

fn format_option_line(opt: &ClapOptionInfo) -> String {
    let mut flags = String::new();
    if let Some(ref s) = opt.short {
        flags.push_str(s);
        if opt.long.is_some() {
            flags.push_str(", ");
        }
    }
    if let Some(ref l) = opt.long {
        flags.push_str(l);
    }
    if let Some(ref vn) = opt.value_name {
        flags.push_str(&format!(" <{vn}>"));
    }
    let help = opt.help.as_deref().unwrap_or("");
    let mut extra = String::new();
    if !opt.possible_values.is_empty() {
        extra.push_str(&format!(" [values: {}]", opt.possible_values.join(", ")));
    }
    if let Some(ref d) = opt.default {
        extra.push_str(&format!(" [default: {d}]"));
    }
    format!("  {flags:<32} {help}{extra}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_leaves_and_command_specs_stay_in_exact_parity() {
        let reg = clap_registry();
        let spec_paths: HashSet<&str> = COMMAND_SPECS.iter().map(|s| s.path).collect();
        let clap_paths: HashSet<&str> = reg.leaves.keys().map(String::as_str).collect();
        let missing_in_specs: Vec<&&str> = clap_paths.difference(&spec_paths).collect();
        let extra_in_specs: Vec<&&str> = spec_paths.difference(&clap_paths).collect();
        assert!(
            missing_in_specs.is_empty(),
            "Clap leaf subcommands missing from COMMAND_SPECS: {missing_in_specs:?}"
        );
        assert!(
            extra_in_specs.is_empty(),
            "COMMAND_SPECS entries missing from Clap: {extra_in_specs:?}"
        );
    }

    #[test]
    fn config_override_validator_accepts_known_and_rejects_typos() {
        assert!(validate_config_override_key("budget.hot_cap_bytes").is_ok());
        assert!(validate_config_override_key("layout.content_type_map.mp4").is_ok());
        let err = validate_config_override_key("budget.hot_cap_bytez").unwrap_err();
        assert!(err.to_string().contains("budget.hot_cap_bytes"));
    }

    #[test]
    fn describe_every_command_succeeds() {
        for spec in COMMAND_SPECS {
            let parts: Vec<String> = spec.path.split_whitespace().map(String::from).collect();
            let out = run_describe(&parts, false, true).expect(spec.path);
            let DescribeOutput::Json(v) = out else {
                panic!("expected json");
            };
            assert_eq!(v["command"].as_str(), Some(spec.path));
        }
    }
}
