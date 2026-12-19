<p align="center">
  <img src="./docs/icon.svg" width="80" height="80" alt="SwapDrive icon" />
</p>

<h1 align="center">SwapDrive</h1>

<p align="center">Free up your SSD. Keep every file.</p>

<p align="center">
  <a href="#quick-start"><strong>Quick Start</strong></a> ·
  <a href="https://crates.io/crates/swapdrive">crates.io</a> ·
  <a href="https://github.com/basedanarki/swapdrive/releases">Releases</a> ·
  <a href="./CHANGELOG.md">Changelog</a> ·
  <a href="./STANDARDS.md">Safety Spec</a> ·
  <a href="https://x.com/basedanarki">Follow me on X</a>
</p>

<p align="center">
  <img src="./docs/benchmark.png" width="100%" alt="SwapDrive vs rclone benchmark showing up to 13.2x faster uploads, 1,000x fewer R2/S3 objects, and 4x less restored SSD space" />
</p>

SwapDrive is a native Rust CLI that keeps active files hot on your SSD and swaps cold folders (datasets, renders, scratch, archives) out to your own Cloudflare R2, Backblaze B2, AWS S3, self-hosted S3 (VersityGW, Garage, RustFS), or Google Drive (20-30 TB Google AI Ultra / Google One) storage as tiny `.offloaded` JSON stubs.

Agents can read stubs safely without triggering surprise 40 GB downloads, pull a single file out of a packed archive in 1 HTTP Range request, and restore cloned trees using 4x less disk via APFS `clonefile(2)` / Linux `FICLONE`.

## Quick Start

### Option 1: Let your agent onboard a repo

Paste this prompt into T3 Code, Antigravity, Claude Code, Codex, Cursor, or any coding agent inside the repository you want to manage:

```text
Set up SwapDrive (`swapdrive` CLI) for this repository and align with me on the storage policy before modifying heavy files:

1. Check that `swapdrive --version` is available. If missing, install it with `brew install basedanarki/tap/swapdrive` (macOS/Linux Homebrew) or `curl -fsSL https://github.com/basedanarki/swapdrive/releases/latest/download/install.sh | sh`.
2. Run `swapdrive onboard --json` (read-only) to inspect top-level directories, APFS/reflink clone savings, git-tracked vs untracked heavy folders, and estimated R2/S3 storage cost.
3. Show me a short table of the largest folders and ask me 3 concise questions before writing config:
   - Which folders should be `keep` (local only), `mirror` (backed up to R2/S3 and never evicted), or `offload` (evicted to `.offloaded` stubs when cold)?
   - What `hot_cap_bytes` / `low_water_bytes` and bucket/auth config should we use?
   - Should we install the automatic background `swapdrive auto --execute` schedule (`swapdrive schedule install`)?
4. Once I confirm, write `swapdrive.toml`, register the drive (`swapdrive drives add <name> swapdrive.toml`), and run `swapdrive agent setup --write` so our agent instructions (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, `.agents/skills/`, `.gitignore`) stay in sync.
5. Run `swapdrive doctor --remote --json` to verify config, credentials, `.gitignore`, free-disk floor, and agent files.
6. Dry-run first (`swapdrive sync`, `swapdrive push <targets> --skip-keep --evict`), verify zero broken previews/tests, then execute and install the background schedule if approved.
7. Never commit or print credentials, API keys, presigned URLs, or 32-hex Cloudflare account IDs.
```

You can also print this prompt from the CLI at any time with `swapdrive agent prompt`.

### Option 2: Manual install and setup

| Method | Command |
| --- | --- |
| Homebrew (macOS / Linux) | `brew install basedanarki/tap/swapdrive` |
| Prebuilt binary (SHA-256 verified) | `curl -fsSL https://github.com/basedanarki/swapdrive/releases/latest/download/install.sh \| sh` |
| Cargo prebuilt (`cargo-binstall`) | `cargo binstall swapdrive` |
| Cargo from `crates.io` | `cargo install swapdrive --locked` |

Analyze your repo, write `swapdrive.toml`, sync agent instructions, and check readiness:

```sh
# Read-only analysis of folder sizes, clone savings, git-tracked vs scratch dirs, and R2 cost
swapdrive onboard

# Write a tailored swapdrive.toml and register the drive
swapdrive onboard --write --bucket my-project-r2 --register

# Idempotently update AGENTS.md, CLAUDE.md, .cursor/rules/swapdrive.mdc,
# .agents/skills/<drive>-swapdrive/SKILL.md, .github/copilot-instructions.md, and .gitignore
swapdrive agent setup --write

# Run 10-point readiness check (config, gitignore, agent docs, auth, disk floor, WAL, stubs, schedule)
swapdrive doctor --remote
```

Day-to-day commands:

```sh
# Back up mirror_paths without eviction (dry-run by default; add --execute to run)
swapdrive sync --execute
swapdrive sync --restore-missing --execute

# Offload heavy scratch folders to .offloaded stubs (skipping keep_local, mirrors, pins, open files)
swapdrive push work/renders --skip-keep --evict            # dry-run
swapdrive push work/renders --skip-keep --execute --evict  # upload, verify, WAL-evict

# Preview unique deduplicated pull size and free-disk headroom, then restore
swapdrive pull work/renders --dry-run --json
swapdrive pull work/renders/shot01.mp4                     # 1 HTTP Range GET if packed

# Inspect, rename, or remove stubs safely (never mv/rm .offloaded manually)
swapdrive ls work/ --stubs-only
swapdrive info work/renders/shot01.mp4
swapdrive mv work/renders/old.mp4 work/renders/new.mp4
swapdrive rm work/renders/unused.mp4 --execute

# Discover commands/schemas and pipe filtered paths cleanly (Unix-composable)
swapdrive search "evict" --json
swapdrive describe push --json
swapdrive explain policies
swapdrive ls --state hot --policy offload --sort size --desc --limit 10 --paths-only \
  | swapdrive push --from-stdin --evict --execute --json

# One-shot maintenance: reconcile WAL + sync mirrors + enforce hot cap + local GC
swapdrive auto --execute
swapdrive auto --push-cold --execute    # also upload + WAL-evict cold un-uploaded files above hot_cap_bytes

# Bucket-scoped credentials (refuses cross-bucket key reuse, exit 3) and live round-trip canary
swapdrive auth set-env --role rw        # atomic 0600 env file with R2_BUCKET locked to this drive
swapdrive auth status --verify --write-canary

# Read-only remote inventory (RO credentials only), local workload insights (JSON or branded HTML), and feedback
swapdrive remote inventory --json
swapdrive insights --json
swapdrive insights --html insights.html
swapdrive feedback "Love the pack pulls" --model claude-sonnet-4 --send

# Activate automatic background maintenance (macOS launchd / Linux systemd --user)
swapdrive schedule install
swapdrive schedule status
```

### Option 3: Use Google Drive (20-30 TB Google AI Ultra / Google One)

Turn spare Google Drive storage into an agent-safe swap drive completely isolated from the macOS Google Drive desktop app. SwapDrive authenticates via standard OAuth2 PKCE with the non-sensitive `drive.file` scope (sandboxed strictly to folders SwapDrive creates under `SwapDrive/<drive>`), auto-names each account from its Google email, packs small files into 256 MiB PAX tar archives to avoid Drive's file-creation rate limits, caches Drive IDs locally for 1-request HTTP `206 Range` pulls, verifies Google's server-side `sha256Checksum`, and adapts concurrency automatically with passive AIMD plus optional `swapdrive bench tune --apply`.

```sh
# 1. Authenticate one or more Google accounts (auto-named from your Google account email)
swapdrive auth add gdrive --credentials-json ~/Downloads/client_secret.json
swapdrive auth add gdrive   # optional: connect a second account (or pass --profile <alias>)

# 2. Check live remaining quota and rolling 24h upload headroom across all connected accounts
swapdrive auth profiles --refresh

# 3. Initialize a drive bound cleanly to one Google account (accepts profile slug or email)
swapdrive init --preset gdrive --name my-ultra --bucket my-ultra-swap --gdrive-profile you@gmail.com

# 4. Optional: measure your network's fastest transport & concurrency (works for R2, S3, B2, and Google Drive)
swapdrive bench tune --apply
swapdrive config tuning

# 5. Verify auth, then push/evict and pull like any S3/R2 drive
swapdrive doctor --remote
swapdrive push renders/ --execute --evict
swapdrive pull renders/clip01.mp4
```

You can inspect connected accounts anytime with `swapdrive auth profiles --refresh`, pin a specific folder to a second Google account via `[[policy.rules]] gdrive_profile = "<alias>"`, override any auto-tuned `[transfer]` knob in `swapdrive.toml` (`0` = auto) or via `--set`, and remove a profile with `swapdrive auth logout gdrive --profile you@gmail.com`. Google Drive enforces a rolling 750 GB / 24h upload cap per account, so the `gdrive` preset defaults `transfer.per_run_upload_cap_bytes = "700GiB"`.

## Why SwapDrive

- **Built for AI agents and tight SSDs:** Explicit `.offloaded` JSON stubs tell both humans and coding agents exactly where an archived file lives, its exact byte size and SHA-256, and how to pull it safely. Unlike invisible OS placeholders (`FileProvider`, `fanotify`), a stray `rg` or indexer can never silently hydrate 40 GiB onto your laptop.
- **Hot/cold swap AND folder mirror backup:** Set per-folder policies (`keep`, `mirror`, `offload`) in `swapdrive.toml`. Mirrored folders back up to R2/S3 (Google Drive style, never evicted, recoverable via `swapdrive sync --restore-missing --execute`). Offload folders shrink to `.offloaded` stubs automatically once they exceed your hot cap.
- **1,000x fewer S3/R2 objects, 1-request surgical pulls:** Packs small files into uncompressed PAX tar archives with byte offsets (`pack_offset`, `pack_length`) stored on every stub and in local SQLite. Pulling 1 file out of a 1,000-file pack issues **1 HTTP `206 Range` GET** (32 KiB instead of 31.74 MiB).
- **4x less restored SSD space on cloned trees:** Pull-side SHA-256 deduplication downloads each unique payload once and clones siblings with APFS `clonefile(2)` (macOS) or `FICLONE` (Linux btrfs/XFS).
- **Compact split-layer Merkle catalog and cold archive mode:** Local state stores packed binary SHA-256 pages plus split content/metadata Merkle superblocks (shrinking a 4.13M-file / 660k-blob catalog from 3.37 GiB SQLite + 302 MiB WAL to 70.4 MiB live with ~23 ms point lookups, auto-compacted by `push` and `gc`). For finished archives, `swapdrive catalog offload --execute` moves the catalog to remote storage behind a <4 KiB `.swapdrive/state/catalog.offloaded` pointer and transparently rehydrates on demand via read-only `auth.ro`. Large manifests also support `manifest export --zstd` / `.json.zst` up to 256 MiB compressed (512 MiB decompressed) and verified `--prefix` filtered exports.
- **Zero-dependency local benchmark:** Run `swapdrive bench compare` to benchmark `swapdrive` against your installed `rclone`, `s5cmd`, `restic`, and `rustic` using SwapDrive's built-in Rust loopback S3 server (no Docker, no Python, no cloud credentials required).
- **Crash-safe, concurrent, and fail-closed:** Transactional write-ahead log (`.swapdrive/offload-journal.jsonl`) replays interrupted evictions via `reconcile`, reader/writer lock separation lets foreground `pull`, `status`, `ls`, `info`, `insights`, and `remote inventory` run concurrently while background `push`/`enforce`/`auto` holds a scoped `write.lock` lease, native macOS `libproc` / Linux `/proc/<pid>/fd` open-file detection skips in-use files in ~32 ms without `lsof` NFS stalls, a free-disk floor blocks unsafe pulls (exit code `4`), `budget.max_monthly_usd` + `transfer.per_run_upload_cap_bytes` cap unattended autopilot spend, and touching `.swapdrive/STOP` immediately halts all writes (exit code `2`).

## Benchmark Summary

5 rotated interleaved rounds on Apple Silicon arm64 (16 CPUs) against `versitygw v1.11.0` loopback S3 (`1,000x32 KiB` unique, `1,000x32 KiB` 4x APFS-cloned, `1x256 MiB`, 0 errors across all 280 operations, SHA-256 verified):

| Metric | `swapdrive` (mirror sync) | `swapdrive` (WAL evict) | `rclone` v1.72.0 | `s5cmd` v2.3.0 | `restic` 0.20.0 | `rustic` v0.12.0 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Small 1k unique push (ms) | **318** | 1,082 | 922 | 604 | 1,089 | 475 |
| Small 1k warm no-op sync (ms) | **37** | 45 | 214 | 205 | 835 | 289 |
| Surgical 1-file pull (ms) | 25 | 28 | 38 | **16** | 703 | 218 |
| Small 1k unique pull (ms) | **261** | 434 | 535 | 435 | 1,159 | 717 |
| Small 1k 4x-clone push (ms) | **156** | 578 | 2,062 | 546 | 982 | 464 |
| Small 1k 4x-clone pull (ms) | **292** | 412 | 541 | 451 | 1,190 | 634 |
| Big 256 MiB push (ms) | **930** | 1,168 | 1,384 | 982 | 1,950 | 1,864 |
| Big 256 MiB pull (ms) | 361 | **249** | 748 | 270 | 939 | 715 |
| Remote objects (1k unique) | **1** | **1** | 1,000 | 1,000 | 6 | 6 |
| Remote bytes (4x clone) | 7.94 MiB | 7.94 MiB | 31.25 MiB | 31.25 MiB | **7.91 MiB** | 8.32 MiB |
| Restored SSD bytes (4x clone) | **7.81 MiB** | **7.81 MiB** | 31.25 MiB | 31.25 MiB | 31.25 MiB | 31.25 MiB |
| HTTP reqs (1k push / 1-file pull) | **2 / 1** | **2 / 1** | 3,832 / 3 | 1,000 / 2 | 15 / 12 | 10 / 7 |

Reproduce on your own machine (auto-detects any installed competitors, exports an interactive HTML chart):

```sh
swapdrive bench compare --rounds 3 --html benchmark.html
```

## Policy Model (`swapdrive.toml`)

See [examples/media-studio.toml](examples/media-studio.toml), [examples/ml-research.toml](examples/ml-research.toml), [examples/folder-mirror.toml](examples/folder-mirror.toml), [examples/gdrive-ultra.toml](examples/gdrive-ultra.toml), and [examples/swarm-archive.toml](examples/swarm-archive.toml).

Precedence from highest to lowest:

1. Hardcoded control files (`swapdrive.toml`, `.swapdrive/**`, `budget.never_offload`) always stay local.
2. Ordered `[[policy.rules]]` match globs plus optional `min_bytes` / `max_bytes` and set `action = "keep" | "mirror" | "offload"`, optional `pack`, and optional `min_idle_hours`.
3. `budget.mirror_paths` stay local, back up via `swapdrive sync` / `swapdrive auto`, and are never evicted (even with `--force-keep-local`).
4. `budget.keep_local` stay local only.
5. Everything else defaults to `offload`.

## Exit Codes and `--json` Errors

Every subcommand supports global `--json` and inline config overrides (`--set transfer.multipart_chunk_bytes=32MiB`). Under `--json`, failures emit `{"ok":false,"kind":"...","exit_code":N,"error":"..."}` with Cloudflare R2 32-hex account IDs and SigV4 query parameters automatically redacted:

| Code | `kind` | Meaning |
| ---: | --- | --- |
| `0` | - | Success |
| `1` | `remote` / `missing` / `error` | Transient network error, missing target, or partial failure |
| `2` | `refused` / `lock_busy` / `stopped` / `usage` / `config` | Policy refusal, active lock, `.swapdrive/STOP` kill switch, invalid args, or bad config |
| `3` | `auth` | Missing or invalid credentials |
| `4` | `disk_floor` | Restore would breach `budget.min_host_free_bytes` |
| `5` | `conflict` | Conditional-create (`If-None-Match: *`) conflict or CAS integrity mismatch |

## "Wait, what are you selling me?"

Nothing. SwapDrive is MIT licensed, runs locally as a single ~14 MB Rust binary, and talks directly to your own Cloudflare R2, Backblaze B2, AWS S3, self-hosted S3-compatible bucket, or Google Drive account. No account and no hosted proxy.

**Anonymous telemetry (opt-out, zero PII):** To focus filetype, OS, and provider speed optimizations on what users actually run, SwapDrive sends at most one gzipped ping per active day after a one-time notice (<1 KB/day, ~300 KB/year of gzipped payload per drive even when swapping 10+ TB; random rotatable local ID + coarse buckets; zero paths, names, or secrets; nothing sent on first run). Run `swapdrive insights` for your own local report, inspect exact JSON with `swapdrive telemetry preview`, or opt out anytime with `swapdrive telemetry disable` or `DO_NOT_TRACK=1` (full schema, 50-machine reporting floor, and collector code in [docs/telemetry.md](docs/telemetry.md)).

## Safety Contract and Swarm Guides

- [STANDARDS.md](STANDARDS.md): `.offloaded` stub schema, transactional WAL protocol, APFS/reflink accounting rules, read/write credential separation, and Cloudflare R2 multipart checksum compatibility notes.
- [docs/swarm-host-tuning.md](docs/swarm-host-tuning.md): Personal hardware tuning for multi-agent swarms (capping Git `pack.windowMemory` / `maintenance.auto` RAM storms, keeping large artifacts out of `.git/objects`, macOS swap headroom, and Spotlight hygiene).
- [examples/swarm-archive.toml](examples/swarm-archive.toml): Immutable CAS + `STANDARD_IA` + read-only manifest cache preset for 100+ agent swarms.

## License

MIT. See [LICENSE](LICENSE).
