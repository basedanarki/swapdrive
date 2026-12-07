# SwapDrive

Fast native Rust hot/cold object storage, folder mirror backup, and agent-first swap CLI for Cloudflare R2, S3, APFS, and Linux reflinks.

SwapDrive keeps code, active deliverables, and mirrored folders hot on your local SSD while swapping heavy scratch, renders, datasets, and historical archives to tiny `.offloaded` JSON stubs in private S3/R2 storage. Single-file restores from packed archives use one HTTP `206 Range` request, duplicate files share extents via APFS `clonefile(2)` / Linux `FICLONE`, and every command speaks clean `--json` for AI coding agents without MCP schema bloat.

![SwapDrive head-to-head S3 benchmark](docs/benchmark.png)

## Why SwapDrive

- **Built for AI agents and tight SSDs:** Explicit `.offloaded` JSON stubs tell both humans and coding agents exactly where an archived file lives, its exact byte size and SHA-256, and how to pull it safely. Unlike invisible OS placeholders (`FileProvider`, `fanotify`), a stray `rg` or indexer can never silently hydrate 40 GiB onto your laptop.
- **Hot/cold swap AND folder mirror backup:** Set per-folder policies (`keep`, `mirror`, `offload`) in `swapdrive.toml`. Mirrored folders back up to R2/S3 (Google Drive style, never evicted, recoverable via `swapdrive sync --restore-missing --execute`). Offload folders shrink to `.offloaded` stubs automatically once they exceed your hot cap.
- **1,000x fewer S3/R2 objects, 1-request surgical pulls:** Packs small files into uncompressed PAX tar archives with byte offsets (`pack_offset`, `pack_length`) stored on every stub and in local SQLite. Pulling 1 file out of a 1,000-file pack issues **1 HTTP `206 Range` GET** (32 KiB instead of 31.74 MiB).
- **4x less restored SSD space on cloned trees:** Pull-side SHA-256 deduplication downloads each unique payload once and clones siblings with APFS `clonefile(2)` (macOS) or `FICLONE` (Linux btrfs/XFS).
- **Zero-dependency local benchmark:** Run `swapdrive bench compare` to benchmark `swapdrive` against your installed `rclone`, `s5cmd`, `restic`, and `rustic` using SwapDrive's built-in Rust loopback S3 server (no Docker, no Python, no cloud credentials required).
- **Crash-safe and fail-closed:** Transactional write-ahead log (`.swapdrive/offload-journal.jsonl`) replays interrupted evictions via `reconcile`, native macOS `libproc` / Linux `/proc/<pid>/fd` open-file detection skips in-use files in ~32 ms without `lsof` NFS stalls, a free-disk floor blocks unsafe pulls (exit code `4`), and touching `.swapdrive/STOP` immediately halts all writes (exit code `2`).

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

## Install

```sh
git clone https://github.com/basedanarki/swapdrive.git
cd swapdrive
cargo build --release
mkdir -p ~/.local/bin
cp target/release/swapdrive ~/.local/bin/swapdrive
```

## Quick Start

### 1. Analyze a repo and generate `swapdrive.toml`

```sh
# Read-only analysis of folder sizes, clone savings, git-tracked vs scratch dirs, and R2 cost
swapdrive onboard

# Or emit structured JSON for an AI agent to review with you
swapdrive onboard --json

# Write a tailored swapdrive.toml and register the drive
swapdrive onboard --write --bucket my-project-r2 --register
```

### 2. Wire AI agent harnesses and verify readiness

```sh
# Auto-detects and idempotently updates AGENTS.md, CLAUDE.md, .cursor/rules/swapdrive.mdc,
# .agents/skills/<drive>-swapdrive/SKILL.md, .github/copilot-instructions.md, and .gitignore
swapdrive agent setup --write

# Run 10-point readiness check (config, gitignore, harness docs, auth, disk floor, WAL, stubs, schedule)
swapdrive doctor --remote
```

### 3. Mirror backup, offload, restore, and automate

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

# One-shot maintenance: reconcile WAL + sync mirrors + enforce hot cap + local GC
swapdrive auto --execute

# Activate automatic background maintenance (macOS launchd / Linux systemd --user)
swapdrive schedule install
swapdrive schedule status
```

### 4. Onboard other repos from any AI thread

Emit a copy-pasteable prompt for another agent thread so it inspects that repo, asks you 3 concrete policy questions, configures `swapdrive.toml`, wires its harnesses, and verifies everything with `swapdrive doctor`:

```sh
swapdrive agent prompt --mode onboard
swapdrive agent prompt --mode migrate
```

## Policy Model (`swapdrive.toml`)

See [examples/media-studio.toml](examples/media-studio.toml), [examples/ml-research.toml](examples/ml-research.toml), and [examples/folder-mirror.toml](examples/folder-mirror.toml).

Precedence from highest to lowest:

1. Hardcoded control files (`swapdrive.toml`, `.swapdrive/**`, legacy `cold.toml`, `.cold/**`, `budget.never_offload`) always stay local.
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
| `2` | `refused` | Policy refusal, active lock, or `.swapdrive/STOP` kill switch set |
| `3` | `auth` | Missing or invalid credentials |
| `4` | `disk_floor` | Restore would breach `budget.min_host_free_bytes` |

## Safety Contract

See [STANDARDS.md](STANDARDS.md) for the `.offloaded` stub schema, transactional WAL protocol, APFS/reflink accounting rules, read/write credential separation, and Cloudflare R2 multipart checksum compatibility notes.

## License

MIT. See [LICENSE](LICENSE).
