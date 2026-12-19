# Changelog

All notable changes to SwapDrive are documented in this file.

## [0.4.0] - 2026-12-20

### Added

- **Google Drive backend (20-30 TB Google AI Ultra / Google One):**
  - Standard OAuth2 PKCE authentication using the non-sensitive `drive.file` scope (sandboxed strictly under `SwapDrive/<drive>`), completely isolated from the macOS Google Drive desktop app.
  - Multi-account management (`swapdrive auth add gdrive`, `swapdrive auth profiles --refresh`, `swapdrive auth logout gdrive`), automatic email-derived profile naming, live quota and rolling 24h upload headroom tracking, and per-folder `[[policy.rules]] gdrive_profile` pinning.
  - 256 MiB PAX tar packing to avoid Drive file-creation rate limits, local Drive file-ID caching for 1-request HTTP `206 Range` pulls, server-side `sha256Checksum` verification, long-path (`>124`-byte UTF-8) `appProperties` sharding, and a `700GiB` default `per_run_upload_cap_bytes` guardrail for Google Drive's 750 GB / 24h limit.
- **Split-layer Merkle v2 SQLite catalog, WAL compaction, and cold archive mode:**
  - Compact v2 catalog (`src/catalog.rs`, dual v1/v2 `StateDb`) with normalized `objects` table, 1,024-blob zstd columnar pages, sorted 64-bit `sha_prefix` index, and split `ContentTree` / `MetaTree` Merkle superblocks preserving bit-exact `mtime_ns` and Unix modes.
  - Lossless atomic `v1 -> v2` and `v2 -> v2` compaction via `swapdrive catalog compact`, `gc --execute`, and post-push auto-compaction thresholds.
  - O(1)-RAM streaming WAL journal readers and crash-safe journal compaction (`compact_journal`) preserving uncommitted `upload-intent`, `offload-prepare`, `multipart-abort-failed`, and in-window `fetch` records.
  - Cold archive catalog offload (`swapdrive catalog offload --execute`) replacing a local catalog with a `<4 KiB` `.swapdrive/state/catalog.offloaded` pointer and transparent read-only `auth.ro` rehydration with SHA-256 + `PRAGMA quick_check` verification.
  - Automatic zstd manifest export/import (`--zstd` / `.json.zst`) up to 256 MiB compressed (512 MiB decompressed) and `view_sha256` verification on `--prefix` filtered manifests.
- **Swarm archive and immutable CAS primitives:**
  - `swapdrive archive put` (including safe external files via `--logical-path`), `swapdrive archive snapshot-sqlite`, `swapdrive manifest diff`, conditional-create (`If-None-Match: *`, exit code `5` on conflict), `STANDARD_IA` storage-class support, read-only manifest caching, and `swapdrive remote inventory` (RO credentials only).
  - Multi-agent host tuning guide ([docs/swarm-host-tuning.md](docs/swarm-host-tuning.md)) and [examples/swarm-archive.toml](examples/swarm-archive.toml).
- **Adaptive network tuning and built-in loopback S3 benchmark:**
  - `swapdrive bench tune --apply` + `swapdrive config tuning` measuring per-network HTTP/1.1 multi-TCP vs HTTP/2 transport and concurrency profiles (stored in `~/.config/swapdrive/net-tune.json`) alongside passive AIMD concurrency adaptation.
  - Zero-dependency `swapdrive bench compare` with a built-in Rust loopback S3 server for reproducible local comparisons against `rclone`, `s5cmd`, `restic`, and `rustic`.
- **Unix-composable CLI discovery, filtering, and insights:**
  - Grouped `--help`, `swapdrive search`, Clap-derived `swapdrive describe`, and `swapdrive explain` (`policies`, `workflows`, `dry-run`, `stubs`, `locks`, `stop`, or any file path).
  - Composable `swapdrive ls` filters (`--state`, `--policy`, `--glob`, `--min-size`, `--max-size`, `--sort`, `--desc`, `--paths-only`, `-0`) paired with `--from-stdin` / `-0` target streaming on `push`, `pull`, `sync`, `rm`, and `verify`.
  - Local workload diagnostics (`swapdrive insights --json` / `--html`), voluntary `swapdrive feedback`, and opt-out zero-PII daily telemetry (`docs/telemetry.md`, `DO_NOT_TRACK=1`, `SWAPDRIVE_NO_TELEMETRY=1`, `swapdrive telemetry disable`).

### Changed & Fixed

- **Hot-path performance:** Pre-canonicalized `DrivePaths` with verified-parent symlink caching (`src/paths.rs`), shared Rayon pool reuse, zero-regex default secret/volatile filename matchers, lazy binary-skipping default secret content scans, single-transaction transfer sample batching, 128-entry remote index flush batches, fast v2 SQLite open, parallel `verify` and `pull --dry-run` stub checks, and zero-Tokio sync dispatch for local commands.
- **Durability and security hardening:**
  - Formal TLA+ verification via `everystate` covering upload/WAL eviction/crash reconciliation/concurrent pull (`OffloadDurability.tla`, 8/8 invariants) and telemetry consent/rate-limiting (`TelemetryConsent.tla`, 6/6 invariants).
  - Bucket-scoped credential provisioning and verification: `swapdrive auth set-env --role ro|rw` (atomic no-symlink `0600` env-file writer with locked `R2_BUCKET`), macOS Keychain `{prefix}-bucket` binding in `set-keychain`, cross-bucket `access_key_id` reuse refusal (`exit 3`, also checked by `doctor`), and `swapdrive auth status --verify [--write-canary]` with `.swapdrive/STOP` enforcement and SHA-256 readback cleanup.
  - `ctime_ns`-aware re-hash detection catching same-size restored-mtime (`touch -r`) edits, backend-scoped `remote_index` isolation, stub bucket binding, O(1) root + per-operation `O_NOFOLLOW` checks on local remotes, narrowed default secret regexes with zero false positives on common repo filenames and docs, resilient `corrupt_stub` reporting in `ls`, `pin add` allowed under `.swapdrive/STOP`, active-drive-only `doctor`, and non-fatal warnings for unknown config keys.

## [0.3.0] - 2026-12-08

- Initial public release: native Rust hot/cold object storage CLI for Cloudflare R2, AWS S3, Backblaze B2, and self-hosted S3 gateways, explicit `.offloaded` JSON stubs, PAX tar packing with 1-request HTTP `206 Range` pulls, APFS `clonefile(2)` / Linux `FICLONE` pull deduplication, folder mirror backup (`sync`), transactional WAL eviction (`reconcile`), `onboard`, `doctor`, `agent setup`, `schedule`, and SHA-256 verified release binaries + Homebrew tap.
