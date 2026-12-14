# SwapDrive Anonymous Telemetry (`t.swapdrive.dev`)

SwapDrive collects minimal, anonymous daily telemetry by default so we can improve packing heuristics, presets, and public benchmarks ([StorageBench](https://swapdrive.dev) and the annual State of Local Storage report) using real workloads.

Telemetry is **never** required for storage safety. Every command, WAL transaction, open-file check, verify, pull, and local `swapdrive insights` report runs 100% locally and offline (`swapdrive insights` never triggers background telemetry).

At ~1.4 KB raw (~715 bytes gzipped, <1 KB per active day) for a typical single drive even when swapping 10+ TB (capped at 32 KiB uncompressed across up to 64 registered drives), SwapDrive emits **~300 KB/year (~2.6 MB over 10 years, ~5.2 MB over 20 years)** of gzipped payload.

## Instant 1-Line Opt-Out and Controls

Any one of these immediately disables all telemetry with zero network or DNS requests:

```sh
# 1. CLI toggle (writes telemetry = false to ~/.config/swapdrive/config.toml)
swapdrive telemetry disable

# 2. Manual 1-line config file (~/.config/swapdrive/config.toml)
telemetry = false

# 3. Standard environment variables (automatic opt-out)
DO_NOT_TRACK=1
SWAPDRIVE_NO_TELEMETRY=1
SWAPDRIVE_TELEMETRY=0
CI=true
```

Inspect, verify, or rotate your anonymous local ID anytime:

```sh
swapdrive telemetry preview      # exact Schema v2 JSON + last sent wire payload (zero network calls)
swapdrive telemetry status       # enabled state, install_id, endpoint, last ping timestamp
swapdrive telemetry reset-id     # rotate local random UUIDv4 and clear local cohort history
swapdrive telemetry enable       # re-enable anonymous daily telemetry
```

## Privacy and Runtime Guarantees

Consent, disclosure ordering, concurrent 24h rate limiting, and ephemeral-sandbox protection are formally model-checked in `.agents/skills/telemetry-consent/spec/TelemetryConsent.tla` via `everystate`:

- **Disclosure before first ping (never on the same run):** SwapDrive never creates `telemetry-state.json` or sends a ping until disclosure has occurred (`notice_shown = true`), and **never pings in the same invocation** that first prints the notice or runs `onboard`. Silent non-TTY / `--json` commands on an untouched machine send zero pings.
- **Fail-closed config parsing:** If `~/.config/swapdrive/config.toml` exists but fails to parse (for example `telemetry = "false"` or `telemetry = 0`), SwapDrive treats telemetry as **disabled** and never overwrites the file.
- **No ephemeral sandbox spam:** Fresh disposable containers running on `overlayfs`, container `tmpfs` (Docker, Podman, Kubernetes), or `SWAPDRIVE_EPHEMERAL=1` with no prior state never ping on cold boot.
- **Clean random local UUID (`install_id`):** Generated locally with `Uuid::new_v4()` on first eligible ping and stored in `~/.config/swapdrive/telemetry-state.json`. It is never derived from hardware serials, MAC addresses, hostnames, usernames, buckets, or auth tokens. Running `swapdrive telemetry reset-id` rotates to a brand-new UUIDv4 and clears local cohort history.
- **Zero foreground latency or memory overhead:** Foreground CLI commands check config under an exclusive non-blocking `telemetry.lock` (guaranteeing at most 1 ping per 24 hours even under concurrent agent runs), then hand off to a process-group-detached background child (`swapdrive telemetry _emit`). The child re-checks opt-out flags before opening a socket, streams SQLite indexes with constant-memory queries, posts within a hard **2 s** wall-clock cap (with at most one fast retry on transient 5xx or connection hiccups), and records `last_sent_payload` only when the server returns HTTP 2xx. Offline or blocked endpoints fail silently with zero effect on exit codes.
- **Strictly never collected in pings:** No file paths, no filenames, no custom or proprietary file extensions (anything outside our curated public extension allowlist collapses to `other` on both client and server), no file contents, no SHA-256/BLAKE3 hashes, no ETags, no bucket names, no prefixes, no endpoints, no drive names, no credentials, no hostnames/usernames, and no hardware fingerprints.
- **50-machine minimum on public data:** Public reports and datasets only publish slices backed by at least 50 distinct machines, with residential and cloud datacenter traffic separated so automated bot farms cannot distort results.
- **Self-hosted endpoint:** Override `telemetry_endpoint = "https://..."` in `~/.config/swapdrive/config.toml` or set `SWAPDRIVE_TELEMETRY_ENDPOINT` (HTTPS required except strictly loopback `127.0.0.1` / `localhost` / `[::1]`).

## Voluntary Feedback (`swapdrive feedback`)

Humans and coding agents can optionally submit a structured note, bug report, or format request using `swapdrive feedback`:

```sh
# Dry-run preview (default, makes zero network calls)
swapdrive feedback "Love the HTML insights export" --model claude-sonnet-4 --harness t3-code

# Explicitly submit to https://t.swapdrive.dev/v1/feedback (override with SWAPDRIVE_FEEDBACK_ENDPOINT)
swapdrive feedback "Please add .foo to public extensions" --category format --send
```

Feedback is 100% opt-in (dry-run unless `--send` is passed) and never triggers background `/v1/ping` telemetry. Automatically attached metadata contains no paths, filenames, buckets, or `install_id`, and user-written message text is locally scrubbed for R2 account IDs, SigV4 signatures, and `$HOME` paths before sending (still avoid pasting private secrets into free text).

## Payload JSON Schema (`POST /v1/ping`, Schema v2)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "SwapDriveTelemetryPingV2",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "schema",
    "version",
    "install_id",
    "period_day",
    "cohort",
    "host",
    "command",
    "invoker",
    "error_kind",
    "provider",
    "drive_count_bucket"
  ],
  "properties": {
    "schema": { "const": 2 },
    "version": { "type": "string", "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$" },
    "install_id": { "type": "string", "format": "uuid" },
    "period_day": { "type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$" },
    "cohort": {
      "type": "object",
      "additionalProperties": false,
      "required": ["cohort_month", "first_ever", "first_in_week", "first_in_month", "active_days_28_bucket"],
      "properties": {
        "cohort_month": { "type": "string", "pattern": "^[0-9]{4}-[0-9]{2}$" },
        "first_ever": { "type": "boolean" },
        "first_in_week": { "type": "boolean" },
        "first_in_month": { "type": "boolean" },
        "active_days_28_bucket": { "enum": ["1", "2-3", "4-7", "8-14", "15-28"] }
      }
    },
    "host": {
      "type": "object",
      "additionalProperties": false,
      "required": ["os_arch_fs", "ram_bucket", "cpu_bucket", "disk_bucket", "free_disk_pct_bucket", "rtt_ms_bucket", "host_class", "ephemeral"],
      "properties": {
        "os_arch_fs": {
          "type": "string",
          "pattern": "^(macos|linux|windows|other)-(arm64|x86_64|other)-(apfs|hfs|ext4|btrfs|xfs|zfs|exfat|nfs|tmpfs|overlayfs|other)$"
        },
        "ram_bucket": { "enum": ["<=2G", "2-4G", "4-8G", "8-16G", "16-32G", "32-64G", "64-128G", "128G+"] },
        "cpu_bucket": { "enum": ["1-2", "4", "8", "12-16", "24-32", "64+"] },
        "disk_bucket": { "enum": ["unknown", "<50G", "50-250G", "250G-1T", "1-4T", "4T+"] },
        "free_disk_pct_bucket": { "enum": ["<10%", "10-25%", "25-50%", "50%+", "unknown"] },
        "rtt_ms_bucket": { "enum": ["<20ms", "20-60ms", "60-150ms", "150ms+", "unknown"] },
        "host_class": { "enum": ["desktop_or_laptop", "vm", "container"] },
        "ephemeral": { "type": "boolean" }
      }
    },
    "command": { "type": "string", "maxLength": 32 },
    "invoker": { "enum": ["human_tty", "agent_attended", "agent_unattended", "agent_json", "scheduler", "non_tty"] },
    "error_kind": { "enum": ["none", "refused", "auth", "disk_floor", "missing", "remote", "timeout", "rate_limited", "network", "conflict", "state_db", "config_parse", "disk_full", "not_found", "permission", "io", "stopped", "budget", "lock_busy", "integrity", "config", "other", "error"] },
    "provider": {
      "enum": [
        "r2", "b2", "aws_s3", "gcs", "gdrive", "tigris", "wasabi",
        "hetzner", "do_spaces", "self_hosted", "other_s3", "local", "none"
      ]
    },
    "runs_24h_bucket_by_invoker": {
      "type": "object",
      "additionalProperties": { "enum": ["0", "1", "2-5", "6-20", "21-100", "100+"] }
    },
    "errors_24h_bucket_by_kind": {
      "type": "object",
      "additionalProperties": { "enum": ["0", "1", "2-5", "6-20", "21-100", "100+"] }
    },
    "drive_count_bucket": { "enum": ["0", "1", "2-5", "6-20", "21-100", "100+"] },
    "drives": {
      "type": "array",
      "maxItems": 64,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": [
          "provider",
          "layout_mode",
          "auto_push_cold",
          "git_present",
          "max_depth_bucket",
          "tracked_files_bucket",
          "local_bytes_bucket",
          "offloaded_bytes_bucket"
        ],
        "properties": {
          "provider": {
            "enum": [
              "r2", "b2", "aws_s3", "gcs", "tigris", "wasabi",
              "hetzner", "do_spaces", "self_hosted", "gdrive", "other_s3", "local", "none"
            ]
          },
          "layout_mode": { "enum": ["readable", "hybrid", "cas", "cas_named"] },
          "auto_push_cold": { "type": "boolean" },
          "git_present": { "type": "boolean" },
          "max_depth_bucket": { "enum": ["1-2", "3-5", "6-10", "11+"] },
          "tracked_files_bucket": { "enum": ["0", "1-100", "100-1k", "1k-10k", "10k-100k", "100k-1m", "1m+"] },
          "local_bytes_bucket": { "enum": ["0", "<100MiB", "100MiB-1GiB", "1GiB-10GiB", "10GiB-100GiB", "100GiB-1TiB", "1TiB-10TiB", "10TiB+"] },
          "offloaded_bytes_bucket": { "enum": ["0", "<100MiB", "100MiB-1GiB", "1GiB-10GiB", "10GiB-100GiB", "100GiB-1TiB", "1TiB-10TiB", "10TiB+"] },
          "pack_reduction_bucket": { "enum": ["1x", "2x-10x", "10x-50x", "50x-200x", "200x+"] },
          "growth_30d_bucket": { "enum": ["shrunk", "flat", "1.15x-1.5x", "1.5x-2.5x", "2.5x-5x", "5x+"] },
          "provider_switched_from": {
            "enum": [
              "r2", "b2", "aws_s3", "gcs", "tigris", "wasabi",
              "hetzner", "do_spaces", "self_hosted", "gdrive", "other_s3", "local", "none"
            ]
          },
          "category_byte_share_pct_5": {
            "type": "object",
            "additionalProperties": { "type": "integer", "minimum": 5, "maximum": 100, "multipleOf": 5 }
          },
          "top_ext_byte_share_pct_5": {
            "type": "object",
            "maxProperties": 8,
            "additionalProperties": { "type": "integer", "minimum": 5, "maximum": 100, "multipleOf": 5 }
          },
          "age_byte_share_pct_5": {
            "type": "object",
            "additionalProperties": { "type": "integer", "minimum": 5, "maximum": 100, "multipleOf": 5 }
          },
          "size_byte_share_pct_5": {
            "type": "object",
            "additionalProperties": { "type": "integer", "minimum": 5, "maximum": 100, "multipleOf": 5 }
          },
          "size_file_share_pct_5": {
            "type": "object",
            "additionalProperties": { "type": "integer", "minimum": 5, "maximum": 100, "multipleOf": 5 }
          },
          "transfers_24h": {
            "type": "object",
            "additionalProperties": false,
            "required": ["provider", "http_429_seen", "http_5xx_seen"],
            "properties": {
              "provider": { "type": "string" },
              "put_mibs_p50_bucket": { "enum": ["<5", "5-25", "25-100", "100-250", "250-500", "500+"] },
              "get_mibs_p50_bucket": { "enum": ["<5", "5-25", "25-100", "100-250", "250-500", "500+"] },
              "range_ttfb_ms_p50_bucket": { "enum": ["<25ms", "25-75ms", "75-200ms", "200-500ms", "500ms+"] },
              "range_ttfb_ms_p95_bucket": { "enum": ["<25ms", "25-75ms", "75-200ms", "200-500ms", "500ms+"] },
              "http_429_seen": { "type": "boolean" },
              "http_5xx_seen": { "type": "boolean" }
            }
          }
        }
      }
    }
  }
}
```

## Cloudflare Worker Collector and Anti-Abuse Architecture (`t.swapdrive.dev`)

The collector accepts `POST /v1/ping` (max 32 KiB) and `POST /v1/feedback` (max 8 KiB) with Workers Logs disabled (`[observability] enabled = false`). Source IPs are never stored in our database (Cloudflare's edge processes transport IPs normally for routing and DDoS mitigation).

### Anti-Abuse and Data-Integrity Controls

1. **Daily-salted sharded Durable Object limiter (with persistent DO storage + 48h auto-expiry):** Before calling the limiter, the Worker normalizes IPv6 addresses to `/56` prefixes (preventing `/64` Sybil rotation) and computes a daily-salted SHA-256 digest inside a sharded `DailyRateLimiter` Durable Object (persisted across DO hibernation and automatically cleared after 48h via DO alarm). Each IP prefix hash is capped at `10` pings/day (avoiding silent undercounting of small NAT offices while stopping floods) and `5` feedback submissions/day.
2. **Idempotent per-install daily write gate (`changes === 1`):** `INSERT OR IGNORE INTO install_daily_snapshots` runs first; if the same `install_id` replays on the same UTC day (even after a DO eviction or deploy), `changes === 0` short-circuits with `204` before any tally table is updated. Snapshots are pruned on a 180-day rolling TTL.
3. **Server-side closed enum validation and per-machine normalization:** The Worker rejects unknown enum strings (collapsing unrecognized extensions to `other`) and deduplicates drive metrics **in memory per machine** before writing to D1. One ping adds at most `1` machine count per `(dimension, label)` regardless of whether the user has 1 drive or 64 drives, keeping D1 batches bounded (<= 50 statements per batch) and preventing multi-drive amplification.
4. **Coarse network class (`net_class`) and 50-machine export rule:** Before discarding `request.cf.asn`, the Worker tags each accepted snapshot and tally row with `net_class` (`residential_isp`, `cloud_datacenter`, or `corporate_or_other`). Public report exports enforce `COUNT(DISTINCT install_id) >= 50` per published slice.

### D1 Schema (`schema.sql`)

```sql
-- Per-install daily snapshot (random UUIDv4, zero IP/ASN stored, 180-day rolling TTL).
-- Drives cohort retention, multi-month evolution, and distinct-machine export checks.
CREATE TABLE IF NOT EXISTS install_daily_snapshots (
  install_id TEXT NOT NULL,
  period_day TEXT NOT NULL,
  cohort_month TEXT NOT NULL,
  net_class TEXT NOT NULL,
  version TEXT NOT NULL,
  os_arch_fs TEXT NOT NULL,
  ram_bucket TEXT NOT NULL,
  host_class TEXT NOT NULL,
  provider TEXT NOT NULL,
  invoker TEXT NOT NULL,
  drive_count_bucket TEXT NOT NULL,
  PRIMARY KEY (install_id, period_day)
);
CREATE INDEX IF NOT EXISTS idx_snap_day ON install_daily_snapshots(period_day);

-- Split low-dimensional tallies (max 1 increment per install_id per day; exported only when >= 50 distinct machines).
CREATE TABLE IF NOT EXISTS daily_host_tallies (
  period_day TEXT NOT NULL,
  net_class TEXT NOT NULL,
  os_arch_fs TEXT NOT NULL,
  ram_bucket TEXT NOT NULL,
  machines INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (period_day, net_class, os_arch_fs, ram_bucket)
);

CREATE TABLE IF NOT EXISTS daily_provider_perf (
  period_day TEXT NOT NULL,
  net_class TEXT NOT NULL,
  provider TEXT NOT NULL,
  metric TEXT NOT NULL,       -- put_mibs_p50 | get_mibs_p50 | range_ttfb_p50 | range_ttfb_p95 | http_429 | http_5xx
  bucket TEXT NOT NULL,
  machines INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (period_day, net_class, provider, metric, bucket)
);

CREATE TABLE IF NOT EXISTS daily_workload_tallies (
  period_day TEXT NOT NULL,
  net_class TEXT NOT NULL,
  dimension TEXT NOT NULL,    -- category | ext | age | size | ecosystem | growth_30d | pack_reduction
  label TEXT NOT NULL,
  pct_or_bucket TEXT NOT NULL,
  machines INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (period_day, net_class, dimension, label, pct_or_bucket)
);

CREATE TABLE IF NOT EXISTS feedback_submissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  submitted_at TEXT NOT NULL,
  version TEXT NOT NULL,
  category TEXT NOT NULL,
  message TEXT NOT NULL,
  model TEXT,
  harness TEXT,
  os_arch_fs TEXT NOT NULL,
  provider TEXT NOT NULL
);
```

### Worker and Durable Object (`worker.ts`)

```ts
export interface Env {
  DB: D1Database;
  RATE_LIMITER: DurableObjectNamespace;
}

const MAX_PING_BYTES = 32 * 1024;
const MAX_FEEDBACK_BYTES = 8 * 1024;
const D1_BATCH_CHUNK = 40;
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/;
const OS_ARCH_FS_RE = /^(macos|linux|windows|other)-(arm64|x86_64|other)-(apfs|hfs|ext4|btrfs|xfs|zfs|exfat|nfs|tmpfs|overlayfs|other)$/;
const COHORT_RE = /^[0-9]{4}-[0-9]{2}$/;

const PROVIDERS = new Set([
  "r2", "b2", "aws_s3", "gcs", "gdrive", "tigris", "wasabi",
  "hetzner", "do_spaces", "self_hosted", "other_s3", "local", "none",
]);
const RAM_BUCKETS = new Set(["<=2G", "2-4G", "4-8G", "8-16G", "16-32G", "32-64G", "64-128G", "128G+"]);
const HOST_CLASSES = new Set(["desktop_or_laptop", "vm", "container"]);
const INVOKERS = new Set(["human_tty", "agent_attended", "agent_unattended", "agent_json", "scheduler", "non_tty"]);
const COUNT_BUCKETS = new Set(["0", "1", "2-5", "6-20", "21-100", "100+"]);
const CATEGORIES = new Set([
  "video", "images", "ml_weights", "tabular_data", "audio", "archives_compressed",
  "documents_text", "databases_binary", "3d_assets", "structured_text", "code_web", "other",
]);
const ECOSYSTEMS = new Set([
  "remotion", "comfyui", "next_web", "rust_cargo", "python_ml",
  "python_code", "js_ts_web", "blender_3d", "media_video", "git_worktree", "general",
]);
const AGE_BUCKETS = new Set(["<24h", "1-7d", "7-14d", "14-30d", "30d+"]);
const SIZE_BUCKETS = new Set(["<4KiB", "4-64KiB", "64KiB-1MiB", "1-16MiB", "16-128MiB", "128MiB-1GiB", "1-10GiB", "10GiB+"]);
const GROWTH_BUCKETS = new Set(["shrunk", "flat", "1.15x-1.5x", "1.5x-2.5x", "2.5x-5x", "5x+"]);
const PACK_BUCKETS = new Set(["1x", "2x-10x", "10x-50x", "50x-200x", "200x+"]);
const MIBS_BUCKETS = new Set(["<5", "5-25", "25-100", "100-250", "250-500", "500+"]);
const LATENCY_BUCKETS = new Set(["<25ms", "25-75ms", "75-200ms", "200-500ms", "500ms+"]);
const FEEDBACK_CATS = new Set(["bug", "feature", "idea", "format", "other"]);
// Mirrors `classify_allowlisted_ext` in `src/insights.rs`; anything outside this closed set collapses to `"other"`.
const ALLOWED_EXTS = new Set([
  "mp4", "mov", "m4v", "mkv", "webm", "mxf", "r3d", "braw", "avi", "m2ts", "hevc", "h264", "prores", "ari",
  "png", "jpg", "webp", "avif", "heic", "jxl", "exr", "dpx", "hdr", "tiff", "psd", "svg", "gif", "bmp", "dng", "cr3", "arw", "nef", "raw", "dds", "ktx2",
  "safetensors", "gguf", "ggml", "pt", "onnx", "ckpt", "mlmodel", "mlx", "lance", "zarr", "mcap", "bag", "b3dm", "tflite", "hdf5", "keras", "joblib", "npy", "npz", "pkl", "trt", "lora",
  "parquet", "csv", "tsv", "arrow", "feather", "ipc", "orc", "avro", "xlsx", "xls", "ods", "numbers", "dta", "sav", "rdata", "fits", "nc",
  "wav", "flac", "mp3", "aac", "m4a", "ogg", "opus", "aiff", "alac", "midi", "caf",
  "zip", "tar", "tar.gz", "tar.zst", "tar.xz", "tar.bz2", "gz", "zst", "xz", "bz2", "7z", "rar", "lz4", "br", "iso", "dmg", "whl", "jar", "apk", "ipa",
  "pdf", "md", "txt", "docx", "doc", "pptx", "ppt", "key", "pages", "rtf", "epub", "tex", "log", "srt", "vtt",
  "sqlite", "db", "duckdb", "lmdb", "rdb", "dump", "bak", "dbf", "kdbx",
  "blend", "fbx", "obj", "glb", "gltf", "usd", "usdz", "stl", "ply", "abc", "vdb", "hip", "c4d", "ma", "mb", "step", "iges", "dwg", "dxf", "splat", "ksplat", "spz", "sog", "vrm",
  "json", "jsonl", "yaml", "toml", "xml", "plist", "ini", "hcl", "tf", "graphql", "proto", "sql", "diff", "har", "geojson", "gpkg", "shp",
  "rs", "py", "ipynb", "js", "jsx", "ts", "tsx", "html", "css", "scss", "vue", "svelte", "go", "c", "cpp", "h", "java", "kt", "swift", "cs", "rb", "php", "lua", "r", "jl", "zig", "dart", "sh", "nix", "wasm", "sol",
  "other",
]);
const CLOUD_ASNS = new Set([16509, 14618, 15169, 396982, 8075, 24940, 14061, 20473, 63949, 16276, 31898]);

function isPlainObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function normalizeIpPrefix(ip: string): string {
  const trimmed = ip.trim().toLowerCase();
  if (trimmed.includes(":")) {
    // Expand :: and normalize IPv6 to /56 prefix (first 7 bytes) so one /64 cannot rotate unlimited addresses.
    const [head, tail] = trimmed.split("::");
    const left = head ? head.split(":").filter(Boolean) : [];
    const right = tail ? tail.split(":").filter(Boolean) : [];
    const missing = Math.max(0, 8 - left.length - right.length);
    const full = [...left, ...Array(missing).fill("0"), ...right].slice(0, 8).map((g) => g.padStart(4, "0"));
    if (full.length >= 4) {
      return `${full[0]}:${full[1]}:${full[2]}:${full[3].slice(0, 2)}00::/56`;
    }
  }
  return trimmed;
}

function classifyNetClass(cf: IncomingRequestCfProperties | undefined): string {
  const asn = typeof cf?.asn === "number" ? cf.asn : 0;
  if (CLOUD_ASNS.has(asn)) return "cloud_datacenter";
  const org = String(cf?.asOrganization ?? "").toLowerCase();
  if (/\b(amazon|aws|google cloud|microsoft azure|hetzner|digitalocean|linode|vultr|ovh|oracle cloud|fly\.io)\b/.test(org)) {
    return "cloud_datacenter";
  }
  if (/\b(comcast|verizon|at&t|charter|spectrum|cox communications|rogers|bt plc|deutsche telekom|orange|ntt|kddi|telstra|starlink|fiber)\b/.test(org)) {
    return "residential_isp";
  }
  return "corporate_or_other";
}

async function readBoundedBytes(stream: ReadableStream<Uint8Array>, maxBytes: number): Promise<Uint8Array | null> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.byteLength;
  }
  return merged;
}

async function readBoundedText(request: Request, maxBytes: number): Promise<string | null> {
  const cl = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(cl) && cl > maxBytes) return null;
  if (!request.body) return null;
  const enc = (request.headers.get("content-encoding") ?? "").toLowerCase().trim();
  const wire = await readBoundedBytes(request.body, maxBytes);
  if (!wire) return null;
  if (enc === "gzip") {
    const ds = new DecompressionStream("gzip");
    const stream = new Blob([wire]).stream().pipeThrough(ds);
    const plain = await readBoundedBytes(stream, maxBytes);
    if (!plain) return null;
    return new TextDecoder().decode(plain);
  }
  if (enc && enc !== "identity") return null;
  return new TextDecoder().decode(wire);
}

async function batchChunked(db: D1Database, stmts: D1PreparedStatement[]): Promise<void> {
  for (let i = 0; i < stmts.length; i += D1_BATCH_CHUNK) {
    await db.batch(stmts.slice(i, i + D1_BATCH_CHUNK));
  }
}

export class DailyRateLimiter implements DurableObject {
  constructor(private readonly state: DurableObjectState) {}

  async fetch(request: Request): Promise<Response> {
    let req: { ipPrefix: string; kind: "ping" | "feedback"; limit: number };
    try {
      req = await request.json();
    } catch {
      return new Response(null, { status: 400 });
    }
    let salt = await this.state.storage.get<string>("salt");
    if (!salt) {
      const bytes = crypto.getRandomValues(new Uint8Array(16));
      salt = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
      await this.state.storage.put("salt", salt);
      await this.state.storage.setAlarm(Date.now() + 48 * 3600 * 1000);
    }
    const digestBuf = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(`${salt}:${req.kind}:${req.ipPrefix}`),
    );
    const key = Array.from(new Uint8Array(digestBuf).slice(0, 12), (b) => b.toString(16).padStart(2, "0")).join("");
    const count = (await this.state.storage.get<number>(key)) ?? 0;
    if (count >= req.limit) return new Response(null, { status: 429 });
    await this.state.storage.put(key, count + 1);
    return new Response(null, { status: 200 });
  }

  async alarm(): Promise<void> {
    await this.state.storage.deleteAll();
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== "POST") return new Response(null, { status: 404 });
    const day = new Date().toISOString().slice(0, 10);
    const ipPrefix = normalizeIpPrefix(request.headers.get("CF-Connecting-IP") ?? "unknown");
    const shard = ipPrefix.charCodeAt(0) & 0x0f;
    const limiter = env.RATE_LIMITER.get(env.RATE_LIMITER.idFromName(`${day}:s${shard}`));

    if (url.pathname === "/v1/feedback") {
      const raw = await readBoundedText(request, MAX_FEEDBACK_BYTES);
      if (!raw) return new Response(null, { status: 413 });
      let fb: unknown;
      try {
        fb = JSON.parse(raw);
      } catch {
        return new Response(null, { status: 400 });
      }
      if (!isPlainObj(fb) || fb.schema !== 1 || typeof fb.message !== "string" || !fb.message.trim()) {
        return new Response(null, { status: 400 });
      }
      const gate = await limiter.fetch("https://limiter/check", {
        method: "POST",
        body: JSON.stringify({ ipPrefix, kind: "feedback", limit: 5 }),
      });
      if (gate.status !== 200) return new Response(null, { status: 429 });

      const host = isPlainObj(fb.host) ? fb.host : {};
      const osArchFs = typeof host.os_arch_fs === "string" && OS_ARCH_FS_RE.test(host.os_arch_fs)
        ? host.os_arch_fs
        : "other-other-other";
      const provider = typeof fb.provider === "string" && PROVIDERS.has(fb.provider) ? fb.provider : "none";
      const category = typeof fb.category === "string" && FEEDBACK_CATS.has(fb.category) ? fb.category : "other";
      const version = typeof fb.version === "string" && VERSION_RE.test(fb.version) ? fb.version : "0.0.0";
      await env.DB.prepare(
        `INSERT INTO feedback_submissions (submitted_at, version, category, message, model, harness, os_arch_fs, provider)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        new Date().toISOString(),
        version,
        category,
        fb.message.trim().slice(0, 2000),
        typeof fb.model === "string" ? fb.model.trim().slice(0, 120) : null,
        typeof fb.harness === "string" ? fb.harness.trim().slice(0, 120) : null,
        osArchFs,
        provider,
      ).run();
      return new Response(null, { status: 204 });
    }

    if (url.pathname !== "/v1/ping") return new Response(null, { status: 404 });
    const raw = await readBoundedText(request, MAX_PING_BYTES);
    if (!raw) return new Response(null, { status: 413 });
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch {
      return new Response(null, { status: 400 });
    }
    if (!isPlainObj(body) || body.schema !== 2) return new Response(null, { status: 400 });
    if (typeof body.install_id !== "string" || !UUID_V4.test(body.install_id)) return new Response(null, { status: 400 });
    if (typeof body.version !== "string" || !VERSION_RE.test(body.version)) return new Response(null, { status: 400 });
    if (typeof body.provider !== "string" || !PROVIDERS.has(body.provider)) return new Response(null, { status: 400 });
    if (typeof body.invoker !== "string" || !INVOKERS.has(body.invoker)) return new Response(null, { status: 400 });
    if (typeof body.drive_count_bucket !== "string" || !COUNT_BUCKETS.has(body.drive_count_bucket)) return new Response(null, { status: 400 });
    if (!isPlainObj(body.host) || !isPlainObj(body.cohort)) return new Response(null, { status: 400 });

    const osArchFs = typeof body.host.os_arch_fs === "string" && OS_ARCH_FS_RE.test(body.host.os_arch_fs)
      ? body.host.os_arch_fs : null;
    const ramBucket = typeof body.host.ram_bucket === "string" && RAM_BUCKETS.has(body.host.ram_bucket)
      ? body.host.ram_bucket : null;
    const hostClass = typeof body.host.host_class === "string" && HOST_CLASSES.has(body.host.host_class)
      ? body.host.host_class : null;
    const cohortMonth = typeof body.cohort.cohort_month === "string" && COHORT_RE.test(body.cohort.cohort_month)
      ? body.cohort.cohort_month : day.slice(0, 7);
    if (!osArchFs || !ramBucket || !hostClass) return new Response(null, { status: 400 });

    const gate = await limiter.fetch("https://limiter/check", {
      method: "POST",
      body: JSON.stringify({ ipPrefix, kind: "ping", limit: 10 }),
    });
    if (gate.status !== 200) return new Response(null, { status: 204 });

    const netClass = classifyNetClass(request.cf);
    // Gate ALL tallies on snapshot insertion (`changes === 1`) so replays never double-count.
    const snap = await env.DB.prepare(
      `INSERT OR IGNORE INTO install_daily_snapshots
       (install_id, period_day, cohort_month, net_class, version, os_arch_fs, ram_bucket, host_class, provider, invoker, drive_count_bucket)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      body.install_id, day, cohortMonth, netClass, body.version,
      osArchFs, ramBucket, hostClass, body.provider, body.invoker, body.drive_count_bucket,
    ).run();
    if ((snap.meta?.changes ?? 0) === 0) {
      return new Response(null, { status: 204 });
    }

    // Deduplicate all drive dimensions in memory so 1 machine contributes at most +1 per (dimension, label, bucket).
    const workloadKeys = new Set<string>();
    const perfKeys = new Set<string>();
    const drives = Array.isArray(body.drives) ? body.drives.slice(0, 64) : [];
    for (const d of drives) {
      if (!isPlainObj(d)) continue;
      if (typeof d.ecosystem === "string" && ECOSYSTEMS.has(d.ecosystem)) {
        workloadKeys.add(`ecosystem\t${d.ecosystem}\tpresent`);
      }
      if (typeof d.growth_30d_bucket === "string" && GROWTH_BUCKETS.has(d.growth_30d_bucket)) {
        workloadKeys.add(`growth_30d\tall\t${d.growth_30d_bucket}`);
      }
      if (typeof d.pack_reduction_bucket === "string" && PACK_BUCKETS.has(d.pack_reduction_bucket)) {
        workloadKeys.add(`pack_reduction\tall\t${d.pack_reduction_bucket}`);
      }
      if (isPlainObj(d.category_byte_share_pct_5)) {
        for (const [cat, pct] of Object.entries(d.category_byte_share_pct_5).slice(0, 12)) {
          if (CATEGORIES.has(cat) && typeof pct === "number" && Number.isInteger(pct) && pct >= 5 && pct <= 100 && pct % 5 === 0) {
            workloadKeys.add(`category\t${cat}\t${pct}`);
          }
        }
      }
      if (isPlainObj(d.top_ext_byte_share_pct_5)) {
        for (const [ext, pct] of Object.entries(d.top_ext_byte_share_pct_5).slice(0, 8)) {
          const safeExt = ALLOWED_EXTS.has(ext) ? ext : "other";
          if (typeof pct === "number" && Number.isInteger(pct) && pct >= 5 && pct <= 100 && pct % 5 === 0) {
            workloadKeys.add(`ext\t${safeExt}\t${pct}`);
          }
        }
      }
      if (isPlainObj(d.age_byte_share_pct_5)) {
        for (const [age, pct] of Object.entries(d.age_byte_share_pct_5).slice(0, 5)) {
          if (AGE_BUCKETS.has(age) && typeof pct === "number" && Number.isInteger(pct) && pct >= 5 && pct <= 100 && pct % 5 === 0) {
            workloadKeys.add(`age\t${age}\t${pct}`);
          }
        }
      }
      if (isPlainObj(d.size_byte_share_pct_5)) {
        for (const [sz, pct] of Object.entries(d.size_byte_share_pct_5).slice(0, 8)) {
          if (SIZE_BUCKETS.has(sz) && typeof pct === "number" && Number.isInteger(pct) && pct >= 5 && pct <= 100 && pct % 5 === 0) {
            workloadKeys.add(`size\t${sz}\t${pct}`);
          }
        }
      }
      if (isPlainObj(d.transfers_24h) && typeof d.transfers_24h.provider === "string" && PROVIDERS.has(d.transfers_24h.provider)) {
        const tp = d.transfers_24h.provider;
        const tx = d.transfers_24h;
        if (typeof tx.put_mibs_p50_bucket === "string" && MIBS_BUCKETS.has(tx.put_mibs_p50_bucket)) {
          perfKeys.add(`${tp}\tput_mibs_p50\t${tx.put_mibs_p50_bucket}`);
        }
        if (typeof tx.get_mibs_p50_bucket === "string" && MIBS_BUCKETS.has(tx.get_mibs_p50_bucket)) {
          perfKeys.add(`${tp}\tget_mibs_p50\t${tx.get_mibs_p50_bucket}`);
        }
        if (typeof tx.range_ttfb_ms_p50_bucket === "string" && LATENCY_BUCKETS.has(tx.range_ttfb_ms_p50_bucket)) {
          perfKeys.add(`${tp}\trange_ttfb_p50\t${tx.range_ttfb_ms_p50_bucket}`);
        }
        if (typeof tx.range_ttfb_ms_p95_bucket === "string" && LATENCY_BUCKETS.has(tx.range_ttfb_ms_p95_bucket)) {
          perfKeys.add(`${tp}\trange_ttfb_p95\t${tx.range_ttfb_ms_p95_bucket}`);
        }
        if (tx.http_429_seen === true) perfKeys.add(`${tp}\thttp_429\ttrue`);
        if (tx.http_5xx_seen === true) perfKeys.add(`${tp}\thttp_5xx\ttrue`);
      }
    }

    const stmts: D1PreparedStatement[] = [
      env.DB.prepare(
        `INSERT INTO daily_host_tallies (period_day, net_class, os_arch_fs, ram_bucket, machines)
         VALUES (?, ?, ?, ?, 1)
         ON CONFLICT DO UPDATE SET machines = machines + 1`
      ).bind(day, netClass, osArchFs, ramBucket),
    ];
    for (const k of workloadKeys) {
      const [dim, label, bucket] = k.split("\t");
      stmts.push(
        env.DB.prepare(
          `INSERT INTO daily_workload_tallies (period_day, net_class, dimension, label, pct_or_bucket, machines)
           VALUES (?, ?, ?, ?, ?, 1)
           ON CONFLICT DO UPDATE SET machines = machines + 1`
        ).bind(day, netClass, dim, label, bucket)
      );
    }
    for (const k of perfKeys) {
      const [prov, metric, bucket] = k.split("\t");
      stmts.push(
        env.DB.prepare(
          `INSERT INTO daily_provider_perf (period_day, net_class, provider, metric, bucket, machines)
           VALUES (?, ?, ?, ?, ?, 1)
           ON CONFLICT DO UPDATE SET machines = machines + 1`
        ).bind(day, netClass, prov, metric, bucket)
      );
    }

    await batchChunked(env.DB, stmts);
    return new Response(null, { status: 204 });
  },
};
```

### `wrangler.toml` Template (Populate IDs Locally; Never Commit Secrets)

```toml
name = "swapdrive-telemetry"
main = "worker.ts"
compatibility_date = "2026-01-01"
routes = [{ pattern = "t.swapdrive.dev", custom_domain = true }]

[observability]
enabled = false

[[d1_databases]]
binding = "DB"
database_name = "swapdrive-telemetry"
database_id = "<YOUR_D1_DATABASE_ID>"

[[durable_objects.bindings]]
name = "RATE_LIMITER"
class_name = "DailyRateLimiter"

[[migrations]]
tag = "v1"
new_sqlite_classes = ["DailyRateLimiter"]
```
