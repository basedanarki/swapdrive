# SwapDrive Storage Standards (v1)

This document specifies the on-disk contracts, safety invariants, and S3/R2 wire rules enforced by `swapdrive`.

## 1. Core Safety Invariants

1. **Dry-run by default on mutations:** `push`, `sync`, `enforce`, `auto`, `gc`, `reconcile`, and `rm` never mutate remote buckets or delete local files unless `--execute` is explicitly passed.
2. **Never symlink-follow:** Scanners, hashers, uploaders, and stub writers use `symlink_metadata` and `O_NOFOLLOW`. Paths escaping the drive root or traversing symlinks are refused.
3. **Never evict unverified bytes:** Local files are only swapped to `.offloaded` stubs after upload verification (`head_size`, `checksum`, or `readback_sha`) and under a transactional write-ahead log (`.swapdrive/offload-journal.jsonl`).
4. **Transactional WAL eviction:** Eviction writes temp stubs via `O_CREAT | O_EXCL | O_NOFOLLOW`, records `offload-prepare` in the WAL with `F_FULLFSYNC` / `fsync`, renames original files to `.evicting.*`, promotes temp stubs atomically, removes staged originals, and commits `offload-commit`. `swapdrive reconcile --execute` replays any interrupted run cleanly.
5. **Open-file protection:** Before eviction, SwapDrive inspects open file descriptors owned by the current UID using native macOS `libproc` (`proc_listpids` + `proc_pidfdinfo`) or Linux `/proc/<pid>/fd`. If inspection fails, eviction fails closed.
6. **Kill switch (`STOP`):** If `.swapdrive/STOP` (or legacy `.cold/STOP`) exists, all mutating commands exit with code `2` and any active read-only mount unmounts cleanly.
7. **Free-disk floor:** `pull` and `sync --restore-missing` check unique deduplicated SHA-256 restore bytes against `budget.min_host_free_bytes` and refuse with exit code `4` if host free space would drop below the floor.
8. **Credential separation and redaction:** Read-only (`auth.ro`) and read-write (`auth.rw`) credentials resolve separately from `env_file`, OS keychain, or `rclone.conf`. Remote endpoints require `https://` unless strictly loopback (`127.0.0.1`, `localhost`, `[::1]`). Error strings redact 32-hex Cloudflare R2 account IDs and SigV4 query secrets.
9. **Local SQLite index:** Each drive maintains `<state_dir>/swapdrive.sqlite` (automatically opening legacy `cold.sqlite` if present) storing `hash_index`, `remote_index`, `mirror_index`, and TTL `pins` so `status`, `plan`, and warm no-op `sync` issue zero remote `LIST` requests.
10. **Reader/writer lock separation:** Mutating operations (`push`, `sync`, `enforce`, `auto`, `gc`, `mv`, `rm`) acquire a scoped exclusive `flock` lease on `<state_dir>/write.lock` with holder metadata (`pid`, `op`, `scope`, `started_at`). Concurrent readers (`status`, `ls`, `info`, `remote inventory`, `insights`) and `pull` take a non-blocking shared `flock` on `<state_dir>/read.lock` and never block on `write.lock`; active `pull` temp caches hold `<fetch-work>/.active.lock` so concurrent `gc` never deletes in-flight downloads.
11. **Bounded autopilot spend:** Opt-in `budget.auto_push_cold = true` (or `swapdrive auto --push-cold --execute`) enforces `transfer.per_run_upload_cap_bytes`, `transfer.remote_cap_bytes`, and the `budget.max_monthly_usd` circuit breaker before uploading any cold files, while strictly respecting `keep_local`, `mirror_paths`, active pins, open files, and `.swapdrive/STOP`.

## 2. Stub File Contract (`.offloaded`, v1)

When a file `<rel_path>` is evicted, SwapDrive replaces it with `<rel_path>.offloaded` containing deterministic alphabetical-key JSON:

```json
{
  "bucket": "my-bucket",
  "bytes": 32768,
  "encoding": "pack",
  "key": "packs/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.tar",
  "member": "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
  "mode": 420,
  "mtime_ns": 1735689600000000000,
  "offloaded": "The bytes of this file are in the private bucket, verified by sha256. Restore it with: swapdrive pull <path>",
  "offloaded_at": "2026-01-01T00:00:00Z",
  "pack_codec": "none",
  "pack_length": 32768,
  "pack_offset": 1536,
  "path": "work/renders/frame_0001.png",
  "sha256": "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
  "stub_version": 1
}
```

Required fields: `path`, `bytes`, `sha256`, `key`, `encoding`.

Optional v1 fields: `blake3`, `bucket`, `dataset_id`, `member`, `mode`, `mtime_ns`, `offloaded`, `offloaded_at`, `pack_codec`, `pack_length`, `pack_offset`, `stub_version`.

### Range-Indexed Pack Restores

When `encoding == "pack"`, `pack_codec == "none"`, and `pack_offset` + `pack_length == bytes` are present:
- Restoring `<= 8` members from a pack issues direct HTTP `206 Partial Content` `Range` requests (`bytes=offset-(offset+length-1)`), downloading only the requested file bytes.
- Restoring `> 8` members from a pack downloads the pack archive once into a temp directory and extracts each member via O(1) `pread` (`FileExt::read_exact_at`).
- Duplicate `sha256` entries within one pull batch are downloaded once and cloned to sibling destinations via APFS `clonefile(2)` on macOS or `FICLONE` on Linux.

## 3. Remote Layouts

| Mode | Remote Key Pattern | Intended Use |
| --- | --- | --- |
| `readable` | `<prefix><rel_path>` | Human-browsable files in S3/R2 and read-only NFS mount |
| `hybrid` | Readable `<prefix><rel_path>` for large files; `<prefix>packs/<sha256>.tar[.<ext>]` for small or `pack_globs` files | Media/project workspaces (cuts Class A ops while keeping large files browsable) |
| `cas` | `<prefix>cas/<sha256>` and `<prefix>packs/<sha256>.tar.gz` | Deduplicated ML/research archives |
| `cas_named` | `<prefix><sha256_16>/<filename>` | Content-addressed media clip libraries |

## 4. Cloudflare R2 Compatibility

Cloudflare R2 supports `x-amz-checksum-sha256` on single-shot `PutObject`, but returns `501 Not Implemented` on multipart `UploadPart` checksum headers. When `backend.kind = "r2"` and `verify_after_put = "checksum"`, SwapDrive automatically uses a sibling S3 client for multipart uploads that omits the `x-amz-checksum-sha256` trailer while keeping full SigV4 `x-amz-content-sha256` payload signing (`unsigned_payload = false`) on every part.

## 5. Reflink and APFS Accounting

On macOS APFS, `swapdrive status` and `swapdrive plan` query `getattrlist(ATTR_CMNEXT_PRIVATESIZE)` so CoW clones (`cp -c` / `clonefile(2)`) do not double-count shared extents against the hot cap. Eviction plans group cloned siblings atomically so evicting one member of a clone group does not fail to reclaim disk blocks.
