---
name: offload-durability
description: "Formally verify SwapDrive's upload, transactional WAL eviction, crash reconciliation, and concurrent reader/writer pull protocol using everystate (TLA+). Use whenever modifying push upload indexing, evict_batch_inner, rollback_staged, reconcile_journal, reader/writer locks, or pull_one."
---

# Offload durability formal verification

Checks the crash-safety and concurrency invariants of SwapDrive's upload, WAL eviction, crash recovery, and concurrent `pull` state machine using `everystate` (v0.4.6+, native Rust TLC-compatible TLA+ model checker).

## Coverage record

- **Sync commit:** `03210e8f24035c77c241c3123dcc432eb4ec24e2`
- **Model files:**
  - `.agents/skills/offload-durability/spec/OffloadDurability.tla`
  - `.agents/skills/offload-durability/spec/OffloadDurability.cfg`
- **Covered Rust code:**
  - `src/engine.rs`: `acquire_read_lock`, `acquire_write_lease`, `rollback_staged`, `evict_batch_inner`, `reconcile_upload_intents` (strict `fail_conflict` refusal, streaming SHA-256 readback, `multipart-abort-failed` retry), `run_push_inner` (WAL `upload-intent` + immediate `db.upsert_remotes`), `run_pull`, `pull_one`, `pull_clone_from_verified`
  - `src/stub.rs`: `unique_stub_tmp_path`, `write_unique_stub_tmp_at`, `append_journal`, `reconcile_journal`, `pending_upload_intents`, `pending_multipart_aborts`, `compact_journal`
  - `src/remote.rs`: `handle_already_exists` (cryptographic streaming SHA-256 readback on CAS 412), `put_multipart_create_only_s3`, `abort_multipart_by_id`
  - `src/db.rs`: `PRAGMA synchronous = FULL` on writer connections
  - `src/apfs.rs`: `place_file_no_clobber`, `place_file_no_clobber_in_dir`, `write_file_atomic_nofollow`, `copy_file_atomic_nofollow`, `fsync_dir_fd`
  - `src/ops.rs`: `restore_one_mirror`, `run_auto`

Check whether a branch touched covered code before editing or merging:

```sh
git diff --name-only 03210e8f24035c77c241c3123dcc432eb4ec24e2 -- src/engine.rs src/stub.rs src/apfs.rs src/remote.rs src/db.rs
```

If either file changed in the functions above, confirm the TLA+ actions in `OffloadDurability.tla` still match the exact indivisible steps in Rust before trusting a run. Move the sync commit forward only after confirming the spec describes the code at the new commit.

## Properties checked

1. **NoFalseBackupClaim:** Neither a `.offloaded` stub nor a SQLite `remote_index` row exists unless verified bytes exist in the remote bucket. Harm prevented: thinking a file is backed up when the bucket does not have it.
2. **NoSilentDataLoss:** After eviction finishes or `reconcile_journal` runs following a crash, every file is accessible either at its local path or via a valid `.offloaded` stub backed by verified remote bytes. Harm prevented: a file vanishing from the workspace into an invisible hidden dotfile.
3. **NoClobberedUserWrite:** A concurrent `pull` never silently overwrites a newer local user write (`v2`) with stale remote bytes (`v1`). Harm prevented: silent loss of fresh edits while a restore is in flight.
4. **NoStrandedStagedFiles:** After eviction finishes or crash recovery completes, no `.evicting` staged copy or `.tmp` stub remains stranded on disk. Harm prevented: silent SSD leakage from hidden multi-GB staged copies.
5. **NoPostWalRollbackLeak:** Even after WAL `offload-prepare` succeeds and rolls back or commits, a concurrent `pull` never causes `rollback_staged` or `reconcile_journal` to leak a `.evicting` file on disk. Harm prevented: hidden SSD exhaustion after concurrent pull plus rollback.
6. **NoUntrackedBilledUpload:** After a crash and recovery, every verified CAS object uploaded and billed in the bucket is recorded in `remote_index`, while crashed `fail_conflict` intents never silently index pre-existing remote objects. Harm prevented: silent untracked cloud billing, duplicate re-uploads on retry, and `fail_conflict` silent clobbering.
7. **NoLeakedMultipartOrphans:** Every failed `abort_multipart` after a multipart `If-None-Match: *` conflict or error is logged to the WAL (`multipart-abort-failed`) and retried on recovery so no billed multipart upload parts remain orphaned in the bucket. Harm prevented: silent unindexed cloud storage billing from abandoned multipart uploads.

## Run the check

```sh
.agents/skills/offload-durability/scripts/check.sh
```

To check a single invariant:

```sh
.agents/skills/offload-durability/scripts/check.sh NoFalseBackupClaim
```

Install `everystate` if missing:

```sh
brew install mattzcarey/tap/everystate
# or: cargo install everystate
```

Read every result with the pstack `/statechart` skill so invariant violations appear as shortest paths in plain words and clean passes draw the reachable state graph.

## Bounds and scope

- **Bounds:** Two files (`f1`, `f2`) in one batch, pre-existing stale `"v0"` and same-size spoofed `"v1_corrupt"` objects, both `"cas_idempotent"` and `"fail_conflict"` intent policies, durable `synchronous = FULL` SQLite writes, multipart orphan tracking (`mp_orphan`), WAL compaction (`CompactJournal` under `write.lock`), one Writer lifecycle (`push` -> `evict` -> `commit`/`rollback`, or `crash` -> `reconcile`), at most one concurrent `pull` under `read.lock`, and at most one user edit during a pull. Exhaustive state space: 501 distinct states (`8 passed, 0 failed`, < 0.1s).
- **Not covered:** Filesystem symlink races (verified by descriptor-pinned `*at` tests), APFS `FICLONE` accounting math, multi-machine bucket writes, or SQLite disk corruption.

## Distinguishing a real bug from a modeling error

1. Open the exact Rust line cited in the TLA+ action comment for each step of the counterexample trace.
2. Replay the exact step sequence against the compiled `swapdrive` binary in a temporary directory.
3. If the compiled binary reproduces the violation, it is a real bug. Keep the failing invariant and report or fix the Rust code (never weaken the invariant to force a pass).
4. If the Rust code prevents one of the trace's steps (for example via an atomic syscall or lock check the spec omitted), tighten that action in `OffloadDurability.tla` with the exact Rust line citation and re-run `check.sh`.

## Resolved findings from baseline `a021bbdb9a6131acc79b30227e755c719a1ec689`

All four failures originally caught by `everystate` and reproduced on the compiled binary are now fixed, covered by Rust regression tests in `tests/integration.rs`, and verified (`7 passed, 0 failed` across 180 distinct states):

- **NoSilentDataLoss + NoStrandedStagedFiles (FIXED):** `evict_batch_inner` now verifies read-only and writes WAL `offload-prepare` BEFORE renaming any `abs -> .evicting` or writing temporary stubs.
- **NoPostWalRollbackLeak (FIXED):** Both `rollback_staged` (`src/engine.rs`) and `reconcile_journal` (`src/stub.rs`) now unlink redundant `.evicting` files when `abs` already exists (for example after a concurrent `pull` restored it).
- **NoClobberedUserWrite (FIXED):** `pull_one`, `pull_clone_from_verified`, and mirror restore paths now place files via atomic `apfs::place_file_no_clobber` (`hard_link` + `remove_file`), never overwriting a newer local write.
- **NoUntrackedBilledUpload (FIXED):** `run_push_inner` records WAL `upload-intent` before PUT, commits `db.upsert_remotes` immediately after each upload, writes `upload-commit`, and `reconcile_upload_intents` backfills interrupted uploads via read-only `HEAD`.

## Updating the model after fixing code

When a change intentionally fixes one of these paths or alters the lock/WAL protocol:

1. Update the corresponding action in `OffloadDurability.tla` so every indivisible step matches the new Rust code.
2. Run `.agents/skills/offload-durability/scripts/check.sh`.
3. Verify each fixed invariant now passes, and verify it still fails if you temporarily revert the guard in a scratch edit.
4. Update the sync commit SHA in this file to the new commit after the change lands.
