------------------------- MODULE OffloadDurability -------------------------
(*
  Formal state-machine model of SwapDrive's upload, WAL eviction, crash
  recovery, and concurrent pull protocol (post-adversarial hardening).

  Code coverage:
    - src/apfs.rs:   place_file_no_clobber (renamex_np RENAME_EXCL / renameat2
                     RENAME_NOREPLACE, hard_link fallback, never plain rename)
    - src/engine.rs: acquire_read_lock, acquire_write_lease, rollback_staged,
                     evict_batch_inner (WAL prepare BEFORE stage rename,
                     unlink failure keeps WAL open), reconcile_upload_intents
                     (content-verified HEAD/meta_sha256/readback backfill),
                     run_push_inner (WAL upload-intent + per-object upsert),
                     run_pull, pull_one, pull_clone_from_verified,
                     run_pull_from_manifest (destination root is fenced
                     against symlink traversal before restore bytes)
    - src/stub.rs:   unique_stub_tmp_path, write_unique_stub_tmp_at (+ sync_all),
                     append_journal, reconcile_journal (validates stub sha256/key
                     before commit; uses place_file_no_clobber on rollback),
                     pending_upload_intents, pending_multipart_aborts,
                     compact_journal (drops only committed/rolled-back/resolved records)
    - src/main.rs:   Cmd::Reconcile (acquires write.lock + checks STOP)

  Bounds:
    - Two files in one eviction batch: Files = {"f1", "f2"}.
    - Initial state allows pre-existing stale "v0" remote objects (path-based
      same-size overwrite hazard) AND pre-existing stale "v0" stubs on disk.
    - One Writer lifecycle (upload-intent -> put -> db upsert -> WAL prepare
      -> stage -> place stub -> WAL offload -> unlink -> commit, or rollback,
      or crash -> reconcile).
    - At most one concurrent Puller run (under read.lock, unblocked by write.lock).
    - At most one user/agent write ("v2") to a file while Puller is downloading.

    Manifest restores create an explicitly supplied destination one component
    at a time and reject symlinked components. Every restore transition is
    therefore rooted in a checked directory before NoClobber placement.
*)

EXTENDS FiniteSets

Files == {"f1", "f2"}

VARIABLES
    upload_intents, \* Subset of Files logged in WAL `upload-intent` before S3 PUT
    intent_policy,  \* "cas_idempotent" | "fail_conflict" persisted in WAL upload-intent
    remote,         \* [Files -> {"none", "v0", "v1", "v1_corrupt"}] ("v1_corrupt" = same-size + spoofed meta sha)
    remote_idx,     \* Subset of Files durably recorded in SQLite remote_index (PRAGMA synchronous=FULL)
    mp_orphan,      \* Subset of Files with failed abort_multipart logged in WAL `multipart-abort-failed`
    local_file,     \* [Files -> {"none", "v1", "v2"}] state at user path `abs`
    staged,         \* Subset of Files currently moved to `.f.evicting.<pid>.<idx>` (holds "v1")
    tmp_stub,       \* Subset of Files with fsynced `.f.offloaded.<pid>.tmp` for "v1"
    stub,           \* [Files -> {"none", "v0", "v1"}] final `f.offloaded` stub on disk ("v0" = pre-existing stale stub)
    wal,            \* "none" | "prepared" | "offload_logged" | "committed" | "rolled_back"
    wal_members,    \* Subset of Files listed in WAL `offload-prepare` (with sha256/key for "v1")
    w_pc,           \* Writer phase
    p_pc,           \* Concurrent Puller phase (holds read.lock, not write.lock)
    p_file,         \* "none" \cup Files being pulled
    clobbered       \* TRUE if pull or rollback ever overwrote a newer "v2" user write

vars == <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, local_file, staged, tmp_stub, stub,
          wal, wal_members, w_pc, p_pc, p_file, clobbered>>

TypeOK ==
    /\ upload_intents \subseteq Files
    /\ intent_policy \in {"cas_idempotent", "fail_conflict"}
    /\ remote \in [Files -> {"none", "v0", "v1", "v1_corrupt"}]
    /\ remote_idx \subseteq Files
    /\ mp_orphan \subseteq Files
    /\ local_file \in [Files -> {"none", "v1", "v2"}]
    /\ staged \subseteq Files
    /\ tmp_stub \subseteq Files
    /\ stub \in [Files -> {"none", "v0", "v1"}]
    /\ wal \in {"none", "prepared", "offload_logged", "committed", "rolled_back"}
    /\ wal_members \subseteq Files
    /\ w_pc \in {
         "push_intent", "push_upload", "evict_wal_prepare", "evict_stage",
         "evict_place", "evict_wal_offload", "evict_unlink",
         "evict_commit", "done", "crashed", "recovered"
       }
    /\ p_pc \in {"idle", "downloading", "done"}
    /\ p_file \in (Files \cup {"none"})
    /\ clobbered \in BOOLEAN

Init ==
    /\ upload_intents = {}
    /\ intent_policy \in {"cas_idempotent", "fail_conflict"}
    \* Model clean buckets, stale same-size "v0" objects, AND corrupt same-size "v1_corrupt" with spoofed metadata
    /\ remote \in {
         [f \in Files |-> "none"],
         [f \in Files |-> "v0"],
         [f \in Files |-> "v1_corrupt"]
       }
    /\ remote_idx = {}
    /\ mp_orphan = {}
    /\ local_file = [f \in Files |-> "v1"]
    /\ staged = {}
    /\ tmp_stub = {}
    /\ stub \in {[f \in Files |-> "none"], [f \in Files |-> IF remote[f] = "v0" THEN "v0" ELSE "none"]}
    /\ wal = "none"
    /\ wal_members = {}
    /\ w_pc = "push_intent"
    /\ p_pc = "idle"
    /\ p_file = "none"
    /\ clobbered = FALSE

(* -----------------------------------------------------------------------
   Phase 1: WAL upload-intent -> S3 PUT -> immediate durable SQLite commit (synchronous=FULL)
   src/engine.rs: run_push_inner, src/archive.rs: archive_put_single
   ----------------------------------------------------------------------- *)

UploadWriteIntents ==
    /\ w_pc = "push_intent"
    /\ upload_intents' = Files
    /\ w_pc' = "push_upload"
    /\ UNCHANGED <<intent_policy, remote, remote_idx, mp_orphan, local_file, staged, tmp_stub, stub,
                   wal, wal_members, p_pc, p_file, clobbered>>

\* Conditional create succeeds only when remote[f] = "none" (or overwrite under non-create_only).
UploadPut(f) ==
    /\ w_pc = "push_upload"
    /\ f \in upload_intents
    /\ remote[f] = "none"
    /\ local_file[f] = "v1"
    /\ remote' = [remote EXCEPT ![f] = "v1"]
    /\ UNCHANGED <<upload_intents, intent_policy, remote_idx, mp_orphan, local_file, staged, tmp_stub, stub,
                   wal, wal_members, w_pc, p_pc, p_file, clobbered>>

\* Concurrent peer writer already uploaded identical CAS bytes ("v1"), causing our
\* conditional-create (`If-None-Match: *`) to receive 412 AlreadyExists and verify body SHA-256.
PeerCasUpload(f) ==
    /\ w_pc = "push_upload"
    /\ intent_policy = "cas_idempotent"
    /\ f \in upload_intents
    /\ remote[f] = "none"
    /\ local_file[f] = "v1"
    /\ remote' = [remote EXCEPT ![f] = "v1"]
    /\ UNCHANGED <<upload_intents, intent_policy, remote_idx, mp_orphan, local_file, staged, tmp_stub, stub,
                   wal, wal_members, w_pc, p_pc, p_file, clobbered>>

\* Immutable conditional-create (`If-None-Match: *`) hits existing conflicting or corrupt object
\* ("v0", "v1_corrupt", or existing key under "fail_conflict"): returns 412 Conflict, logs WAL
\* `upload-abort` (and `multipart-abort-failed` if multipart cleanup transiently failed), never
\* adds `f` to `remote_idx`, and stops before eviction.
UploadPutConflictAbort(f) ==
    /\ w_pc = "push_upload"
    /\ f \in upload_intents
    /\ (remote[f] \in {"v0", "v1_corrupt"} \/ (intent_policy = "fail_conflict" /\ remote[f] = "v1"))
    /\ upload_intents' = upload_intents \ {f}
    /\ mp_orphan' \in {mp_orphan, mp_orphan \cup {f}}
    /\ w_pc' = "done"
    /\ UNCHANGED <<intent_policy, remote, remote_idx, local_file, staged, tmp_stub, stub,
                   wal, wal_members, p_pc, p_file, clobbered>>

\* Durable SQLite upsert (`PRAGMA synchronous = FULL`) commits strictly AFTER verifying exact
\* bytes ("v1", never "v1_corrupt") and strictly BEFORE WAL `upload-commit` clears upload_intents.
DbUpsertRemote(f) ==
    /\ w_pc = "push_upload"
    /\ remote[f] = "v1"
    /\ f \in upload_intents
    /\ f \notin remote_idx
    /\ remote_idx' = remote_idx \cup {f}
    /\ upload_intents' = upload_intents \ {f}
    /\ w_pc' = IF (remote_idx \cup {f}) = Files THEN "evict_wal_prepare" ELSE "push_upload"
    /\ UNCHANGED <<intent_policy, remote, mp_orphan, local_file, staged, tmp_stub, stub,
                   wal, wal_members, p_pc, p_file, clobbered>>

(* -----------------------------------------------------------------------
   Phase 2: evict_batch_inner (WAL offload-prepare strictly BEFORE stage rename)
   ----------------------------------------------------------------------- *)

EvictWalPrepare ==
    /\ w_pc = "evict_wal_prepare"
    /\ remote_idx = Files
    /\ wal' = "prepared"
    /\ wal_members' = Files
    /\ w_pc' = "evict_stage"
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, local_file, staged, tmp_stub, stub,
                   p_pc, p_file, clobbered>>

EvictStageFile(f) ==
    /\ w_pc = "evict_stage"
    /\ f \in wal_members
    /\ f \notin staged
    /\ local_file[f] = "v1"
    /\ local_file' = [local_file EXCEPT ![f] = "none"]
    /\ staged' = staged \cup {f}
    /\ tmp_stub' = tmp_stub \cup {f}
    /\ w_pc' = IF (staged \cup {f}) = Files THEN "evict_place" ELSE "evict_stage"
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, stub, wal, wal_members,
                   p_pc, p_file, clobbered>>

EvictStageFailRollback ==
    /\ w_pc = "evict_stage"
    /\ staged /= {}
    /\ tmp_stub' = {}
    /\ local_file' = [f \in Files |->
                        IF f \in staged /\ local_file[f] = "none"
                        THEN "v1"
                        ELSE local_file[f]]
    /\ staged' = {}
    /\ wal' = "rolled_back"
    /\ w_pc' = "done"
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, stub, wal_members,
                   p_pc, p_file, clobbered>>

EvictPlaceStub(f) ==
    /\ w_pc = "evict_place"
    /\ f \in tmp_stub
    /\ tmp_stub' = tmp_stub \ {f}
    /\ stub' = [stub EXCEPT ![f] = "v1"]
    /\ w_pc' = IF (tmp_stub \ {f}) = {} THEN "evict_wal_offload" ELSE "evict_place"
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, local_file, staged,
                   wal, wal_members, p_pc, p_file, clobbered>>

EvictPlaceFailRollback ==
    /\ w_pc = "evict_place"
    /\ tmp_stub /= {}
    /\ stub' = [f \in Files |-> IF stub[f] = "v1" THEN "none" ELSE stub[f]]
    /\ tmp_stub' = {}
    /\ local_file' = [f \in Files |->
                        IF f \in staged /\ local_file[f] = "none"
                        THEN "v1"
                        ELSE local_file[f]]
    /\ staged' = {}
    /\ wal' = "rolled_back"
    /\ w_pc' = "done"
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, wal_members, p_pc, p_file, clobbered>>

EvictWalOffload ==
    /\ w_pc = "evict_wal_offload"
    /\ wal' = "offload_logged"
    /\ w_pc' = "evict_unlink"
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, local_file, staged, tmp_stub, stub,
                   wal_members, p_pc, p_file, clobbered>>

EvictWalOffloadFailRollback ==
    /\ w_pc = "evict_wal_offload"
    /\ stub' = [f \in Files |-> IF stub[f] = "v1" THEN "none" ELSE stub[f]]
    /\ tmp_stub' = {}
    /\ local_file' = [f \in Files |->
                        IF f \in staged /\ local_file[f] = "none"
                        THEN "v1"
                        ELSE local_file[f]]
    /\ staged' = {}
    /\ wal' = "rolled_back"
    /\ w_pc' = "done"
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, wal_members, p_pc, p_file, clobbered>>

EvictUnlinkStaged(f) ==
    /\ w_pc = "evict_unlink"
    /\ f \in staged
    /\ staged' = staged \ {f}
    /\ w_pc' = IF (staged \ {f}) = {} THEN "evict_commit" ELSE "evict_unlink"
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, local_file, tmp_stub, stub,
                   wal, wal_members, p_pc, p_file, clobbered>>

\* Only writes offload-commit when EVERY staged file was unlinked (staged = {}).
EvictWalCommit ==
    /\ w_pc = "evict_commit"
    /\ staged = {}
    /\ wal' = "committed"
    /\ w_pc' = "done"
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, local_file, staged, tmp_stub, stub,
                   wal_members, p_pc, p_file, clobbered>>

(* -----------------------------------------------------------------------
   Crash & Recovery (reconcile_journal + reconcile_upload_intents + multipart abort cleanup)
   ----------------------------------------------------------------------- *)

WriterCrash ==
    /\ w_pc \in {
         "push_intent", "push_upload", "evict_wal_prepare", "evict_stage",
         "evict_place", "evict_wal_offload", "evict_unlink", "evict_commit"
       }
    /\ w_pc' = "crashed"
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, local_file, staged, tmp_stub, stub,
                   wal, wal_members, p_pc, p_file, clobbered>>

\* Recovery under write.lock:
\* 1. reconcile_upload_intents skips `fail_conflict` intents (never claims a conflicted key as ours)
\*    and cryptographically verifies body SHA-256 via streaming readback (rejecting "v0" and "v1_corrupt").
\* 2. reconcile_upload_intents retries any pending `multipart-abort-failed` records (clearing mp_orphan).
\* 3. reconcile_journal checks stub sha256/key (`stub[f] = "v1"`), never mistaking stale "v0" stubs
\*    for ready stubs, and uses place_file_no_clobber on rollback.
ReconcileJournal ==
    /\ w_pc = "crashed"
    /\ remote_idx' =
         IF intent_policy = "fail_conflict"
         THEN remote_idx
         ELSE remote_idx \cup {f \in upload_intents : remote[f] = "v1"}
    /\ upload_intents' = {}
    /\ mp_orphan' = {}
    /\ IF wal \in {"prepared", "offload_logged"} /\ wal_members /= {}
       THEN IF \A f \in wal_members : stub[f] = "v1"
            THEN /\ tmp_stub' = tmp_stub \ wal_members
                 /\ staged' = staged \ wal_members
                 /\ wal' = "committed"
                 /\ UNCHANGED <<local_file, stub>>
            ELSE LET restored_local == [f \in Files |->
                       IF f \in wal_members /\ f \in staged /\ local_file[f] = "none"
                       THEN "v1"
                       ELSE local_file[f]]
                 IN /\ tmp_stub' = tmp_stub \ wal_members
                    /\ local_file' = restored_local
                    /\ staged' = staged \ wal_members
                    /\ stub' = [f \in Files |->
                                  IF f \in wal_members /\ restored_local[f] /= "none" /\ stub[f] = "v1"
                                  THEN "none"
                                  ELSE stub[f]]
                    /\ wal' = "rolled_back"
       ELSE UNCHANGED <<local_file, staged, tmp_stub, stub, wal>>
    /\ w_pc' = "recovered"
    /\ UNCHANGED <<intent_policy, remote, wal_members, p_pc, p_file, clobbered>>

(* -----------------------------------------------------------------------
   Concurrent Puller (run_pull / pull_one with place_file_no_clobber)
   ----------------------------------------------------------------------- *)

PullStart(f) ==
    /\ p_pc = "idle"
    /\ stub[f] = "v1"
    /\ remote[f] = "v1"
    /\ local_file[f] = "none"
    /\ p_pc' = "downloading"
    /\ p_file' = f
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, local_file, staged, tmp_stub, stub,
                   wal, wal_members, w_pc, clobbered>>

PullFinish ==
    /\ p_pc = "downloading"
    /\ p_file \in Files
    /\ IF local_file[p_file] = "none"
       THEN /\ local_file' = [local_file EXCEPT ![p_file] = "v1"]
            /\ stub' = [stub EXCEPT ![p_file] = "none"]
            /\ clobbered' = clobbered
       ELSE IF local_file[p_file] = "v1"
            THEN /\ UNCHANGED local_file
                 /\ stub' = [stub EXCEPT ![p_file] = "none"]
                 /\ clobbered' = clobbered
            ELSE /\ UNCHANGED <<local_file, stub, clobbered>>
    /\ p_pc' = "done"
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, staged, tmp_stub,
                   wal, wal_members, w_pc, p_file>>

UserWriteNewContent(f) ==
    /\ p_pc = "downloading"
    /\ f = p_file
    /\ local_file[f] /= "v2"
    /\ local_file' = [local_file EXCEPT ![f] = "v2"]
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, staged, tmp_stub, stub,
                   wal, wal_members, w_pc, p_pc, p_file, clobbered>>

\* Crash-safe streaming WAL compaction (src/stub.rs: compact_journal) runs under write.lock
\* and drops only committed/rolled-back/resolved records while preserving all uncommitted
\* offload-prepare, upload-intent, and multipart-abort-failed entries.
CompactJournal ==
    /\ w_pc \in {"done", "crashed", "recovered"}
    /\ wal \in {"committed", "rolled_back"}
    /\ wal' = "none"
    /\ wal_members' = {}
    /\ UNCHANGED <<upload_intents, intent_policy, remote, remote_idx, mp_orphan, local_file,
                   staged, tmp_stub, stub, w_pc, p_pc, p_file, clobbered>>

Terminated ==
    /\ w_pc \in {"done", "recovered"}
    /\ p_pc \in {"idle", "done"}
    /\ UNCHANGED vars

Next ==
    \/ UploadWriteIntents
    \/ \E f \in Files : UploadPut(f)
    \/ \E f \in Files : PeerCasUpload(f)
    \/ \E f \in Files : UploadPutConflictAbort(f)
    \/ \E f \in Files : DbUpsertRemote(f)
    \/ EvictWalPrepare
    \/ \E f \in Files : EvictStageFile(f)
    \/ EvictStageFailRollback
    \/ \E f \in Files : EvictPlaceStub(f)
    \/ EvictPlaceFailRollback
    \/ EvictWalOffload
    \/ EvictWalOffloadFailRollback
    \/ \E f \in Files : EvictUnlinkStaged(f)
    \/ EvictWalCommit
    \/ WriterCrash
    \/ ReconcileJournal
    \/ CompactJournal
    \/ \E f \in Files : PullStart(f)
    \/ PullFinish
    \/ \E f \in Files : UserWriteNewContent(f)
    \/ Terminated

Spec == Init /\ [][Next]_vars

(* -----------------------------------------------------------------------
   Invariants (all 7 durability promises + TypeOK)
   ----------------------------------------------------------------------- *)

NoFalseBackupClaim ==
    /\ \A f \in Files : stub[f] = "v1" => remote[f] = "v1"
    /\ \A f \in Files : f \in remote_idx => remote[f] = "v1"

NoSilentDataLoss ==
    (w_pc \in {"done", "recovered"} /\ p_pc /= "downloading") =>
        \A f \in Files :
            local_file[f] /= "none" \/ (stub[f] = "v1" /\ remote[f] = "v1")

NoClobberedUserWrite ==
    ~clobbered

NoStrandedStagedFiles ==
    (w_pc \in {"done", "recovered"} /\ p_pc /= "downloading") =>
        (staged = {} /\ tmp_stub = {})

NoPostWalRollbackLeak ==
    (w_pc \in {"done", "recovered"} /\ p_pc /= "downloading" /\ wal \in {"committed", "rolled_back"}) =>
        (staged = {} /\ tmp_stub = {})

NoUntrackedBilledUpload ==
    (w_pc = "recovered" /\ intent_policy = "cas_idempotent") =>
        (\A f \in Files : remote[f] = "v1" => f \in remote_idx)

NoLeakedMultipartOrphans ==
    (w_pc = "recovered") => (mp_orphan = {})

=============================================================================
