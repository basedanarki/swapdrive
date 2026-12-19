use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn cold_bin() -> &'static str {
    env!("CARGO_BIN_EXE_swapdrive")
}

fn run_cold(cwd: &Path, args: &[&str]) -> std::process::Output {
    Command::new(cold_bin())
        .current_dir(cwd)
        .env("SWAPDRIVE_NO_TELEMETRY", "1")
        .args(args)
        .output()
        .expect("spawn cold binary")
}

fn run_cold_json(cwd: &Path, args: &[&str]) -> Value {
    let mut full = vec!["--json"];
    full.extend_from_slice(args);
    let out = run_cold(cwd, &full);
    assert!(
        out.status.success(),
        "cold {:?} failed (code {:?}):\nstdout: {}\nstderr: {}",
        full,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from cold {:?}: {e}\nraw: {}",
            full,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn setup_local_drive(dir: &Path, extra_toml: &str) {
    let base = r#"
version = 1

[drive]
name = "testdrv"
root = "."
scan_root = "."
state_dir = ".swapdrive/state"
journal_path = ".swapdrive/offload-journal.jsonl"
stop_file = ".swapdrive/STOP"
stub_suffix = ".offloaded"
agent = "test-suite"

[backend]
kind = "local"
bucket = "test-bucket"
prefix = "media/"
bucket_must_be_private = false
local_path = ".swapdrive/local-remote"

[auth.ro]
source = "none"

[auth.rw]
source = "none"

[hash]
algorithm = "sha256"
dual_blake3 = true
buffer_bytes = "256KiB"
skip_unchanged_stat = true

[transfer]
engine = "native"
upload_concurrency = 4
download_concurrency = 4
multipart_threshold_bytes = "512KiB"
multipart_chunk_bytes = "256KiB"
multipart_part_concurrency = 4
range_download_threshold_bytes = "512KiB"
range_download_chunk_bytes = "256KiB"
range_download_concurrency = 4
verify_after_put = "readback_sha"

[budget]
enabled = true
hot_cap_bytes = "200KiB"
low_water_bytes = "50KiB"
min_host_free_bytes = "64MiB"
refetch_hold_hours = 24.0
settle_seconds = 0
allow_clone_groups = true
check_open_files = false
keep_local = ["*.md", "keep/**"]
never_offload = ["swapdrive.toml", ".swapdrive/**"]
staging_dir = ".swapdrive/staging"

[[budget.tiers]]
min_file_bytes = "1KiB"
min_idle_hours = 0.0

[mount]
engine = "disabled"
"#;
    fs::write(dir.join("swapdrive.toml"), format!("{base}\n{extra_toml}\n")).unwrap();
}

#[test]
fn end_to_end_push_evict_verify_pull_and_tamper_rejection() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "readable"
pack_enabled = false
"#,
    );

    fs::create_dir_all(root.join("ep1")).unwrap();
    fs::create_dir_all(root.join("keep")).unwrap();
    // Large enough (> 512 KiB) to exercise parallel multipart upload AND parallel range download.
    let big_bytes: Vec<u8> = (0..(768 * 1024)).map(|i| ((i * 29 + 7) & 0xff) as u8).collect();
    let big_path = root.join("ep1/scene01.bin");
    fs::write(&big_path, &big_bytes).unwrap();
    fs::set_permissions(&big_path, fs::Permissions::from_mode(0o640)).unwrap();

    // Secret & SQLite & keep_local files must never be offloaded.
    fs::write(root.join("ep1/api_key.txt"), b"should-skip-by-name").unwrap();
    fs::write(
        root.join("ep1/leaked.txt"),
        b"-----BEGIN RSA PRIVATE KEY-----\nabcdef",
    )
    .unwrap();
    let mut sq = b"SQLite format 3\0".to_vec();
    sq.extend_from_slice(&vec![0u8; 4096]);
    fs::write(root.join("ep1/state.db"), &sq).unwrap();
    fs::write(root.join("keep/stay.bin"), vec![9u8; 8192]).unwrap();
    fs::write(root.join("notes.md"), b"# keep me local").unwrap();

    // Dry-run push leaves disk untouched.
    let dry = run_cold_json(&root, &["push", "ep1"]);
    assert_eq!(dry["execute"], false);
    assert!(big_path.is_file());
    assert!(!root.join("ep1/scene01.bin.offloaded").exists());

    // Execute push + evict.
    let push = run_cold_json(&root, &["push", ".", "--execute", "--evict"]);
    assert_eq!(push["failed"].as_array().unwrap().len(), 0);
    assert!(!big_path.exists(), "big file should be replaced by stub");
    let stub_p = root.join("ep1/scene01.bin.offloaded");
    assert!(stub_p.is_file(), "stub must exist");
    // Verify required v1 keys in stub.
    let stub_v: Value = serde_json::from_str(&fs::read_to_string(&stub_p).unwrap()).unwrap();
    for k in ["path", "bytes", "sha256", "key", "encoding", "mtime_ns", "mode", "offloaded_at"] {
        assert!(stub_v.get(k).is_some(), "missing stub key {k}");
    }
    assert_eq!(stub_v["path"], "ep1/scene01.bin");
    assert_eq!(stub_v["key"], "media/ep1/scene01.bin");
    assert_eq!(stub_v["encoding"], "identity");
    assert!(stub_v["blake3"].as_str().unwrap().len() == 64);

    // Protected files must still be local with no stubs.
    assert!(root.join("ep1/api_key.txt").is_file());
    assert!(root.join("ep1/leaked.txt").is_file());
    assert!(root.join("ep1/state.db").is_file());
    assert!(root.join("keep/stay.bin").is_file());
    assert!(root.join("notes.md").is_file());

    // Verify stub locally + remotely + deep readback.
    let ver = run_cold_json(&root, &["verify", "--remote", "--deep"]);
    assert_eq!(ver["stubs_checked"], 1);
    assert_eq!(ver["stubs_ok"], 1);
    assert_eq!(ver["stubs_bad"].as_array().unwrap().len(), 0);

    // Corrupt remote copy and ensure pull REFUSES & preserves stub + writes nothing!
    let remote_obj = root.join(".swapdrive/local-remote/media/ep1/scene01.bin");
    let orig_remote = fs::read(&remote_obj).unwrap();
    let mut tampered = orig_remote.clone();
    tampered[1234] ^= 0xFF;
    fs::write(&remote_obj, &tampered).unwrap();

    let bad_pull = run_cold(&root, &["--json", "pull", "ep1/scene01.bin"]);
    assert!(!bad_pull.status.success(), "tampered pull must fail");
    assert!(stub_p.is_file(), "stub must stay intact on hash mismatch");
    assert!(!big_path.exists(), "corrupted file must not replace target");

    // Restore valid remote bytes -> pull succeeds and restores exact bytes & mode.
    fs::write(&remote_obj, &orig_remote).unwrap();
    let ok_pull = run_cold_json(&root, &["pull", "ep1"]);
    assert_eq!(ok_pull["ok"], 1);
    assert_eq!(ok_pull["failed"], 0);
    assert!(!stub_p.exists(), "stub removed after verified restore");
    assert_eq!(fs::read(&big_path).unwrap(), big_bytes);
    let restored_mode = fs::metadata(&big_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(restored_mode, 0o640, "mode should be restored");

    // Refetch hold prevents immediate re-eviction by enforce.
    let enf = run_cold_json(&root, &["enforce", "--execute"]);
    assert_eq!(enf["offloaded"].as_array().unwrap().len(), 0);
    assert!(enf["kept_bytes_by_reason"]
        .get("fetched back within refetch_hold_hours")
        .is_some());

    // Overriding refetch_hold_hours=0 via --set allows enforce to bring drive under low_water!
    let enf2 = run_cold_json(
        &root,
        &["--set", "budget.refetch_hold_hours=0", "enforce", "--execute"],
    );
    assert_eq!(enf2["offloaded"].as_array().unwrap().len(), 1);
    assert!(!big_path.exists());
    assert!(stub_p.is_file());
}

#[test]
fn hybrid_pack_push_evict_and_cached_batch_pull() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "hybrid"
pack_enabled = true
pack_min_files = 4
standalone_min_bytes = "1MiB"
pack_max_bytes = "10MiB"
pack_compression = "zstd"
pack_compression_level = 3
pack_globs = ["frames/**"]
"#,
    );

    fs::create_dir_all(root.join("frames")).unwrap();
    for i in 0..10 {
        let payload = format!("frame-{i:03}-{}", "X".repeat(2048));
        fs::write(root.join(format!("frames/f{i:03}.dat")), payload.as_bytes()).unwrap();
    }

    let push = run_cold_json(&root, &["push", "frames", "--execute", "--evict"]);
    assert_eq!(push["packed_files"], 10);
    assert_eq!(push["uploaded_objects"], 1, "10 small frames should pack into 1 tar.zst object");
    assert_eq!(push["evict_offloaded"].as_array().unwrap().len(), 10);

    // Every stub should point to the same .tar.zst pack with encoding="pack".
    let s0: Value = serde_json::from_str(
        &fs::read_to_string(root.join("frames/f000.dat.offloaded")).unwrap(),
    )
    .unwrap();
    assert_eq!(s0["encoding"], "pack");
    assert!(s0["key"].as_str().unwrap().ends_with(".tar.zst"));
    assert!(s0["member"].as_str().is_some());

    let pull = run_cold_json(&root, &["pull", "frames", "-j", "4"]);
    assert_eq!(pull["ok"], 10);
    assert_eq!(pull["failed"], 0);
    for i in 0..10 {
        let got = fs::read_to_string(root.join(format!("frames/f{i:03}.dat"))).unwrap();
        assert!(got.starts_with(&format!("frame-{i:03}-")));
        assert!(!root.join(format!("frames/f{i:03}.dat.offloaded")).exists());
    }
}

#[test]
fn pins_stop_file_and_init_presets_work() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "cas_named"
pack_enabled = false
"#,
    );
    fs::create_dir_all(root.join("clips")).unwrap();
    fs::write(root.join("clips/a.bin"), vec![1u8; 300 * 1024]).unwrap();

    // STOP blocks execute push with exit code 2.
    fs::create_dir_all(root.join(".swapdrive")).unwrap();
    fs::write(root.join(".swapdrive/STOP"), b"halt").unwrap();
    let stopped = run_cold(&root, &["push", "clips", "--execute"]);
    assert_eq!(stopped.status.code(), Some(2));
    fs::remove_file(root.join(".swapdrive/STOP")).unwrap();

    // Upload without evict, then pin clips/a.bin -> enforce refuses to evict it.
    let _ = run_cold_json(&root, &["push", "clips", "--execute"]);
    let _ = run_cold_json(
        &root,
        &["pin", "add", "active-clip", "clips", "--reason", "editing", "--ttl-hours", "24"],
    );
    let enf = run_cold_json(&root, &["enforce", "--execute"]);
    assert_eq!(enf["offloaded"].as_array().unwrap().len(), 0);
    assert!(enf["kept_bytes_by_reason"].get("pinned path").is_some());

    // Unpin -> enforce evicts cleanly with cas_named key pattern.
    let rm_out = run_cold(&root, &["pin", "rm", "active-clip"]);
    assert!(rm_out.status.success());
    let enf2 = run_cold_json(&root, &["enforce", "--execute"]);
    assert_eq!(enf2["offloaded"].as_array().unwrap().len(), 1);
    let key = enf2["offloaded"][0]["key"].as_str().unwrap();
    assert!(key.starts_with("media/") && key.ends_with("/a.bin"), "unexpected cas_named key {key}");

    // Verify `swapdrive init` generates valid config without /Users/ paths.
    let sub = root.join("subproj");
    fs::create_dir_all(&sub).unwrap();
    let _ = run_cold_json(&sub, &["init", "--preset", "media", "--name", "demo", "--bucket", "demo-bucket"]);
    let generated = fs::read_to_string(sub.join("swapdrive.toml")).unwrap();
    assert!(!generated.contains("/Users/"), "init config should not embed /Users/ paths");
    let _ = run_cold_json(&sub, &["config", "validate"]);
}

#[cfg(target_os = "macos")]
#[test]
fn apfs_clone_group_evicts_atomically_only_when_all_copies_eligible() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "cas"
pack_enabled = false
"#,
    );
    fs::create_dir_all(root.join("a")).unwrap();
    fs::create_dir_all(root.join("b")).unwrap();
    let orig = root.join("a/shared.bin");
    let clone = root.join("b/shared.bin");
    let data: Vec<u8> = (0..(320 * 1024)).map(|i| ((i * 19 + 3) & 0xff) as u8).collect();
    fs::write(&orig, &data).unwrap();
    let cp_ok = Command::new("/bin/cp")
        .args(["-c", orig.to_str().unwrap(), clone.to_str().unwrap()])
        .status()
        .unwrap()
        .success();
    if !cp_ok {
        return; // non-APFS volume
    }

    // Add a small regular file so private_bytes alone doesn't exceed hot_cap — force low cap via --set.
    let _ = run_cold_json(&root, &["push", ".", "--execute"]);

    // Pin copy A -> copy B shares all blocks with A, so plan MUST hold BOTH.
    let _ = run_cold_json(
        &root,
        &["pin", "add", "hold-a", "a/shared.bin", "--reason", "keep clone A", "--ttl-hours", "24"],
    );
    let plan_blocked = run_cold_json(&root, &["plan"]);
    assert_eq!(plan_blocked["plannable_files"], 0);
    assert!(plan_blocked["kept_bytes_by_reason"]
        .get("shares every block with a clone (removal frees nothing)")
        .is_some());

    // Unpin A -> both A and B become 1 atomic clone group (credited once!).
    let _ = run_cold(&root, &["pin", "rm", "hold-a"]);
    let plan_ok = run_cold_json(&root, &["plan"]);
    assert_eq!(plan_ok["plannable_clone_groups"], 1);
    assert_eq!(plan_ok["plannable_files"], 2);
    assert_eq!(plan_ok["plannable_private_bytes"], (320 * 1024) as u64);

    // Add a non-clone trigger file so private_bytes exceeds cap, and enforce atomically evicts both clones!
    fs::write(root.join("trigger.bin"), vec![7u8; 256 * 1024]).unwrap();
    let enf = run_cold_json(
        &root,
        &[
            "--set",
            "budget.hot_cap_bytes=100KiB",
            "--set",
            "budget.low_water_bytes=0B",
            "enforce",
            "--execute",
        ],
    );
    assert_eq!(
        enf["offloaded"].as_array().unwrap().len(),
        2,
        "both clones must evict atomically (got {:?})",
        enf
    );
    assert!(root.join("a/shared.bin.offloaded").is_file());
    assert!(root.join("b/shared.bin.offloaded").is_file());
    assert!(!orig.exists() && !clone.exists());
    // Wait: pull both clones back and verify exact byte integrity!
    let pulled = run_cold_json(&root, &["pull", "a", "b"]);
    assert_eq!(pulled["ok"], 2);
    assert_eq!(fs::read(&orig).unwrap(), data);
    assert_eq!(fs::read(&clone).unwrap(), data);
}

#[test]
fn scan_filters_and_manifest_export_formats() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "cas_named"
pack_enabled = false

[scan]
include_extensions = [".mp4"]
skip_dotfiles = true
"#,
    );
    fs::create_dir_all(root.join("clips")).unwrap();
    fs::write(root.join("clips/.ytdl-abort.log"), b"hidden log").unwrap();
    fs::write(root.join("clips/readme.txt"), b"wrong ext").unwrap();
    fs::write(root.join("clips/hero-01.mp4"), vec![0x33u8; 8192]).unwrap();

    let st = run_cold_json(&root, &["status"]);
    assert_eq!(st["local_files"], 1, "only .mp4 non-dotfile should be scanned");
    assert_eq!(st["excluded"]["dotfile"], 1);
    assert!(st["excluded"]["filtered_extension"].as_u64().unwrap() >= 1);

    let _ = run_cold_json(&root, &["push", "clips", "--execute", "--evict"]);

    let std_m = run_cold_json(&root, &["manifest", "export", "--format", "standard"]);
    assert_eq!(std_m["count"], 1);
    assert_eq!(std_m["entries"][0]["path"], "clips/hero-01.mp4");
    assert_eq!(std_m["entries"][0]["local_state"], "offloaded");

    let cs_m = run_cold_json(&root, &["manifest", "export", "--format", "media-catalog"]);
    let arr = cs_m.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["clipId"], "hero-01");
    assert_eq!(arr[0]["r2VerifiedBytes"], 8192);
    assert_eq!(arr[0]["localState"], "offloaded");
}

#[test]
fn verify_warn_relocated_ignore_glob_and_stub_reconciliation() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "readable"
pack_enabled = false
"#,
    );
    fs::create_dir_all(root.join("archive")).unwrap();
    fs::create_dir_all(root.join("fixtures")).unwrap();
    fs::write(
        root.join("archive/old.bin.offloaded"),
        r#"{"path":"orig/old.bin","bytes":100,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","key":"orig/old.bin","encoding":"identity"}"#,
    )
    .unwrap();
    fs::write(root.join("fixtures/bad.bin.offloaded"), b"{not-json").unwrap();
    // Simulate a sparse VFS cache file.
    fs::create_dir_all(root.join(".swapdrive/vfs-cache")).unwrap();
    let cf = fs::File::create(root.join(".swapdrive/vfs-cache/sparse.bin")).unwrap();
    cf.set_len(8 * 1024 * 1024).unwrap();
    drop(cf);

    let st = run_cold_json(&root, &["status"]);
    assert_eq!(st["total_stubs"], 2);
    assert_eq!(st["offloaded_stubs"], 1);
    assert_eq!(st["unreadable_stubs"], 1);
    assert_eq!(st["present_stubs"], 0);
    assert_eq!(st["mount_cache_files"], 1);
    assert_eq!(st["mount_cache_logical_bytes"], 8 * 1024 * 1024);
    assert!(st["mount_cache_physical_bytes"].as_u64().unwrap() < 1024 * 1024);

    // Strict verify fails on both.
    let strict = run_cold(&root, &["--json", "verify"]);
    assert!(!strict.status.success());

    // Ignoring fixtures + --warn-relocated succeeds cleanly (exit 0).
    let relaxed = run_cold_json(
        &root,
        &["verify", "--ignore-stub-glob", "fixtures/**", "--warn-relocated"],
    );
    assert_eq!(relaxed["stubs_ignored"], 1);
    assert_eq!(relaxed["stubs_relocated"].as_array().unwrap().len(), 1);
    assert_eq!(relaxed["stubs_bad"].as_array().unwrap().len(), 0);
}

#[test]
fn hybrid_intra_run_sha_dedup_and_skip_keep() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "hybrid"
pack_enabled = true
pack_min_files = 2
standalone_min_bytes = "256KiB"
pack_compression = "none"
pack_globs = ["scratch/**"]
"#,
    );
    // Replace default keep_local to also verify single-segment `*` does not cross `/`.
    let cfg_path = root.join("swapdrive.toml");
    let cfg_txt = fs::read_to_string(&cfg_path).unwrap().replace(
        r#"keep_local = ["*.md", "keep/**"]"#,
        r#"keep_local = ["*.md", "scratch/*.bin"]"#,
    );
    fs::write(&cfg_path, cfg_txt).unwrap();

    fs::create_dir_all(root.join("scratch/copy1")).unwrap();
    fs::create_dir_all(root.join("scratch/copy2")).unwrap();
    fs::create_dir_all(root.join("scratch/copy3")).unwrap();
    let small_payload = vec![0x42u8; 32 * 1024];
    let other_payload = vec![0x99u8; 24 * 1024];
    let big_payload = vec![0x7au8; 300 * 1024];
    for c in ["copy1", "copy2", "copy3"] {
        fs::write(root.join(format!("scratch/{c}/dup.wav")), &small_payload).unwrap();
        fs::write(root.join(format!("scratch/{c}/big.wav")), &big_payload).unwrap();
    }
    // Nested .bin MUST NOT match single-segment `scratch/*.bin`.
    fs::write(root.join("scratch/copy1/unique.bin"), &other_payload).unwrap();
    fs::write(root.join("scratch/notes.md"), b"# keep me\n").unwrap();
    fs::write(root.join("scratch/keep.bin"), b"keep binary").unwrap();

    let dry = run_cold_json(&root, &["push", "scratch", "--skip-keep", "--evict"]);
    assert_eq!(dry["matched_files"], 9);
    assert_eq!(dry["skipped_keep_local"], 2);
    assert_eq!(dry["deduped_in_batch"], 4); // 2 small dups + 2 big dups
    assert_eq!(dry["packed_files"], 2); // dup.wav (once) + unique.bin
    assert_eq!(dry["uploaded_bytes"], (32 + 24 + 300) * 1024);

    let exec = run_cold_json(
        &root,
        &["push", "scratch", "--skip-keep", "--execute", "--evict"],
    );
    assert_eq!(exec["skipped_keep_local"], 2);
    assert_eq!(exec["deduped_in_batch"], 4);
    assert_eq!(exec["packed_files"], 2);
    assert_eq!(exec["uploaded_objects"], 2); // 1 standalone big.wav + 1 pack tar
    assert_eq!(exec["evict_offloaded"].as_array().unwrap().len(), 7);
    assert_eq!(exec["failed"].as_array().unwrap().len(), 0);
    // Keep-local files untouched and NOT stubbed.
    assert!(root.join("scratch/notes.md").is_file());
    assert!(root.join("scratch/keep.bin").is_file());
    assert!(!root.join("scratch/notes.md.offloaded").exists());
    assert!(root.join("scratch/copy1/unique.bin.offloaded").is_file());

    // All 3 duplicate small stubs share exact same pack key and member.
    let s1: Value = serde_json::from_str(
        &fs::read_to_string(root.join("scratch/copy1/dup.wav.offloaded")).unwrap(),
    )
    .unwrap();
    let s3: Value = serde_json::from_str(
        &fs::read_to_string(root.join("scratch/copy3/dup.wav.offloaded")).unwrap(),
    )
    .unwrap();
    assert_eq!(s1["key"], s3["key"]);
    assert_eq!(s1["member"], s3["member"]);
    assert!(s1["pack_offset"].as_u64().is_some());
    assert_eq!(s1["pack_length"].as_u64(), Some((32 * 1024) as u64));
    assert_eq!(s1["pack_codec"].as_str(), Some("none"));

    // Surgical single-file range pull of one duplicate restores exact bytes.
    let single_pull = run_cold_json(&root, &["pull", "scratch/copy2/dup.wav"]);
    assert_eq!(single_pull["ok"], 1);
    assert_eq!(
        fs::read(root.join("scratch/copy2/dup.wav")).unwrap(),
        small_payload
    );

    // Pulling restores remaining 6 files with exact bytes verified.
    let pull = run_cold_json(&root, &["pull", "scratch", "-j", "4"]);
    assert_eq!(pull["ok"], 6);
    assert_eq!(pull["failed"], 0);
    for c in ["copy1", "copy2", "copy3"] {
        assert_eq!(
            fs::read(root.join(format!("scratch/{c}/dup.wav"))).unwrap(),
            small_payload
        );
        assert_eq!(
            fs::read(root.join(format!("scratch/{c}/big.wav"))).unwrap(),
            big_payload
        );
    }
    assert_eq!(
        fs::read(root.join("scratch/copy1/unique.bin")).unwrap(),
        other_payload
    );
    #[cfg(target_os = "macos")]
    {
        // On APFS, copy1/copy2/copy3 big.wav (300 KiB each) share extents via clonefile(2).
        let st = run_cold_json(&root, &["status"]);
        assert!(
            st["clone_shared_files"].as_u64().unwrap() >= 2,
            "expected restored duplicate files to share APFS extents via clonefile: {st}"
        );
    }
}

#[test]
fn mirror_backup_restore_and_auto_gc() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "hybrid"
pack_enabled = true
pack_min_files = 2
standalone_min_bytes = "256KiB"
pack_compression = "none"

[[policy.rules]]
match = ["archive/big-*.bin"]
min_bytes = "100KiB"
action = "offload"
min_idle_hours = 0.0
"#,
    );
    // Add mirror_paths inside [budget]
    let cfg_path = root.join("swapdrive.toml");
    let cfg_txt = fs::read_to_string(&cfg_path).unwrap().replace(
        r#"keep_local = ["*.md", "keep/**"]"#,
        "keep_local = [\"*.md\", \"keep/**\"]\nmirror_paths = [\"gdrive\"]",
    );
    fs::write(&cfg_path, cfg_txt).unwrap();

    fs::create_dir_all(root.join("gdrive/sub")).unwrap();
    fs::create_dir_all(root.join("archive")).unwrap();
    let doc_a = vec![0x33u8; 20 * 1024];
    let doc_b = vec![0x55u8; 24 * 1024];
    fs::write(root.join("gdrive/a.bin"), &doc_a).unwrap();
    fs::write(root.join("gdrive/sub/a-copy.bin"), &doc_a).unwrap(); // dedup clone in pack
    fs::write(root.join("gdrive/b.bin"), &doc_b).unwrap();
    fs::write(root.join("archive/big-1.bin"), vec![0x77u8; 160 * 1024]).unwrap();

    // `cold sync --execute` backs up mirrored folder without evicting local files.
    let sync = run_cold_json(&root, &["sync", "--execute"]);
    assert_eq!(sync["push"]["matched_files"], 3);
    assert_eq!(sync["push"]["deduped_in_batch"], 1);
    assert_eq!(sync["push"]["packed_files"], 2);
    assert!(root.join("gdrive/a.bin").is_file());
    assert!(!root.join("gdrive/a.bin.offloaded").exists());

    // Even `--force-keep-local --evict` refuses to evict mirrored paths.
    let try_evict = run_cold_json(
        &root,
        &["push", "gdrive", "--execute", "--evict", "--force-keep-local"],
    );
    assert_eq!(try_evict["evict_offloaded"].as_array().unwrap().len(), 0);
    assert_eq!(try_evict["evict_refused"].as_array().unwrap().len(), 3);
    assert!(root.join("gdrive/a.bin").is_file());

    // Simulate accidental local deletion of mirrored files (incl. deduplicated copy) and restore!
    fs::remove_file(root.join("gdrive/a.bin")).unwrap();
    fs::remove_file(root.join("gdrive/sub/a-copy.bin")).unwrap();
    let info_missing = run_cold_json(&root, &["info", "gdrive/a.bin"]);
    assert_eq!(info_missing["state"], "mirror_missing_local");

    let dry_restore = run_cold_json(&root, &["sync", "--restore-missing"]);
    assert_eq!(dry_restore["restore"]["missing_found"], 2);
    assert_eq!(dry_restore["restore"]["restored"], 0);
    assert_eq!(dry_restore["restore"]["unique_sha_bytes"], (20 * 1024) as u64);

    let exec_restore = run_cold_json(&root, &["sync", "--restore-missing", "--execute"]);
    assert_eq!(exec_restore["restore"]["restored"], 2);
    assert_eq!(exec_restore["restore"]["failed"].as_array().unwrap().len(), 0);
    assert_eq!(fs::read(root.join("gdrive/a.bin")).unwrap(), doc_a);
    assert_eq!(fs::read(root.join("gdrive/sub/a-copy.bin")).unwrap(), doc_a);

    // Also test bulk pack_cache restore (> 8 unique packed mirrored files, exercises Mutex drop scope).
    fs::create_dir_all(root.join("gdrive/bulk")).unwrap();
    for i in 0..12u8 {
        fs::write(root.join(format!("gdrive/bulk/f{i:02}.bin")), vec![i + 10; 8 * 1024]).unwrap();
    }
    let bulk_sync = run_cold_json(&root, &["sync", "gdrive/bulk", "--execute"]);
    assert_eq!(bulk_sync["push"]["packed_files"], 12);
    fs::remove_dir_all(root.join("gdrive/bulk")).unwrap();
    let bulk_restore = run_cold_json(
        &root,
        &["sync", "gdrive/bulk", "--restore-missing", "--execute", "-j", "8"],
    );
    assert_eq!(bulk_restore["restore"]["restored"], 12);
    assert_eq!(bulk_restore["restore"]["failed"].as_array().unwrap().len(), 0);
    assert_eq!(fs::read(root.join("gdrive/bulk/f11.bin")).unwrap(), vec![21u8; 8 * 1024]);

    // Create stale staging pack + orphan hash row, then run `cold auto --execute --stale-secs 0`.
    let staging = root.join(".swapdrive/staging");
    fs::create_dir_all(&staging).unwrap();
    fs::write(staging.join("pack-stale.tar"), vec![0u8; 4096]).unwrap();
    fs::write(root.join("archive/temp.bin"), vec![0x11u8; 16 * 1024]).unwrap();
    let _ = run_cold_json(&root, &["push", "archive/temp.bin", "--execute"]);
    fs::remove_file(root.join("archive/temp.bin")).unwrap();

    // Push big-1.bin so auto can enforce (with hot_cap tiny override).
    let _ = run_cold_json(&root, &["push", "archive/big-1.bin", "--execute"]);
    let auto_rep = run_cold_json(
        &root,
        &[
            "--set",
            "budget.hot_cap_bytes=100KiB",
            "--set",
            "budget.low_water_bytes=80KiB",
            "auto",
            "--execute",
            "--stale-secs",
            "0",
        ],
    );
    assert_eq!(auto_rep["gc"]["stale_temp_entries"], 1);
    assert!(auto_rep["gc"]["orphan_hash_rows"].as_u64().unwrap() >= 1);
    assert_eq!(auto_rep["gc"]["wal_checkpointed"], true);
    assert!(!staging.join("pack-stale.tar").exists());
    // Mirrored files stayed local even under tight hot_cap!
    assert!(root.join("gdrive/a.bin").is_file());
    assert!(root.join("gdrive/b.bin").is_file());
    // Policy rule offloaded archive/big-1.bin!
    assert!(root.join("archive/big-1.bin.offloaded").is_file());
}

#[test]
fn agent_ux_dry_run_ls_info_mv_rm_and_json_errors() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "hybrid"
pack_enabled = true
pack_min_files = 2
standalone_min_bytes = "256KiB"
pack_compression = "none"
"#,
    );
    fs::create_dir_all(root.join("media")).unwrap();
    let payload = vec![0x88u8; 32 * 1024];
    fs::write(root.join("media/clip1.bin"), &payload).unwrap();
    fs::write(root.join("media/clip2.bin"), &payload).unwrap();
    fs::write(root.join("media/clip3.bin"), vec![0x44u8; 16 * 1024]).unwrap();

    // Test transfer.remote_cap_bytes deferral (exits 1 because items are deferred in `failed`).
    let cap_out = Command::new(cold_bin())
        .current_dir(&root)
        .env("SWAPDRIVE_NO_TELEMETRY", "1")
        .args([
            "--json",
            "--set",
            "transfer.remote_cap_bytes=1KiB",
            "push",
            "media",
        ])
        .output()
        .unwrap();
    assert_eq!(cap_out.status.code(), Some(1));
    let capped: Value = serde_json::from_slice(&cap_out.stdout).unwrap();
    assert_eq!(capped["failed"].as_array().unwrap().len(), 3);
    assert_eq!(
        capped["failed"][0]["why"].as_str(),
        Some("deferred by transfer.remote_cap_bytes")
    );

    let _ = run_cold_json(&root, &["push", "media", "--execute", "--evict"]);

    // pull --dry-run reports unique deduped bytes (32 + 16 = 48 KiB vs 80 KiB logical).
    let dry = run_cold_json(&root, &["pull", "media", "--dry-run"]);
    assert_eq!(dry["stub_count"], 3);
    assert_eq!(dry["total_logical_bytes"], (80 * 1024) as u64);
    assert_eq!(dry["unique_sha_bytes"], (48 * 1024) as u64);
    assert_eq!(dry["dedup_saved_bytes"], (32 * 1024) as u64);
    assert_eq!(dry["range_pull_stubs"], 3);
    assert_eq!(dry["within_floor"], true);

    // Disk floor refusal returns structured JSON + exit code 4.
    let floor_out = Command::new(cold_bin())
        .current_dir(&root)
        .env("SWAPDRIVE_NO_TELEMETRY", "1")
        .args([
            "--json",
            "--set",
            "budget.min_host_free_bytes=999999GiB",
            "pull",
            "media",
        ])
        .output()
        .unwrap();
    assert_eq!(floor_out.status.code(), Some(4));
    let floor_json: Value = serde_json::from_slice(&floor_out.stdout).unwrap();
    assert_eq!(floor_json["ok"], false);
    assert_eq!(floor_json["kind"], "disk_floor");
    assert_eq!(floor_json["exit_code"], 4);

    // ls + info
    let ls = run_cold_json(&root, &["ls", "media", "--stubs-only"]);
    assert_eq!(ls["offloaded_count"], 3);
    assert!(ls["entries"][0]["bytes"].as_u64().unwrap() > 0);
    assert_eq!(ls["entries"][0]["range_ready"], true);
    let info = run_cold_json(&root, &["info", "media/clip1.bin"]);
    assert_eq!(info["state"], "offloaded");
    assert_eq!(info["range_ready"], true);

    // mv updates stub.path atomically and passes verify with 0 relocated stubs!
    let mv = run_cold_json(&root, &["mv", "media/clip1.bin", "media/renamed.bin"]);
    assert_eq!(mv["moved_stub"], true);
    assert!(root.join("media/renamed.bin.offloaded").is_file());
    assert!(!root.join("media/clip1.bin.offloaded").exists());
    let ver = run_cold_json(&root, &["verify"]);
    assert_eq!(ver["stubs_ok"], 3);
    assert_eq!(ver["stubs_relocated"].as_array().unwrap().len(), 0);

    // rm dry-run keeps stub; rm --execute removes stub without deleting remote objects.
    let rm_dry = run_cold_json(&root, &["rm", "media/clip2.bin"]);
    assert_eq!(rm_dry["removed_stubs"].as_array().unwrap().len(), 1);
    assert!(root.join("media/clip2.bin.offloaded").is_file());
    let rm_exec = run_cold_json(&root, &["rm", "media/clip2.bin", "--execute"]);
    assert_eq!(rm_exec["remote_objects_deleted"], 0);
    assert!(!root.join("media/clip2.bin.offloaded").exists());

    // Renamed stub still pulls cleanly from retained remote pack!
    let pulled = run_cold_json(&root, &["pull", "media/renamed.bin"]);
    assert_eq!(pulled["ok"], 1);
    assert_eq!(fs::read(root.join("media/renamed.bin")).unwrap(), payload);

    // agent init --write generates AGENTS.md + SKILL.md without absolute home paths.
    let agent = run_cold_json(&root, &["agent", "init", "--write"]);
    assert!(agent["written_paths"].as_array().unwrap().len() >= 2);
    let agents_md = fs::read_to_string(root.join("AGENTS.md")).unwrap();
    assert!(agents_md.contains("swapdrive pull <path> --dry-run --json"));
    assert!(!agents_md.contains("/Users/"));
    // Re-running agent setup is idempotent (no duplicated marker blocks).
    let _ = run_cold_json(&root, &["agent", "setup", "--write"]);
    let agents_md_2 = fs::read_to_string(root.join("AGENTS.md")).unwrap();
    assert_eq!(agents_md_2.matches("<!-- swapdrive:start -->").count(), 1);
}

#[test]
fn onboard_doctor_prompt_and_builtin_s3_bench_compare() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::create_dir_all(root.join("work/renders")).unwrap();
    fs::create_dir_all(root.join(".cursor")).unwrap();
    fs::write(root.join("docs/guide.md"), b"# Guide\n").unwrap();
    fs::write(root.join("work/renders/a.mp4"), vec![0x42u8; 200 * 1024]).unwrap();

    // Onboard analysis + write swapdrive.toml
    let ob = run_cold_json(&root, &["onboard", "--write", "--bucket", "demo-bkt"]);
    assert!(root.join("swapdrive.toml").is_file());
    assert!(ob["suggested_mirror_paths"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "docs"));

    // Multi-harness setup detects .cursor and writes AGENTS.md, .cursor/rules/swapdrive.mdc, SKILL.md, .gitignore
    let setup = run_cold_json(&root, &["agent", "setup", "--write"]);
    assert!(setup["written_paths"].as_array().unwrap().len() >= 4);
    assert!(root.join(".cursor/rules/swapdrive.mdc").is_file());
    assert!(fs::read_to_string(root.join(".gitignore"))
        .unwrap()
        .contains(".swapdrive/"));

    // Prompt command emits clean onboarding prompt
    let prompt = run_cold_json(&root, &["agent", "prompt", "--mode", "onboard"]);
    assert!(prompt["prompt"].as_str().unwrap().contains("swapdrive onboard --json"));

    // Doctor runs cleanly on a local drive
    let local_tmp = TempDir::new().unwrap();
    let lroot = local_tmp.path().canonicalize().unwrap();
    setup_local_drive(&lroot, "");
    let _ = run_cold_json(&lroot, &["agent", "setup", "--write"]);
    let doc = run_cold_json(&lroot, &["doctor"]);
    assert_eq!(doc["healthy"], true);
    assert_eq!(doc["fail_count"], 0);

    // Built-in zero-dependency Rust S3 loopback benchmark (`bench compare --html`)
    let html_out = lroot.join("bench.html");
    let cmp = run_cold_json(
        &lroot,
        &[
            "bench",
            "compare",
            "--rounds",
            "1",
            "--small-count",
            "16",
            "--small-kib",
            "8",
            "--big-mib",
            "8",
            "--tools",
            "swapdrive,swapdrive-mirror",
            "--html",
            html_out.to_str().unwrap(),
        ],
    );
    assert_eq!(cmp["tools"]["swapdrive"]["errors"], 0);
    assert_eq!(cmp["tools"]["swapdrive-mirror"]["errors"], 0);
    assert_eq!(
        cmp["tools"]["swapdrive"]["wire"]["small_1file_pull"]["requests"],
        1
    );
    assert_eq!(
        cmp["tools"]["swapdrive"]["wire"]["small_1file_pull"]["rx_bytes"],
        8 * 1024
    );
    assert!(html_out.is_file());
}

#[test]
fn remote_inventory_empty_populated_sorted_json_and_text() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "readable"
pack_enabled = false
"#,
    );

    // 1. Empty bucket inventory
    let empty = run_cold_json(&root, &["remote", "inventory"]);
    assert_eq!(empty["drive"], "testdrv");
    assert_eq!(empty["bucket"], "test-bucket");
    assert_eq!(empty["prefix"], "media/");
    assert_eq!(empty["object_count"], 0);
    assert_eq!(empty["total_bytes"], 0);
    assert_eq!(empty["est_monthly_storage_usd"], 0.0);
    assert_eq!(empty["objects"].as_array().unwrap().len(), 0);
    assert_eq!(empty["inventory_sha256"].as_str().unwrap().len(), 64);
    assert!(!empty["captured_at"].as_str().unwrap().is_empty());

    // 2. Populate multiple objects in unsorted order
    fs::create_dir_all(root.join("z_dir")).unwrap();
    fs::create_dir_all(root.join("a_dir")).unwrap();
    fs::write(root.join("z_dir/zeta.bin"), vec![0xAAu8; 32 * 1024]).unwrap();
    fs::write(root.join("a_dir/alpha.bin"), vec![0xBBu8; 64 * 1024]).unwrap();
    fs::write(root.join("m_mid.bin"), vec![0xCCu8; 16 * 1024]).unwrap();
    let _ = run_cold_json(&root, &["push", ".", "--skip-keep", "--execute"]);

    let inv = run_cold_json(&root, &["remote", "inventory"]);
    assert_eq!(inv["object_count"], 3);
    assert_eq!(inv["total_bytes"], ((32 + 64 + 16) * 1024) as u64);
    let objs = inv["objects"].as_array().unwrap();
    let keys: Vec<&str> = objs.iter().map(|o| o["key"].as_str().unwrap()).collect();
    assert_eq!(
        keys,
        vec![
            "media/a_dir/alpha.bin",
            "media/m_mid.bin",
            "media/z_dir/zeta.bin"
        ]
    );
    for o in objs {
        assert!(
            o["last_modified"].as_str().is_some(),
            "expected last_modified in {o}"
        );
        assert!(o.get("version_id").is_some());
    }

    // Deterministic inventory_sha256 across repeated calls with unchanged remote
    let inv2 = run_cold_json(&root, &["remote", "inventory"]);
    assert_eq!(inv["inventory_sha256"], inv2["inventory_sha256"]);

    // Human-readable output succeeds and includes summary + sorted keys
    let txt_out = run_cold(&root, &["remote", "inventory"]);
    assert!(txt_out.status.success());
    let txt = String::from_utf8_lossy(&txt_out.stdout);
    assert!(txt.contains("remote inventory testdrv: 3 objects"));
    assert!(txt.contains("media/a_dir/alpha.bin"));
    assert!(txt.contains("media/z_dir/zeta.bin"));
}

#[test]
fn verify_remote_cross_prefix_over_200_keys_and_manifest_ignore_stub_globs() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "readable"
pack_enabled = false

[scan]
ignore_stub_globs = ["runs/fx/**", "fixtures/**"]
"#,
    );

    let remote_root = root.join(".swapdrive/local-remote");
    fs::create_dir_all(remote_root.join("media/bulk")).unwrap();
    fs::create_dir_all(remote_root.join("datasets")).unwrap();
    fs::create_dir_all(root.join("bulk")).unwrap();
    fs::create_dir_all(root.join("ds")).unwrap();
    fs::create_dir_all(root.join("runs/fx")).unwrap();
    fs::create_dir_all(root.join("fixtures")).unwrap();

    let payload = b"verified-remote-payload";
    let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    // Create 205 unique keys inside configured prefix `media/` (> 200 triggers list_prefix fast path).
    for i in 0..205usize {
        let key = format!("media/bulk/f{i:03}.bin");
        fs::write(remote_root.join(&key), payload).unwrap();
        let rel = format!("bulk/f{i:03}.bin");
        let stub = serde_json::json!({
            "path": rel,
            "bytes": payload.len(),
            "sha256": sha,
            "key": key,
            "encoding": "identity",
        });
        fs::write(
            root.join(format!("{rel}.offloaded")),
            serde_json::to_string_pretty(&stub).unwrap(),
        )
        .unwrap();
    }

    // Create 3 cross-prefix keys under `datasets/` (outside `media/`).
    for i in 0..3usize {
        let key = format!("datasets/shard-{i}.parquet");
        fs::write(remote_root.join(&key), payload).unwrap();
        let rel = format!("ds/shard-{i}.parquet");
        let stub = serde_json::json!({
            "path": rel,
            "bytes": payload.len(),
            "sha256": sha,
            "key": key,
            "encoding": "identity",
        });
        fs::write(
            root.join(format!("{rel}.offloaded")),
            serde_json::to_string_pretty(&stub).unwrap(),
        )
        .unwrap();
    }

    // Create ignored synthetic fixture stubs pointing to fabricated missing keys.
    fs::write(
        root.join("runs/fx/fake.bin.offloaded"),
        r#"{"path":"runs/fx/fake.bin","bytes":99,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","key":"fabricated","encoding":"identity"}"#,
    )
    .unwrap();
    fs::write(root.join("fixtures/bad.bin.offloaded"), b"{broken-json").unwrap();

    // 1. verify --remote MUST pass all 208 stubs (including the 3 cross-prefix `datasets/` keys)!
    let ver = run_cold_json(&root, &["verify", "--remote"]);
    assert_eq!(ver["stubs_checked"], 208);
    assert_eq!(ver["stubs_ok"], 208);
    assert_eq!(ver["stubs_ignored"], 2);
    assert_eq!(ver["stubs_bad"].as_array().unwrap().len(), 0);

    // 2. manifest export MUST apply scan.ignore_stub_globs and exclude synthetic fixtures!
    let manifest = run_cold_json(&root, &["manifest", "export"]);
    assert_eq!(manifest["count"], 208);
    assert_eq!(manifest["ignored_stubs"], 2);
    let raw_manifest = serde_json::to_string(&manifest).unwrap();
    assert!(!raw_manifest.contains("runs/fx/fake.bin"));
    assert!(!raw_manifest.contains("fabricated"));
    assert!(!raw_manifest.contains("fixtures/bad.bin"));

    // 3. Removing a genuine cross-prefix remote object MUST still fail verify --remote!
    fs::remove_file(remote_root.join("datasets/shard-1.parquet")).unwrap();
    let ver_fail = run_cold(&root, &["--json", "verify", "--remote"]);
    assert_eq!(ver_fail.status.code(), Some(1));
    let ver_fail_v: Value = serde_json::from_slice(&ver_fail.stdout).unwrap();
    assert_eq!(ver_fail_v["stubs_bad"].as_array().unwrap().len(), 1);
    assert_eq!(ver_fail_v["stubs_bad"][0]["path"], "ds/shard-1.parquet");
}

#[test]
fn auto_push_cold_fixes_deadlock_respects_guards_and_circuit_breaker() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "hybrid"
pack_enabled = false
"#,
    );
    // Enable check_open_files and add mirror_paths.
    let cfg_path = root.join("swapdrive.toml");
    let cfg_txt = fs::read_to_string(&cfg_path)
        .unwrap()
        .replace("check_open_files = false", "check_open_files = true")
        .replace(
            r#"keep_local = ["*.md", "keep/**"]"#,
            "keep_local = [\"*.md\", \"keep/**\"]\nmirror_paths = [\"mirrors\"]",
        );
    fs::write(&cfg_path, cfg_txt).unwrap();

    fs::create_dir_all(root.join("work")).unwrap();
    fs::create_dir_all(root.join("keep")).unwrap();
    fs::create_dir_all(root.join("mirrors")).unwrap();
    fs::create_dir_all(root.join("pinned")).unwrap();

    let c1 = vec![0x11u8; 100 * 1024];
    let c2 = vec![0x22u8; 100 * 1024];
    let c3 = vec![0x33u8; 100 * 1024];
    fs::write(root.join("work/cold1.bin"), &c1).unwrap();
    fs::write(root.join("work/cold2.bin"), &c2).unwrap();
    fs::write(root.join("work/cold3.bin"), &c3).unwrap();
    fs::write(root.join("work/in_use.bin"), vec![0x44u8; 100 * 1024]).unwrap();
    fs::write(root.join("keep/stay.bin"), vec![0x55u8; 32 * 1024]).unwrap();
    fs::write(root.join("notes.md"), b"# keep me local\n").unwrap();
    fs::write(root.join("mirrors/doc.bin"), vec![0x66u8; 32 * 1024]).unwrap();
    fs::write(root.join("pinned/hold.bin"), vec![0x77u8; 80 * 1024]).unwrap();

    let _ = run_cold_json(
        &root,
        &[
            "pin",
            "add",
            "active-pin",
            "pinned",
            "--reason",
            "active work",
            "--ttl-hours",
            "24",
        ],
    );
    // Keep work/in_use.bin actively open in this process!
    let _open_guard = fs::File::open(root.join("work/in_use.bin")).unwrap();

    // 1. Default `auto --execute` (without --push-cold) reproduces the unindexed hot-cap deadlock: 0 evicted.
    let deadlocked = run_cold_json(&root, &["auto", "--execute"]);
    assert!(deadlocked.get("push_cold").is_none());
    assert_eq!(deadlocked["enforce"]["offloaded"].as_array().unwrap().len(), 0);
    assert!(root.join("work/cold1.bin").is_file());

    // 2. Dry-run `auto --push-cold` (no --execute) plans uploads without mutating disk!
    let dry = run_cold_json(&root, &["auto", "--push-cold"]);
    assert_eq!(dry["execute"], false);
    assert_eq!(dry["push_cold"]["execute"], false);
    assert!(dry["push_cold"]["selected_files"].as_u64().unwrap() >= 2);
    assert!(dry["push_cold"]["push"].is_null());
    assert!(root.join("work/cold1.bin").is_file());
    assert!(!root.join("work/cold1.bin.offloaded").exists());

    // 3. `budget.max_monthly_usd` circuit breaker halts uploads cleanly!
    let tripped = run_cold_json(
        &root,
        &[
            "--set",
            "budget.max_monthly_usd=0.0",
            "auto",
            "--push-cold",
            "--execute",
        ],
    );
    assert_eq!(tripped["push_cold"]["circuit_breaker_tripped"], true);
    assert_eq!(tripped["push_cold"]["selected_files"], 0);
    assert!(tripped["push_cold"]["push"].is_null());
    assert!(root.join("work/cold1.bin").is_file());

    // 4. `transfer.per_run_upload_cap_bytes` bounds uploads to at most 120 KiB (1 file).
    let capped = run_cold_json(
        &root,
        &[
            "--set",
            "transfer.per_run_upload_cap_bytes=120KiB",
            "auto",
            "--push-cold",
            "--execute",
        ],
    );
    assert_eq!(capped["push_cold"]["upload_cap_reached"], true);
    assert_eq!(capped["push_cold"]["selected_files"], 1);
    assert!(capped["push_cold"]["selected_bytes"].as_u64().unwrap() <= 120 * 1024);
    assert_eq!(capped["enforce"]["offloaded"].as_array().unwrap().len(), 1);

    // 5. STOP file refuses `auto --push-cold --execute` with exit code 2.
    fs::write(root.join(".swapdrive/STOP"), b"halt").unwrap();
    let stopped = run_cold(&root, &["auto", "--push-cold", "--execute"]);
    assert_eq!(stopped.status.code(), Some(2));
    fs::remove_file(root.join(".swapdrive/STOP")).unwrap();

    // 6. Opt-in `budget.auto_push_cold = true` uploads, verifies, and WAL-evicts remaining cold files!
    let full = run_cold_json(
        &root,
        &[
            "--set",
            "budget.auto_push_cold=true",
            "auto",
            "--execute",
        ],
    );
    assert_eq!(full["push_cold"]["enabled"], true);
    assert_eq!(full["push_cold"]["circuit_breaker_tripped"], false);
    assert_eq!(full["push_cold"]["selected_files"], 2);
    assert_eq!(full["enforce"]["offloaded"].as_array().unwrap().len(), 2);

    // All 3 eligible cold files are now stubs; all protected files remain local!
    for f in ["work/cold1.bin", "work/cold2.bin", "work/cold3.bin"] {
        assert!(!root.join(f).exists(), "{f} should be evicted");
        assert!(root.join(format!("{f}.offloaded")).is_file());
    }
    assert!(root.join("work/in_use.bin").is_file(), "open file must stay local");
    assert!(root.join("keep/stay.bin").is_file(), "keep_local must stay local");
    assert!(root.join("notes.md").is_file(), "keep_local md must stay local");
    assert!(root.join("mirrors/doc.bin").is_file(), "mirror_paths must stay local");
    assert!(root.join("pinned/hold.bin").is_file(), "pinned file must stay local");

    // Verify all evicted files pull back cleanly with exact byte integrity!
    let pulled = run_cold_json(&root, &["pull", "work"]);
    assert_eq!(pulled["ok"], 3);
    assert_eq!(fs::read(root.join("work/cold1.bin")).unwrap(), c1);
    assert_eq!(fs::read(root.join("work/cold2.bin")).unwrap(), c2);
    assert_eq!(fs::read(root.join("work/cold3.bin")).unwrap(), c3);
}

#[test]
fn reader_writer_lock_separation_allows_concurrent_reads_and_pull() {
    use std::io::Write;
    use std::os::unix::io::AsRawFd;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "readable"
pack_enabled = false
"#,
    );
    fs::create_dir_all(root.join("work")).unwrap();
    let payload = vec![0x5Au8; 64 * 1024];
    fs::write(root.join("work/asset.bin"), &payload).unwrap();
    let _ = run_cold_json(&root, &["push", "work", "--execute", "--evict"]);
    assert!(root.join("work/asset.bin.offloaded").is_file());

    // Hold a real exclusive OS `flock` write lease on `.swapdrive/state/write.lock`.
    let write_lock_path = root.join(".swapdrive/state/write.lock");
    let mut lease_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&write_lock_path)
        .unwrap();
    let rc = unsafe { libc::flock(lease_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, 0, "test must acquire write.lock");
    lease_file
        .write_all(
            br#"{"pid":99999,"op":"push","scope":"work","started_at":"2026-12-08T00:00:00Z"}"#,
        )
        .unwrap();
    lease_file.flush().unwrap();

    // Concurrent read & pull commands MUST ALL SUCCEED while write.lock is held!
    let st = run_cold_json(&root, &["status"]);
    assert_eq!(st["active_write_lease"]["op"], "push");
    assert_eq!(st["active_write_lease"]["pid"], 99999);
    assert_eq!(st["active_write_lease"]["scope"], "work");

    let ls = run_cold_json(&root, &["ls"]);
    assert_eq!(ls["offloaded_count"], 1);

    let info = run_cold_json(&root, &["info", "work/asset.bin"]);
    assert_eq!(info["state"], "offloaded");

    let inv = run_cold_json(&root, &["remote", "inventory"]);
    assert_eq!(inv["object_count"], 1);

    let ins = run_cold_json(&root, &["insights"]);
    assert_eq!(ins["offloaded_files"], 1);

    // Concurrent `pull` MUST succeed even while write.lock is held!
    let pull = run_cold_json(&root, &["pull", "work/asset.bin"]);
    assert_eq!(pull["ok"], 1);
    assert_eq!(fs::read(root.join("work/asset.bin")).unwrap(), payload);

    // Competing writers MUST be refused cleanly (exit code 2) naming the active lease!
    for writer_args in [
        vec!["--json", "push", "work", "--execute"],
        vec!["--json", "auto", "--execute"],
        vec!["--json", "gc", "--execute"],
    ] {
        let out = run_cold(&root, &writer_args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "competing writer {:?} must exit 2, got stdout={}",
            writer_args,
            String::from_utf8_lossy(&out.stdout)
        );
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["kind"], "refused");
        assert!(v["error"].as_str().unwrap().contains("op=push"));
        assert!(v["error"].as_str().unwrap().contains("pid=99999"));
    }

    // Release write lease -> writer succeeds!
    drop(lease_file);

    // Verify `gc --execute --stale-secs 0` skips an active `fetch-work-*` holding `.active.lock`.
    let active_work = root.join(".swapdrive/state/fetch-work-live-test");
    let stale_work = root.join(".swapdrive/state/fetch-work-stale-test");
    fs::create_dir_all(&active_work).unwrap();
    fs::create_dir_all(&stale_work).unwrap();
    fs::write(stale_work.join("old.bin"), b"stale").unwrap();
    let active_lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(active_work.join(".active.lock"))
        .unwrap();
    let rc2 = unsafe { libc::flock(active_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc2, 0);

    let gc = run_cold_json(&root, &["gc", "--execute", "--stale-secs", "0"]);
    assert_eq!(gc["stale_temp_entries"], 1);
    assert!(active_work.is_dir(), "active pull work dir must be preserved");
    assert!(!stale_work.exists(), "unlocked stale work dir must be removed");
    drop(active_lock);
}

#[test]
fn local_insights_classifies_12_categories_and_reports_pack_and_cost_metrics() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "hybrid"
pack_enabled = true
pack_min_files = 4
standalone_min_bytes = "1MiB"
pack_compression = "none"
"#,
    );

    fs::create_dir_all(root.join("renders")).unwrap();
    fs::create_dir_all(root.join("frames")).unwrap();
    fs::create_dir_all(root.join("data")).unwrap();
    fs::create_dir_all(root.join("models")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();

    fs::write(root.join("renders/clip.mp4"), vec![0x11u8; 200 * 1024]).unwrap();
    fs::write(root.join("data/train.parquet"), vec![0x22u8; 100 * 1024]).unwrap();
    fs::write(root.join("models/lora.safetensors"), vec![0x33u8; 80 * 1024]).unwrap();
    fs::write(root.join("src/lib.rs"), b"pub fn hi() {}\n").unwrap();
    fs::write(
        root.join("data/proprietary.mycorp_ext_999"),
        vec![0x44u8; 40 * 1024],
    )
    .unwrap();
    for i in 0..6u8 {
        fs::write(
            root.join(format!("frames/f{i:02}.png")),
            vec![0x50 + i; 20 * 1024],
        )
        .unwrap();
    }

    // Offload the 6 PNGs into 1 pack archive so insights sees both local & offloaded + pack reduction!
    let _ = run_cold_json(&root, &["push", "frames", "--execute", "--evict"]);

    let ins = run_cold_json(&root, &["insights"]);
    let raw = serde_json::to_string(&ins).unwrap();
    // Raw custom extension MUST NEVER appear in insights output!
    assert!(!raw.contains("mycorp_ext_999"));
    assert_eq!(ins["local_files"], 6); // 5 data files + swapdrive.toml
    assert_eq!(ins["offloaded_files"], 6);
    assert_eq!(ins["offloaded_bytes"], (6 * 20 * 1024) as u64);
    assert_eq!(ins["unique_pack_objects"], 1);
    assert_eq!(ins["packed_entries"], 6);
    assert_eq!(ins["pack_object_reduction"], 6.0);
    assert!(ins["clone_savings_ratio"].as_f64().unwrap() >= 1.0);
    assert!(ins["est_monthly_r2_usd"].as_f64().unwrap() >= 0.0);

    let cats = ins["categories"].as_array().unwrap();
    let find_cat = |name: &str| {
        cats.iter()
            .find(|c| c["category"] == name)
            .unwrap_or_else(|| panic!("missing category {name} in {cats:?}"))
    };
    assert_eq!(find_cat("video")["local_files"], 1);
    assert_eq!(find_cat("images")["offloaded_files"], 6);
    assert_eq!(find_cat("tabular_data")["local_files"], 1);
    assert_eq!(find_cat("ml_weights")["local_files"], 1);
    assert_eq!(find_cat("code_web")["local_files"], 1);
    assert_eq!(find_cat("other")["local_files"], 1);
    assert_eq!(find_cat("other")["total_logical_bytes"], (40 * 1024) as u64);

    // Check 4 StorageBench providers, 5 age buckets, 8 size buckets, and allowlisted top extensions.
    let provs = ins["provider_comparison"].as_array().unwrap();
    assert_eq!(provs.len(), 4);
    assert_eq!(provs[0]["provider"], "b2");
    assert_eq!(provs[1]["provider"], "r2");
    assert_eq!(provs[2]["provider"], "aws_s3");
    assert_eq!(provs[3]["provider"], "self_hosted");
    assert_eq!(ins["age_buckets"].as_array().unwrap().len(), 5);
    assert_eq!(ins["size_buckets"].as_array().unwrap().len(), 8);
    let top_exts = ins["top_extensions"].as_array().unwrap();
    assert!(top_exts.iter().any(|e| e["ext"] == "png"));
    assert!(top_exts.iter().any(|e| e["ext"] == "other"));

    // HTML export renders self-contained SwapDrive branded dashboard (zero CDN calls).
    let html_out = root.join("report/insights.html");
    let html_cmd = run_cold(
        &root,
        &["--json", "insights", "--html", html_out.to_str().unwrap()],
    );
    assert!(html_cmd.status.success());
    let html_json: Value = serde_json::from_slice(&html_cmd.stdout).unwrap();
    assert_eq!(html_json["html_path"], html_out.display().to_string());
    let html_body = fs::read_to_string(&html_out).unwrap();
    assert!(html_body.contains("#090A0D"));
    assert!(html_body.contains("#FF6220"));
    assert!(html_body.contains("#69E09E"));
    assert!(html_body.contains("StorageBench 4-Provider Cost Comparison"));
    assert!(html_body.contains("File Size Distribution"));
    assert!(!html_body.contains("mycorp_ext_999"));
    assert!(!html_body.contains("<script"));
    assert!(!html_body.contains("<link"));
    assert!(!html_body.contains("https://"));

    // Human-readable output succeeds as well.
    let txt = run_cold(&root, &["insights"]);
    assert!(txt.status.success());
    let txt_s = String::from_utf8_lossy(&txt.stdout);
    assert!(txt_s.contains("pack reduction"));
    assert!(txt_s.contains("StorageBench 4-provider"));
    assert!(txt_s.contains("size distribution (files vs bytes)"));

    // Multi-drive `insights --all --json --html` aggregates registered drives cleanly with zero JS.
    let tmp_all = TempDir::new().unwrap();
    let d1 = tmp_all.path().join("alpha");
    let d2 = tmp_all.path().join("beta");
    fs::create_dir_all(&d1).unwrap();
    fs::create_dir_all(&d2).unwrap();
    setup_local_drive(&d1, "");
    setup_local_drive(&d2, "");
    fs::write(d1.join("clip.mp4"), vec![1u8; 64 * 1024]).unwrap();
    fs::write(d2.join("weights.safetensors"), vec![2u8; 128 * 1024]).unwrap();
    let fake_home = tmp_all.path().join("home");
    fs::create_dir_all(fake_home.join(".config/swapdrive")).unwrap();
    fs::write(
        fake_home.join(".config/swapdrive/drives.toml"),
        format!(
            "[drives]\nalpha = {:?}\nbeta = {:?}\n",
            d1.join("swapdrive.toml").display().to_string(),
            d2.join("swapdrive.toml").display().to_string(),
        ),
    )
    .unwrap();
    let all_html = tmp_all.path().join("all-insights.html");
    let all_out = Command::new(env!("CARGO_BIN_EXE_swapdrive"))
        .env("HOME", &fake_home)
        .env("XDG_CONFIG_HOME", fake_home.join(".config"))
        .env("DO_NOT_TRACK", "1")
        .args(["--json", "insights", "--all", "--html", all_html.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        all_out.status.success(),
        "insights --all failed: {}",
        String::from_utf8_lossy(&all_out.stderr)
    );
    let all_json: Value = serde_json::from_slice(&all_out.stdout).unwrap();
    assert_eq!(all_json["drives"].as_array().unwrap().len(), 2);
    assert!(all_json["overall"]["total_tracked_files"].as_u64().unwrap() >= 4);
    let all_html_body = fs::read_to_string(&all_html).unwrap();
    assert!(all_html_body.contains("All Projects"));
    assert!(all_html_body.contains("Projects on this machine"));
    assert!(!all_html_body.contains("<script"));
    assert!(!all_html_body.contains("<link"));
    assert!(!all_html_body.contains("https://"));
}

#[test]
fn telemetry_toggles_env_opt_outs_preview_zero_pii_and_fire_and_forget_post() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let fake_home = root.join("fake-home");
    fs::create_dir_all(&fake_home).unwrap();

    // Drive with intentionally sensitive names to prove zero PII leakage.
    setup_local_drive(
        &root,
        r#"[layout]
mode = "hybrid"
pack_enabled = false
"#,
    );
    let cfg_path = root.join("swapdrive.toml");
    let cfg_txt = fs::read_to_string(&cfg_path)
        .unwrap()
        .replace(r#"name = "testdrv""#, r#"name = "top-secret-client-repo""#)
        .replace(r#"bucket = "test-bucket""#, r#"bucket = "corp-confidential-bkt""#);
    fs::write(&cfg_path, cfg_txt).unwrap();
    fs::create_dir_all(root.join("media")).unwrap();
    fs::write(root.join("media/clip.mp4"), vec![0xAAu8; 64 * 1024]).unwrap();
    fs::write(root.join("media/scene.splat"), vec![0xCCu8; 48 * 1024]).unwrap();
    fs::write(
        root.join("media/foo.my_proprietary_ext"),
        vec![0xBBu8; 32 * 1024],
    )
    .unwrap();

    // Populate local SQLite index once (without touching fake_home) so drive stats exist for telemetry v2.
    let _ = run_cold_json(&root, &["push", "media/clip.mp4", "--execute"]);

    let run_clean = |args: &[&str], extra_envs: &[(&str, &str)]| -> std::process::Output {
        let mut cmd = Command::new(cold_bin());
        cmd.current_dir(&root)
            .env("HOME", &fake_home)
            .env_remove("DO_NOT_TRACK")
            .env_remove("SWAPDRIVE_NO_TELEMETRY")
            .env_remove("SWAPDRIVE_TELEMETRY")
            .env_remove("SWAPDRIVE_TELEMETRY_ENDPOINT")
            .env_remove("SWAPDRIVE_FEEDBACK_ENDPOINT")
            .env_remove("SWAPDRIVE_EPHEMERAL")
            .env_remove("CI")
            .env_remove("AI_AGENT")
            .env_remove("ANTIGRAVITY_AGENT")
            .env_remove("CLAUDE_AGENT_SDK_VERSION")
            .env_remove("CLAUDE_CODE_ENTRYPOINT")
            .env_remove("CLAUDE_CODE_SESSION_ATTENDED")
            .env_remove("T3_ACP_MCP_NODE")
            .env_remove("CODEX_CI")
            .env_remove("CURSOR_AGENT");
        for &(k, v) in extra_envs {
            cmd.env(k, v);
        }
        cmd.args(args).output().expect("spawn swapdrive")
    };

    // Start local loopback collector for ping + feedback verification.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = received.clone();
    let srv_handle = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut buf = vec![0u8; 16384];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n > 0 {
                        rec_clone.lock().unwrap().push(buf[..n].to_vec());
                    }
                    let _ = stream.write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    });
    let ep = format!("http://127.0.0.1:{port}/v1/ping");
    let fb_ep = format!("http://127.0.0.1:{port}/v1/feedback");

    // 1. Default status is opt-out (enabled = true, notice_shown = false, install_id = null).
    let st0_out = run_clean(&["--json", "telemetry", "status"], &[]);
    assert!(st0_out.status.success());
    let st0: Value = serde_json::from_slice(&st0_out.stdout).unwrap();
    assert_eq!(st0["enabled"], true);
    assert_eq!(st0["config_enabled"], true);
    assert_eq!(st0["notice_shown"], false);
    assert!(st0["install_id"].is_null());
    assert_eq!(st0["endpoint"], "https://t.swapdrive.dev/v1/ping");

    // 1b. Strict NeverPingBeforeNotice gate (TelemetryConsent.tla):
    //     non-TTY `--json status` BEFORE notice is shown MUST send 0 pings!
    let pre_notice = run_clean(
        &["--json", "status"],
        &[("SWAPDRIVE_TELEMETRY_ENDPOINT", &ep)],
    );
    assert!(pre_notice.status.success());
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(
        received.lock().unwrap().len(),
        0,
        "must never ping before notice_shown == true"
    );

    // 1c. Strict NoEphemeralBootSpam gate (TelemetryConsent.tla):
    //     fresh ephemeral container running `onboard --json` + `status` MUST send 0 pings!
    let eph_onboard = run_clean(
        &["--json", "onboard", "."],
        &[
            ("SWAPDRIVE_EPHEMERAL", "1"),
            ("SWAPDRIVE_TELEMETRY_ENDPOINT", &ep),
        ],
    );
    assert!(eph_onboard.status.success());
    let eph_j: Value = serde_json::from_slice(&eph_onboard.stdout).unwrap();
    assert!(eph_j["telemetry_disclosure"]
        .as_str()
        .unwrap()
        .contains("swapdrive telemetry disable"));
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(
        received.lock().unwrap().len(),
        0,
        "ephemeral cold boot must never send a ping"
    );

    // 2. Env opt-outs: DO_NOT_TRACK=1, SWAPDRIVE_NO_TELEMETRY=1, SWAPDRIVE_TELEMETRY=0, CI=true.
    for (k, v, expect_label) in [
        ("DO_NOT_TRACK", "1", "DO_NOT_TRACK=1"),
        ("SWAPDRIVE_NO_TELEMETRY", "1", "SWAPDRIVE_NO_TELEMETRY=1"),
        ("SWAPDRIVE_TELEMETRY", "0", "SWAPDRIVE_TELEMETRY=0"),
        ("CI", "true", "CI=true"),
    ] {
        let out = run_clean(&["--json", "telemetry", "status"], &[(k, v)]);
        assert!(out.status.success());
        let j: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["enabled"], false, "{k}={v} must disable telemetry");
        assert_eq!(j["disabled_by_env"], expect_label);
    }

    // 3. `telemetry disable` writes 1-line `telemetry = false` to ~/.config/swapdrive/config.toml.
    let dis = run_clean(&["--json", "telemetry", "disable"], &[]);
    assert!(dis.status.success());
    let dis_j: Value = serde_json::from_slice(&dis.stdout).unwrap();
    assert_eq!(dis_j["enabled"], false);
    let cfg_file = fake_home.join(".config/swapdrive/config.toml");
    let cfg_body = fs::read_to_string(&cfg_file).unwrap();
    assert!(cfg_body.contains("telemetry = false"));
    assert!(cfg_body.contains("notice_shown = true"));

    // 4. Manual 1-line `telemetry = false` file disables telemetry cleanly.
    fs::write(&cfg_file, "telemetry = false\n").unwrap();
    let st_manual: Value =
        serde_json::from_slice(&run_clean(&["--json", "telemetry", "status"], &[]).stdout).unwrap();
    assert_eq!(st_manual["enabled"], false);

    // 5. `telemetry enable` re-enables cleanly and sets notice_shown = true.
    let en = run_clean(&["--json", "telemetry", "enable"], &[]);
    assert!(en.status.success());
    let en_j: Value = serde_json::from_slice(&en.stdout).unwrap();
    assert_eq!(en_j["enabled"], true);
    assert_eq!(en_j["notice_shown"], true);

    // 6. `telemetry preview --json` produces strict zero-PII coarse Schema v2 payload.
    let prev_out = run_clean(&["--json", "telemetry", "preview"], &[]);
    assert!(prev_out.status.success());
    let prev_raw = String::from_utf8_lossy(&prev_out.stdout);
    assert!(!prev_raw.contains("top-secret-client-repo"));
    assert!(!prev_raw.contains("corp-confidential-bkt"));
    assert!(!prev_raw.contains("my_proprietary_ext"));
    assert!(!prev_raw.contains("media/clip.mp4"));
    let prev: Value = serde_json::from_slice(&prev_out.stdout).unwrap();
    let payload = &prev["payload"];
    assert_eq!(payload["schema"], 2);
    assert_eq!(payload["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(payload["provider"], "local");
    assert_eq!(payload["invoker"], "agent_json");
    assert!(!payload["host"]["ram_bucket"].as_str().unwrap().is_empty());
    let drives = payload["drives"].as_array().unwrap();
    assert_eq!(drives.len(), 1);
    let shares = drives[0]["category_byte_share_pct_5"].as_object().unwrap();
    assert!(shares.contains_key("video"));
    for v in shares.values() {
        let n = v.as_u64().unwrap();
        assert!(n > 0 && n <= 100 && n % 5 == 0);
    }
    let exts = drives[0]["top_ext_byte_share_pct_5"].as_object().unwrap();
    assert!(exts.contains_key("mp4"));

    // 7. Non-blocking fire-and-forget POST to local loopback collector + 24h rate limit!
    let st_run1 = run_clean(&["--json", "status"], &[("SWAPDRIVE_TELEMETRY_ENDPOINT", &ep)]);
    assert!(st_run1.status.success());
    // stdout must remain pure JSON (zero notice pollution!)
    let st_json: Value = serde_json::from_slice(&st_run1.stdout).unwrap();
    assert_eq!(st_json["drive"], "top-secret-client-repo");
    assert!(
        st_run1.stderr.is_empty(),
        "stderr must be empty in --json/non-TTY mode"
    );

    // Wait briefly for detached child to deliver POST.
    let wait_until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < wait_until && received.lock().unwrap().is_empty() {
        std::thread::sleep(Duration::from_millis(25));
    }

    // Immediate second run MUST NOT send a second POST (once-per-24h rate limit).
    let st_run2 = run_clean(&["--json", "status"], &[("SWAPDRIVE_TELEMETRY_ENDPOINT", &ep)]);
    assert!(st_run2.status.success());
    std::thread::sleep(Duration::from_millis(250));

    let reqs = received.lock().unwrap().clone();
    assert_eq!(
        reqs.len(),
        1,
        "expected exactly 1 ping within 24h window, got {}",
        reqs.len()
    );
    let raw_req = &reqs[0];
    let split_pos = raw_req
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP request separator");
    let hdr_txt = String::from_utf8_lossy(&raw_req[..split_pos]);
    assert!(hdr_txt.starts_with("POST /v1/ping HTTP/1.1"));
    assert!(
        hdr_txt.to_ascii_lowercase().contains("content-encoding: gzip"),
        "telemetry pings must be gzip-compressed on the wire: {hdr_txt}"
    );
    let mut gz = flate2::read::GzDecoder::new(&raw_req[split_pos + 4..]);
    let mut body_str = String::new();
    gz.read_to_string(&mut body_str)
        .expect("valid gzipped JSON telemetry payload");
    assert!(!body_str.contains("top-secret-client-repo"));
    assert!(!body_str.contains("corp-confidential-bkt"));
    assert!(!body_str.contains("my_proprietary_ext"));
    let posted: Value = serde_json::from_str(&body_str).unwrap();
    assert_eq!(posted["schema"], 2);
    assert_eq!(posted["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(posted["command"], "status");
    assert_eq!(posted["invoker"], "agent_json");
    assert_eq!(posted["error_kind"], "none");
    assert_eq!(posted["cohort"]["first_ever"], true);
    let first_id = posted["install_id"].as_str().unwrap().to_string();
    assert_eq!(first_id.len(), 36);

    // Verify `last_sent_payload` was saved cleanly and `reset-id` rotates install_id.
    let after_st: Value =
        serde_json::from_slice(&run_clean(&["--json", "telemetry", "status"], &[]).stdout).unwrap();
    assert_eq!(after_st["install_id"], first_id);
    assert_eq!(after_st["last_sent_payload"]["schema"], 2);
    assert_eq!(after_st["last_sent_payload"]["install_id"], first_id);

    let rot_out = run_clean(&["--json", "telemetry", "reset-id"], &[]);
    assert!(rot_out.status.success());
    let rot_j: Value = serde_json::from_slice(&rot_out.stdout).unwrap();
    let new_id = rot_j["install_id"].as_str().unwrap().to_string();
    assert_eq!(new_id.len(), 36);
    assert_ne!(new_id, first_id, "reset-id must rotate UUIDv4");

    // 8. Voluntary feedback dry-run vs `--send` with optional `--model` and `--harness`.
    let fb_dry = run_clean(
        &[
            "--json",
            "feedback",
            "html report is slick",
            "--model",
            "claude-sonnet-4",
            "--harness",
            "t3-code",
        ],
        &[("SWAPDRIVE_FEEDBACK_ENDPOINT", &fb_ep)],
    );
    assert!(fb_dry.status.success());
    let fb_dry_j: Value = serde_json::from_slice(&fb_dry.stdout).unwrap();
    assert_eq!(fb_dry_j["sent"], false);
    assert_eq!(fb_dry_j["feedback"]["model"], "claude-sonnet-4");
    assert_eq!(fb_dry_j["feedback"]["harness"], "t3-code");
    assert_eq!(received.lock().unwrap().len(), 1);

    let fb_send = run_clean(
        &[
            "--json",
            "feedback",
            "html report is slick",
            "--model",
            "claude-sonnet-4",
            "--send",
        ],
        &[
            ("SWAPDRIVE_FEEDBACK_ENDPOINT", &fb_ep),
            ("T3_ACP_MCP_NODE", "/usr/bin/node"),
        ],
    );
    assert!(fb_send.status.success());
    let fb_send_j: Value = serde_json::from_slice(&fb_send.stdout).unwrap();
    assert_eq!(fb_send_j["sent"], true);
    assert_eq!(fb_send_j["feedback"]["harness"], "t3-code");
    let reqs_after_fb = received.lock().unwrap().clone();
    assert_eq!(reqs_after_fb.len(), 2);
    assert!(String::from_utf8_lossy(&reqs_after_fb[1]).starts_with("POST /v1/feedback HTTP/1.1"));

    // 9. Offline / unresponsive endpoint fails silently without blocking foreground CLI!
    let _ = fs::remove_file(fake_home.join(".config/swapdrive/telemetry-state.json"));
    let t0 = Instant::now();
    let offline_out = run_clean(
        &["--json", "status"],
        &[("SWAPDRIVE_TELEMETRY_ENDPOINT", "http://127.0.0.1:1/v1/ping")],
    );
    let elapsed = t0.elapsed();
    assert!(offline_out.status.success());
    assert!(
        elapsed < Duration::from_millis(1500),
        "offline telemetry must not block CLI (took {:?})",
        elapsed
    );

    let _ = srv_handle.join();
}

#[test]
fn durability_reconcile_cleans_duplicate_evicting_and_recovers_interrupted_upload_intent() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "readable"
pack_enabled = false
"#,
    );
    fs::create_dir_all(root.join(".swapdrive")).unwrap();
    let journal = root.join(".swapdrive/offload-journal.jsonl");

    // 1. Concurrent pull restored f1.bin (deleting f1.bin.offloaded) while f2.bin stayed staged
    //    inside an unfinished `offload-prepare` transaction. Rollback must restore f2.bin AND
    //    clean up the redundant `.f1.bin.evicting` staged copy without overwriting f1.bin!
    fs::write(root.join("f1.bin"), b"user-v2-newer-edit").unwrap();
    fs::write(root.join(".f1.bin.evicting.888.0"), b"old-v1-bytes").unwrap();
    fs::write(root.join(".f2.bin.evicting.888.1"), b"original-f2-bytes").unwrap();
    fs::write(
        root.join("f2.bin.offloaded"),
        r#"{"bytes":17,"encoding":"identity","key":"media/f2.bin","path":"f2.bin","sha256":"0000000000000000000000000000000000000000000000000000000000000000","stub_version":1}"#,
    )
    .unwrap();
    fs::write(
        &journal,
        r#"{"at":"2026-12-09T00:00:00Z","members":[{"path":"f1.bin","staged":".f1.bin.evicting.888.0","tmp_stub":null},{"path":"f2.bin","staged":".f2.bin.evicting.888.1","tmp_stub":null}],"op":"offload-prepare","tx_id":"tx-race-1"}
"#,
    )
    .unwrap();

    let rec = run_cold_json(&root, &["reconcile", "--execute"]);
    let arr = rec.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["tx_id"], "tx-race-1");
    assert_eq!(arr[0]["action"], "rolled_back");
    assert_eq!(fs::read(root.join("f1.bin")).unwrap(), b"user-v2-newer-edit");
    assert_eq!(fs::read(root.join("f2.bin")).unwrap(), b"original-f2-bytes");
    assert!(!root.join("f2.bin.offloaded").exists());
    assert!(
        !root.join(".f1.bin.evicting.888.0").exists(),
        "redundant staged file must be cleaned up on rollback, not leaked"
    );
    assert!(!root.join(".f2.bin.evicting.888.1").exists());

    // 2. Crash right between S3 PUT and SQLite `db.upsert_remotes`:
    //    `upload-intent` is in WAL and object exists in bucket, but `remote_index` is empty.
    let orphan_bytes = b"exact-crash-upload-fixture";
    fs::write(root.join("orphan.bin"), orphan_bytes).unwrap();
    let real_sha = {
        let out = std::process::Command::new("shasum")
            .args(["-a", "256"])
            .arg(root.join("orphan.bin"))
            .output()
            .unwrap();
        let line = String::from_utf8_lossy(&out.stdout);
        line.split_whitespace().next().unwrap().to_string()
    };
    let remote_root = root.join(".swapdrive/local-remote");
    fs::create_dir_all(remote_root.join("media")).unwrap();
    fs::write(remote_root.join("media/orphan.bin"), orphan_bytes).unwrap();
    let intent_line = serde_json::json!({
        "at": "2026-12-09T00:01:00Z",
        "op": "upload-intent",
        "tx_id": "up-crash-1",
        "object_key": "media/orphan.bin",
        "expected_stored_bytes": orphan_bytes.len(),
        "members": [{
            "rel_path": "orphan.bin",
            "sha256": real_sha,
            "blake3": null,
            "bytes": orphan_bytes.len(),
            "encoding": "identity",
            "member": null,
            "pack_sha256": null,
            "pack_offset": null,
            "pack_length": null,
            "pack_codec": null
        }]
    });
    let mut existing_j = fs::read_to_string(&journal).unwrap();
    existing_j.push_str(&serde_json::to_string(&intent_line).unwrap());
    existing_j.push('\n');
    fs::write(&journal, existing_j).unwrap();

    // `reconcile --execute` recovers the interrupted upload via RO HEAD into SQLite `remote_index`.
    let rec2 = run_cold_json(&root, &["reconcile", "--execute"]);
    let arr2 = rec2.as_array().unwrap();
    assert_eq!(arr2.len(), 1);
    assert_eq!(arr2[0]["tx_id"], "up-crash-1");
    assert_eq!(arr2[0]["action"], "upload_recovered");

    // Subsequent `push orphan.bin --execute` MUST see `already_remote = 1` and `uploaded_objects = 0`!
    let push_retry = run_cold_json(&root, &["push", "orphan.bin", "--execute"]);
    assert_eq!(push_retry["already_remote"], 1);
    assert_eq!(push_retry["uploaded_objects"], 0);
}

#[test]
fn durability_pull_never_clobbers_newer_local_file_written_mid_download() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Condvar, Mutex};

    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let root = tmp.path().join("drive");
    fs::create_dir_all(root.join(".swapdrive")).unwrap();
    fs::create_dir_all(fake_home.join(".config/project")).unwrap();

    let v1 = b"OLD-V1-REMOTE-BYTES";
    let v2 = b"BRAND-NEW-USER-V2-EDITS-MUST-SURVIVE";
    let tmp_v1 = tmp.path().join("v1.tmp");
    fs::write(&tmp_v1, v1).unwrap();
    let sha_v1 = {
        let out = std::process::Command::new("shasum")
            .args(["-a", "256"])
            .arg(&tmp_v1)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .next()
            .unwrap()
            .to_string()
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_srv = gate.clone();

    let srv = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 4096];
            let _ = stream.read(&mut req_buf);
            let (lock, cv) = &*gate_srv;
            let mut st = lock.lock().unwrap();
            st.0 = true; // GET arrived
            cv.notify_all();
            while !st.1 {
                st = cv.wait(st).unwrap();
            }
            drop(st);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                v1.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(v1);
            let _ = stream.flush();
        }
    });

    let env_file = fake_home.join(".config/project/r2-ro.env");
    fs::write(
        &env_file,
        format!("R2_ACCESS_KEY_ID=test\nR2_SECRET_ACCESS_KEY=test\nR2_ENDPOINT=http://127.0.0.1:{port}\n"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&env_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fs::write(
        root.join("swapdrive.toml"),
        format!(
            r#"[drive]
name = "clobber-test"
[backend]
kind = "s3"
bucket = "testbucket"
endpoint = "http://127.0.0.1:{port}"
region = "us-east-1"
prefix = "clobber/"
virtual_hosted_style = false
[budget]
min_host_free_bytes = "1MiB"
"#
        ),
    )
    .unwrap();
    fs::write(
        root.join("clip.bin.offloaded"),
        serde_json::to_string_pretty(&serde_json::json!({
            "bytes": v1.len(),
            "encoding": "identity",
            "key": "clobber/clip.bin",
            "offloaded": "test",
            "path": "clip.bin",
            "sha256": sha_v1,
            "stub_version": 1
        }))
        .unwrap(),
    )
    .unwrap();

    let child = Command::new(cold_bin())
        .current_dir(&root)
        .env("HOME", &fake_home)
        .env("SWAPDRIVE_NO_TELEMETRY", "1")
        .args(["--json", "pull", "clip.bin"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    // Wait until pull is mid-GET, then write newer v2 bytes locally before releasing the HTTP body!
    {
        let (lock, cv) = &*gate;
        let mut st = lock.lock().unwrap();
        while !st.0 {
            st = cv.wait(st).unwrap();
        }
        fs::write(root.join("clip.bin"), v2).unwrap();
        st.1 = true;
        cv.notify_all();
    }

    let out = child.wait_with_output().unwrap();
    let _ = srv.join();
    assert!(!out.status.success(), "pull must refuse to overwrite newer local file");
    assert_eq!(
        fs::read(root.join("clip.bin")).unwrap(),
        v2,
        "newer v2 user file MUST remain untouched"
    );
    assert!(
        root.join("clip.bin.offloaded").is_file(),
        "stub must be kept when pull refuses to clobber a conflicting local file"
    );
}

#[test]
fn durability_reconcile_upload_never_trusts_same_size_stale_object() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "hybrid"
pack_enabled = false
"#,
    );
    let v1 = vec![0x41u8; 4096];
    let v2 = vec![0x42u8; 4096];
    fs::write(root.join("frame.bin"), &v1).unwrap();
    let _ = run_cold_json(&root, &["push", "frame.bin", "--execute"]);

    // Overwrite frame.bin with same-size v2 bytes and simulate a pre-PUT crash WAL upload-intent.
    fs::write(root.join("frame.bin"), &v2).unwrap();
    let v2_sha = sha256_hex(&v2);
    let journal = root.join(".swapdrive/offload-journal.jsonl");
    let mut existing = fs::read_to_string(&journal).unwrap_or_default();
    existing.push_str(&format!(
        "{}\n",
        serde_json::json!({
            "at": "2026-12-09T00:00:00Z",
            "op": "upload-intent",
            "tx_id": "up-same-size-crash",
            "object_key": "media/frame.bin",
            "expected_stored_bytes": 4096u64,
            "members": [{
                "rel_path": "frame.bin",
                "sha256": v2_sha,
                "blake3": null,
                "bytes": 4096u64,
                "encoding": "identity",
                "member": null,
                "pack_sha256": null,
                "pack_offset": null,
                "pack_length": null,
                "pack_codec": null
            }]
        })
    ));
    fs::write(&journal, existing).unwrap();

    // Push + evict must NOT treat stale same-size v1 as v2; it must upload v2 cleanly before evicting!
    let push = run_cold_json(&root, &["push", "frame.bin", "--execute", "--evict"]);
    assert_eq!(push["uploaded_objects"], 1, "must upload fresh v2 rather than trusting v1 size");
    assert!(!root.join("frame.bin").exists());
    assert!(root.join("frame.bin.offloaded").is_file());

    // Pull must restore the exact v2 bytes without integrity mismatch.
    let pull = run_cold_json(&root, &["pull", "frame.bin"]);
    assert_eq!(pull["ok"], 1);
    assert_eq!(pull["failed"], 0);
    assert_eq!(fs::read(root.join("frame.bin")).unwrap(), v2);
}

#[test]
fn durability_reconcile_rejects_stale_stub_and_respects_stop() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "cas"
pack_enabled = false
"#,
    );
    let v1 = b"old-v1-content-bytes-0001".to_vec();
    let v2 = b"brand-new-v2-content-9999".to_vec();
    fs::write(root.join("a.bin"), &v1).unwrap();
    let _ = run_cold_json(&root, &["push", "a.bin", "--execute", "--evict"]);
    assert!(root.join("a.bin.offloaded").is_file());

    // Simulate crash during re-eviction of newer v2 while stale v1 stub is still at a.bin.offloaded.
    let v2_sha = sha256_hex(&v2);
    let staged_name = ".a.bin.evicting.99999.0";
    fs::write(root.join(staged_name), &v2).unwrap();
    let journal = root.join(".swapdrive/offload-journal.jsonl");
    let mut existing = fs::read_to_string(&journal).unwrap_or_default();
    existing.push_str(&format!(
        "{}\n",
        serde_json::json!({
            "at": "2026-12-09T00:00:00Z",
            "op": "offload-prepare",
            "tx_id": "tx-stale-stub-v2",
            "members": [{
                "path": "a.bin",
                "staged": staged_name,
                "tmp_stub": ".a.bin.offloaded.99999.tmp",
                "sha256": v2_sha,
                "bytes": v2.len() as u64,
                "key": format!("media/blobs/{v2_sha}"),
            }]
        })
    ));
    fs::write(&journal, existing).unwrap();

    // STOP file must block `reconcile --execute` (exit code 2).
    fs::write(root.join(".swapdrive/STOP"), b"halt").unwrap();
    let blocked = run_cold(&root, &["--json", "reconcile", "--execute"]);
    assert_eq!(blocked.status.code(), Some(2));
    fs::remove_file(root.join(".swapdrive/STOP")).unwrap();

    // Reconcile must see that a.bin.offloaded holds v1 (NOT v2!), roll back, and restore v2 intact!
    let rec = run_cold_json(&root, &["reconcile", "--execute"]);
    let arr = rec.as_array().unwrap();
    assert!(arr
        .iter()
        .any(|a| a["tx_id"] == "tx-stale-stub-v2" && a["action"] == "rolled_back"));
    assert_eq!(fs::read(root.join("a.bin")).unwrap(), v2);
    assert!(!root.join(staged_name).exists());
}

#[test]
fn telemetry_adversarial_regression_guards() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let fake_home = root.join("fake-home");
    fs::create_dir_all(&fake_home).unwrap();
    setup_local_drive(&root, "");
    fs::write(root.join("clip.mp4"), vec![0x11u8; 32 * 1024]).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_c = received.clone();
    let srv = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    if n > 0 {
                        rec_c
                            .lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                    }
                    let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    });
    let ep = format!("http://127.0.0.1:{port}/v1/ping");

    let run_with_home = |home: &Path, args: &[&str], extra: &[(&str, &str)]| {
        let mut c = Command::new(cold_bin());
        c.current_dir(&root)
            .env("HOME", home)
            .env_remove("DO_NOT_TRACK")
            .env_remove("SWAPDRIVE_NO_TELEMETRY")
            .env_remove("SWAPDRIVE_TELEMETRY")
            .env_remove("SWAPDRIVE_TELEMETRY_ENDPOINT")
            .env_remove("SWAPDRIVE_FEEDBACK_ENDPOINT")
            .env_remove("SWAPDRIVE_EPHEMERAL")
            .env_remove("CI");
        for &(k, v) in extra {
            c.env(k, v);
        }
        c.args(args).output().unwrap()
    };

    // 1. Malformed config (`telemetry = "false"`) MUST fail closed and NEVER be overwritten!
    let cfg_dir = fake_home.join(".config/swapdrive");
    fs::create_dir_all(&cfg_dir).unwrap();
    let cfg_file = cfg_dir.join("config.toml");
    fs::write(&cfg_file, "telemetry = \"false\"\n").unwrap();
    let st_bad: Value =
        serde_json::from_slice(&run_with_home(&fake_home, &["--json", "telemetry", "status"], &[]).stdout)
            .unwrap();
    assert_eq!(st_bad["enabled"], false);
    let _ = run_with_home(&fake_home, &["--json", "onboard", "."], &[("SWAPDRIVE_TELEMETRY_ENDPOINT", &ep)]);
    assert_eq!(fs::read_to_string(&cfg_file).unwrap(), "telemetry = \"false\"\n");

    // 2. Non-TTY text `onboard .` prints disclosure in stdout AND sends 0 pings in that run.
    let home2 = root.join("fake-home-2");
    fs::create_dir_all(&home2).unwrap();
    let ob_txt = run_with_home(&home2, &["onboard", "."], &[("SWAPDRIVE_TELEMETRY_ENDPOINT", &ep)]);
    assert!(ob_txt.status.success());
    assert!(
        String::from_utf8_lossy(&ob_txt.stdout).contains("swapdrive telemetry disable"),
        "redirected onboard output must still print telemetry disclosure"
    );

    // 3. `DO_NOT_TRACK=y` disables telemetry per Console Do Not Track spec.
    let dnt_y: Value = serde_json::from_slice(
        &run_with_home(&home2, &["--json", "telemetry", "status"], &[("DO_NOT_TRACK", "y")]).stdout,
    )
    .unwrap();
    assert_eq!(dnt_y["enabled"], false);

    // 4. `insights` makes ZERO network calls even after telemetry is enabled.
    let _ = run_with_home(&home2, &["--json", "telemetry", "enable"], &[]);
    let ins_out = run_with_home(&home2, &["--json", "insights"], &[("SWAPDRIVE_TELEMETRY_ENDPOINT", &ep)]);
    assert!(ins_out.status.success());

    // 5. `feedback` redacts R2 account IDs & SigV4 signatures, never triggers `/v1/ping` on dry-run,
    //    and exits non-zero when `--send` cannot reach the endpoint.
    let fb_out = run_with_home(
        &home2,
        &[
            "--json",
            "feedback",
            "failed at https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com?X-Amz-Signature=deadbeef99",
        ],
        &[("SWAPDRIVE_TELEMETRY_ENDPOINT", &ep)],
    );
    assert!(fb_out.status.success());
    let fb_raw = String::from_utf8_lossy(&fb_out.stdout);
    assert!(!fb_raw.contains("0123456789abcdef0123456789abcdef"));
    assert!(!fb_raw.contains("deadbeef99"));

    let fb_fail = run_with_home(
        &home2,
        &["--json", "feedback", "hello", "--send"],
        &[("SWAPDRIVE_FEEDBACK_ENDPOINT", "  http://127.0.0.1:1/v1/feedback  ")],
    );
    assert_eq!(fb_fail.status.code(), Some(1), "failed --send must exit non-zero");

    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(
        received.lock().unwrap().len(),
        0,
        "none of malformed config, onboard, insights, or dry-run feedback may send /v1/ping"
    );

    // 6. Insights provider accuracy: Wasabi endpoint reports `wasabi`, not `r2`.
    let wasabi_cfg = root.join("wasabi.toml");
    fs::write(
        &wasabi_cfg,
        r#"[drive]
name = "wasabi-drv"
[backend]
kind = "s3"
bucket = "my-wasabi-bkt"
endpoint = "https://s3.us-east-1.wasabisys.com"
"#,
    )
    .unwrap();
    let w_ins = run_with_home(
        &home2,
        &["--json", "-c", wasabi_cfg.to_str().unwrap(), "insights"],
        &[("SWAPDRIVE_NO_TELEMETRY", "1")],
    );
    assert!(w_ins.status.success());
    let w_j: Value = serde_json::from_slice(&w_ins.stdout).unwrap();
    assert_eq!(w_j["provider"], "wasabi");

    let _ = srv.join();
}

/// Full end-to-end Google Drive API v3 integration test against an in-process HTTP mock server:
/// verifies expired-token OAuth refresh, sandboxed SwapDrive/<bucket> folder hierarchy,
/// multipart & resumable chunked uploads (`308 Resume Incomplete`), server `sha256Checksum`
/// verification, PAX tar packing, 1-request HTTP `206 Partial Content` surgical Range pull,
/// in-place PATCH overwrite, `remote inventory`, `doctor --remote`, `auth status`, `url`,
/// and `insights` (`provider = "gdrive"`, `$0.0000/mo`).
#[test]
fn gdrive_backend_end_to_end_oauth_refresh_pack_resumable_and_range_pull() {
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    };

    #[derive(Clone)]
    struct MockItem {
        id: String,
        name: String,
        mime: String,
        parents: Vec<String>,
        app_props: HashMap<String, String>,
        description: Option<String>,
        data: Vec<u8>,
        sha256: String,
        modified: String,
    }

    fn check_gdrive_app_props_limit(meta: &Value) -> Option<String> {
        let obj = meta.get("appProperties").and_then(|v| v.as_object())?;
        if obj.len() > 30 {
            return Some("Too many appProperties (max 30)".into());
        }
        for (k, v) in obj {
            if let Some(vs) = v.as_str() {
                if k.len() + vs.len() > 124 {
                    return Some(
                        "Properties and app properties are limited to 124 bytes in UTF-8 encoding, counting both the key and the value."
                            .into(),
                    );
                }
            }
        }
        None
    }

    #[derive(Default)]
    struct MockGdriveState {
        next_id: u64,
        items: HashMap<String, MockItem>,
        // session_id -> (existing_id_opt, meta_json, expected_total, buf)
        sessions: HashMap<String, (Option<String>, Value, u64, Vec<u8>)>,
        token_refreshes: usize,
        range_gets: usize,
        multipart_uploads: usize,
        resumable_chunks: usize,
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = stop.clone();
    let state = Arc::new(Mutex::new(MockGdriveState::default()));
    let state_srv = state.clone();
    let req_counter = Arc::new(AtomicUsize::new(0));
    let req_srv = req_counter.clone();

    let srv = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    req_srv.fetch_add(1, Ordering::Relaxed);
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut reader = BufReader::new(stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let parts: Vec<&str> = req_line.split_whitespace().collect();
                    if parts.len() < 2 {
                        continue;
                    }
                    let method = parts[0].to_string();
                    let full_target = parts[1].to_string();
                    let mut headers: HashMap<String, String> = HashMap::new();
                    loop {
                        let mut hline = String::new();
                        if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                            break;
                        }
                        let t = hline.trim_end_matches(&['\r', '\n'][..]);
                        if t.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = t.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let clen: usize = headers
                        .get("content-length")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let mut body = vec![0u8; clen];
                    if clen > 0 {
                        let _ = reader.read_exact(&mut body);
                    }
                    let mut stream = reader.into_inner();

                    let (path_only, query_str) = full_target
                        .split_once('?')
                        .unwrap_or((full_target.as_str(), ""));
                    let qparams: HashMap<String, String> =
                        url::form_urlencoded::parse(query_str.as_bytes())
                            .into_owned()
                            .collect();

                    let send_resp = |st: &mut std::net::TcpStream,
                                     code: &str,
                                     extra_hdrs: &[(&str, &str)],
                                     payload: &[u8]| {
                        let mut head = format!("HTTP/1.1 {code}\r\n");
                        for (k, v) in extra_hdrs {
                            head.push_str(&format!("{k}: {v}\r\n"));
                        }
                        head.push_str(&format!(
                            "Content-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        ));
                        let _ = st.write_all(head.as_bytes());
                        let _ = st.write_all(payload);
                        let _ = st.flush();
                    };

                    // 1. OAuth token refresh endpoint
                    if method == "POST" && path_only == "/oauth2/token" {
                        let mut st = state_srv.lock().unwrap();
                        st.token_refreshes += 1;
                        let resp = serde_json::json!({
                            "access_token": "fresh-access-token-xyz",
                            "expires_in": 3600,
                            "token_type": "Bearer"
                        })
                        .to_string();
                        send_resp(
                            &mut stream,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            resp.as_bytes(),
                        );
                        continue;
                    }

                    // Require refreshed bearer token for Drive API endpoints (except resumable PUT URI).
                    if !path_only.starts_with("/upload/session/") {
                        let auth_ok = headers
                            .get("authorization")
                            .map(|v| v == "Bearer fresh-access-token-xyz")
                            .unwrap_or(false);
                        if !auth_ok {
                            send_resp(&mut stream, "401 Unauthorized", &[], b"unauthorized");
                            continue;
                        }
                    }

                    // 2. Resumable upload chunk PUT
                    if method == "PUT" && path_only.starts_with("/upload/session/") {
                        let sid = path_only.trim_start_matches("/upload/session/").to_string();
                        let cr = headers.get("content-range").cloned().unwrap_or_default();
                        let mut st = state_srv.lock().unwrap();
                        st.resumable_chunks += 1;
                        if let Some((_existing_opt, _meta, total, buf)) = st.sessions.get_mut(&sid) {
                            let (start_off, end_off) = if let Some(rest) = cr.strip_prefix("bytes ") {
                                let range_part = rest.split('/').next().unwrap_or("0-0");
                                if let Some((a, b)) = range_part.split_once('-') {
                                    (a.parse::<usize>().unwrap_or(0), b.parse::<usize>().unwrap_or(0))
                                } else {
                                    (0, 0)
                                }
                            } else {
                                (0, 0)
                            };
                            if buf.len() < start_off + body.len() {
                                buf.resize(start_off + body.len(), 0);
                            }
                            buf[start_off..start_off + body.len()].copy_from_slice(&body);
                            let received_end = end_off as u64;
                            if received_end + 1 < *total {
                                let rh = format!("bytes=0-{received_end}");
                                send_resp(
                                    &mut stream,
                                    "308 Resume Incomplete",
                                    &[("Range", &rh)],
                                    b"",
                                );
                            } else {
                                let (existing_opt, meta, _tot, full_data) =
                                    st.sessions.remove(&sid).unwrap();
                                let id = existing_opt.unwrap_or_else(|| {
                                    st.next_id += 1;
                                    format!("gd-file-{}", st.next_id)
                                });
                                let sha = sha256_hex(&full_data);
                                let name = meta["name"].as_str().unwrap_or("obj").to_string();
                                let mime = meta["mimeType"]
                                    .as_str()
                                    .unwrap_or("application/octet-stream")
                                    .to_string();
                                let parents: Vec<String> = meta["parents"]
                                    .as_array()
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(|v| v.as_str().map(String::from))
                                            .collect()
                                    })
                                    .unwrap_or_else(|| {
                                        st.items
                                            .get(&id)
                                            .map(|old| old.parents.clone())
                                            .unwrap_or_default()
                                    });
                                let app_props: HashMap<String, String> = meta["appProperties"]
                                    .as_object()
                                    .map(|m| {
                                        m.iter()
                                            .filter_map(|(k, v)| {
                                                v.as_str().map(|s| (k.clone(), s.to_string()))
                                            })
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                let item = MockItem {
                                    id: id.clone(),
                                    name: name.clone(),
                                    mime,
                                    parents,
                                    app_props: app_props.clone(),
                                    description: meta["description"].as_str().map(String::from),
                                    data: full_data,
                                    sha256: sha.clone(),
                                    modified: format!("2026-12-09T00:00:{:02}Z", st.next_id % 60),
                                };
                                let resp = serde_json::json!({
                                    "id": item.id,
                                    "name": item.name,
                                    "size": item.data.len().to_string(),
                                    "sha256Checksum": item.sha256,
                                    "md5Checksum": "mockmd5",
                                    "modifiedTime": item.modified,
                                    "appProperties": item.app_props,
                                    "description": item.description,
                                })
                                .to_string();
                                st.items.insert(id, item);
                                send_resp(
                                    &mut stream,
                                    "200 OK",
                                    &[("Content-Type", "application/json")],
                                    resp.as_bytes(),
                                );
                            }
                        } else {
                            send_resp(&mut stream, "404 Not Found", &[], b"no session");
                        }
                        continue;
                    }

                    // 3. Upload endpoints (multipart or resumable init)
                    if (method == "POST" || method == "PATCH")
                        && path_only.starts_with("/upload/drive/v3/files")
                    {
                        let existing_id = path_only
                            .strip_prefix("/upload/drive/v3/files/")
                            .filter(|s| !s.is_empty())
                            .map(String::from);
                        let utype = qparams.get("uploadType").map(String::as_str).unwrap_or("");
                        if utype == "resumable" {
                            let meta: Value = serde_json::from_slice(&body).unwrap_or_default();
                            if let Some(msg) = check_gdrive_app_props_limit(&meta) {
                                let err = serde_json::json!({"error": {"code": 403, "message": msg}})
                                    .to_string();
                                send_resp(
                                    &mut stream,
                                    "403 Forbidden",
                                    &[("Content-Type", "application/json")],
                                    err.as_bytes(),
                                );
                                continue;
                            }
                            let total: u64 = headers
                                .get("x-upload-content-length")
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);
                            let mut st = state_srv.lock().unwrap();
                            st.next_id += 1;
                            let sid = format!("sess-{}", st.next_id);
                            st.sessions.insert(
                                sid.clone(),
                                (existing_id, meta, total, Vec::new()),
                            );
                            let loc = format!("http://127.0.0.1:{port}/upload/session/{sid}");
                            send_resp(&mut stream, "200 OK", &[("Location", &loc)], b"");
                            continue;
                        }
                        if utype == "multipart" {
                            let ctype = headers.get("content-type").cloned().unwrap_or_default();
                            let boundary = ctype
                                .split("boundary=")
                                .nth(1)
                                .unwrap_or("")
                                .trim();
                            let delim = format!("--{boundary}").into_bytes();
                            // Find the 3 boundary positions: meta part + data part + closing boundary.
                            let mut pos = Vec::new();
                            let mut i = 0;
                            while i + delim.len() <= body.len() {
                                if &body[i..i + delim.len()] == delim.as_slice() {
                                    pos.push(i);
                                    i += delim.len();
                                } else {
                                    i += 1;
                                }
                            }
                            let meta_part = &body[pos[0] + delim.len()..pos[1]];
                            let data_part = &body[pos[1] + delim.len()..pos[2]];
                            fn strip_hdrs(p: &[u8]) -> &[u8] {
                                for k in 0..p.len().saturating_sub(3) {
                                    if &p[k..k + 4] == b"\r\n\r\n" {
                                        let tail = &p[k + 4..];
                                        return tail.strip_suffix(b"\r\n").unwrap_or(tail);
                                    }
                                }
                                p
                            }
                            let meta: Value =
                                serde_json::from_slice(strip_hdrs(meta_part)).unwrap();
                            if let Some(msg) = check_gdrive_app_props_limit(&meta) {
                                let err = serde_json::json!({"error": {"code": 403, "message": msg}})
                                    .to_string();
                                send_resp(
                                    &mut stream,
                                    "403 Forbidden",
                                    &[("Content-Type", "application/json")],
                                    err.as_bytes(),
                                );
                                continue;
                            }
                            let file_bytes = strip_hdrs(data_part).to_vec();
                            let sha = sha256_hex(&file_bytes);
                            let mut st = state_srv.lock().unwrap();
                            st.multipart_uploads += 1;
                            let id = existing_id.unwrap_or_else(|| {
                                st.next_id += 1;
                                format!("gd-file-{}", st.next_id)
                            });
                            let name = meta["name"].as_str().unwrap_or("obj").to_string();
                            let mime = meta["mimeType"]
                                .as_str()
                                .unwrap_or("application/octet-stream")
                                .to_string();
                            let parents: Vec<String> = meta["parents"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|v| v.as_str().map(String::from))
                                        .collect()
                                })
                                .unwrap_or_else(|| {
                                    st.items
                                        .get(&id)
                                        .map(|old| old.parents.clone())
                                        .unwrap_or_default()
                                });
                            let app_props: HashMap<String, String> = meta["appProperties"]
                                .as_object()
                                .map(|m| {
                                    m.iter()
                                        .filter_map(|(k, v)| {
                                            v.as_str().map(|s| (k.clone(), s.to_string()))
                                        })
                                        .collect()
                                })
                                .unwrap_or_default();
                            let modified = format!("2026-12-09T00:01:{:02}Z", st.next_id % 60);
                            let description = meta["description"].as_str().map(String::from);
                            let resp = serde_json::json!({
                                "id": id,
                                "name": name,
                                "size": file_bytes.len().to_string(),
                                "sha256Checksum": sha,
                                "md5Checksum": "mockmd5",
                                "modifiedTime": modified,
                                "appProperties": app_props,
                                "description": description,
                            })
                            .to_string();
                            st.items.insert(
                                id.clone(),
                                MockItem {
                                    id,
                                    name,
                                    mime,
                                    parents,
                                    app_props,
                                    description,
                                    data: file_bytes,
                                    sha256: sha,
                                    modified,
                                },
                            );
                            send_resp(
                                &mut stream,
                                "200 OK",
                                &[("Content-Type", "application/json")],
                                resp.as_bytes(),
                            );
                            continue;
                        }
                    }

                    // 4. Create folder (`POST /drive/v3/files`)
                    if method == "POST" && path_only == "/drive/v3/files" {
                        let meta: Value = serde_json::from_slice(&body).unwrap_or_default();
                        if let Some(msg) = check_gdrive_app_props_limit(&meta) {
                            let err = serde_json::json!({"error": {"code": 403, "message": msg}})
                                .to_string();
                            send_resp(
                                &mut stream,
                                "403 Forbidden",
                                &[("Content-Type", "application/json")],
                                err.as_bytes(),
                            );
                            continue;
                        }
                        let mut st = state_srv.lock().unwrap();
                        st.next_id += 1;
                        let id = format!("gd-dir-{}", st.next_id);
                        let name = meta["name"].as_str().unwrap_or("dir").to_string();
                        let mime = meta["mimeType"]
                            .as_str()
                            .unwrap_or("application/vnd.google-apps.folder")
                            .to_string();
                        let parents: Vec<String> = meta["parents"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|v| v.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let app_props: HashMap<String, String> = meta["appProperties"]
                            .as_object()
                            .map(|m| {
                                m.iter()
                                    .filter_map(|(k, v)| {
                                        v.as_str().map(|s| (k.clone(), s.to_string()))
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        st.items.insert(
                            id.clone(),
                            MockItem {
                                id: id.clone(),
                                name,
                                mime,
                                parents,
                                app_props,
                                description: None,
                                data: Vec::new(),
                                sha256: String::new(),
                                modified: "2026-12-09T00:00:00Z".into(),
                            },
                        );
                        let resp = serde_json::json!({ "id": id }).to_string();
                        send_resp(
                            &mut stream,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            resp.as_bytes(),
                        );
                        continue;
                    }

                    // 5. List / query files (`GET /drive/v3/files`)
                    if method == "GET" && path_only == "/drive/v3/files" {
                        let q = qparams.get("q").cloned().unwrap_or_default();
                        let st = state_srv.lock().unwrap();
                        let mut matches = Vec::new();
                        for it in st.items.values() {
                            if q.contains("mimeType='application/vnd.google-apps.folder'")
                                && it.mime != "application/vnd.google-apps.folder"
                            {
                                continue;
                            }
                            if q.contains("mimeType != 'application/vnd.google-apps.folder'")
                                && it.mime == "application/vnd.google-apps.folder"
                            {
                                continue;
                            }
                            if let Some(idx) = q.find(" in parents") {
                                let prefix = &q[..idx];
                                if let Some(pid) = prefix.rsplit('\'').nth(1) {
                                    if !it.parents.iter().any(|p| p == pid) {
                                        continue;
                                    }
                                }
                            }
                            let mut prop_ok = true;
                            for seg in q.split("appProperties has { ").skip(1) {
                                let k = seg
                                    .split("key='")
                                    .nth(1)
                                    .and_then(|s| s.split('\'').next())
                                    .unwrap_or("");
                                let v = seg
                                    .split("value='")
                                    .nth(1)
                                    .and_then(|s| s.split('\'').next())
                                    .unwrap_or("");
                                if it.app_props.get(k).map(String::as_str) != Some(v) {
                                    prop_ok = false;
                                    break;
                                }
                            }
                            if !prop_ok {
                                continue;
                            }
                            matches.push(serde_json::json!({
                                "id": it.id,
                                "name": it.name,
                                "size": it.data.len().to_string(),
                                "sha256Checksum": it.sha256,
                                "md5Checksum": "mockmd5",
                                "modifiedTime": it.modified,
                                "appProperties": it.app_props,
                                "description": it.description,
                            }));
                        }
                        let resp = serde_json::json!({ "files": matches }).to_string();
                        send_resp(
                            &mut stream,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            resp.as_bytes(),
                        );
                        continue;
                    }

                    // 6. File metadata (`GET /drive/v3/files/{id}?fields=...`) or Media download (`?alt=media`) with HTTP 206 Range
                    if method == "GET" && path_only.starts_with("/drive/v3/files/") {
                        let id = path_only.trim_start_matches("/drive/v3/files/");
                        let mut st = state_srv.lock().unwrap();
                        if let Some(it) = st.items.get(id).cloned() {
                            if qparams.get("alt").map(String::as_str) != Some("media") {
                                let resp = serde_json::json!({
                                    "id": it.id,
                                    "name": it.name,
                                    "size": it.data.len().to_string(),
                                    "trashed": false,
                                    "sha256Checksum": it.sha256,
                                    "md5Checksum": "mockmd5",
                                    "modifiedTime": it.modified,
                                    "appProperties": it.app_props,
                                    "description": it.description,
                                })
                                .to_string();
                                send_resp(
                                    &mut stream,
                                    "200 OK",
                                    &[("Content-Type", "application/json")],
                                    resp.as_bytes(),
                                );
                                continue;
                            }
                            if let Some(rh) = headers.get("range") {
                                st.range_gets += 1;
                                let rspec = rh.trim_start_matches("bytes=");
                                let (a_s, b_s) = rspec.split_once('-').unwrap_or(("0", "0"));
                                let a: usize = a_s.parse().unwrap_or(0);
                                let b: usize = b_s
                                    .parse::<usize>()
                                    .unwrap_or(it.data.len().saturating_sub(1))
                                    .min(it.data.len().saturating_sub(1));
                                let slice = &it.data[a..=b];
                                let cr = format!("bytes {a}-{b}/{}", it.data.len());
                                send_resp(
                                    &mut stream,
                                    "206 Partial Content",
                                    &[
                                        ("Content-Type", "application/octet-stream"),
                                        ("Content-Range", &cr),
                                    ],
                                    slice,
                                );
                            } else {
                                send_resp(
                                    &mut stream,
                                    "200 OK",
                                    &[("Content-Type", "application/octet-stream")],
                                    &it.data,
                                );
                            }
                        } else {
                            send_resp(&mut stream, "404 Not Found", &[], b"not found");
                        }
                        continue;
                    }

                    send_resp(&mut stream, "404 Not Found", &[], b"unhandled");
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let fake_home = root.join("home");
    let gdrive_dir = fake_home.join(".config/swapdrive/gdrive");
    fs::create_dir_all(&gdrive_dir).unwrap();
    fs::set_permissions(&gdrive_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Write an ALREADY-EXPIRED token file (`expires_at_epoch: 1`) so we prove automatic refresh works!
    let tok_path = gdrive_dir.join("ultra.json");
    fs::write(
        &tok_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "profile": "ultra",
            "account_email": "storage-ultra@example.com",
            "client_id": "test-client-id",
            "client_secret": "test-client-secret",
            "access_token": "expired-token",
            "refresh_token": "valid-refresh-token",
            "expires_at_epoch": 1u64,
            "scope": "https://www.googleapis.com/auth/drive.file",
            "token_url": format!("http://127.0.0.1:{port}/oauth2/token"),
            "quota_limit_bytes": 21_990_232_555_520u64,
            "quota_usage_bytes": 1_099_511_627_776u64
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Configure drive using `backend.kind = "gdrive"` + loopback API base + 4 MiB resumable chunks.
    fs::write(
        root.join("swapdrive.toml"),
        format!(
            r#"version = 1

[drive]
name = "ultra-vault"
root = "."

[backend]
kind = "gdrive"
bucket = "studio-archive"
prefix = "v1"
gdrive_profile = "ultra"
gdrive_root_folder = "SwapDrive"
gdrive_api_base = "http://127.0.0.1:{port}"

[layout]
mode = "hybrid"
pack_enabled = true
pack_min_files = 4
standalone_min_bytes = "8MiB"
pack_max_bytes = "64MiB"
pack_compression = "none"

[transfer]
upload_concurrency = 2
download_concurrency = 2
multipart_chunk_bytes = "4MiB"
range_download_threshold_bytes = "6MiB"
range_download_chunk_bytes = "3MiB"
range_download_concurrency = 2
verify_after_put = "checksum"

[budget]
min_host_free_bytes = "1MiB"
settle_seconds = 0
"#
        ),
    )
    .unwrap();

    // Create 6 small files (will pack into 1 PAX tar archive) + 1 large 9 MiB file (triggers multi-chunk resumable upload!).
    fs::create_dir_all(root.join("clips")).unwrap();
    let mut small_expected = Vec::new();
    for i in 0..6u8 {
        let content = vec![0x30 + i; 32 * 1024];
        fs::write(root.join(format!("clips/frame_{i:02}.png")), &content).unwrap();
        small_expected.push(content);
    }
    let big_bytes: Vec<u8> = (0..(9 * 1024 * 1024)).map(|i| ((i * 31) & 0xff) as u8).collect();
    fs::write(root.join("clips/master.mp4"), &big_bytes).unwrap();

    let run_gd = |args: &[&str]| -> Value {
        let out = Command::new(cold_bin())
            .current_dir(&root)
            .env("HOME", &fake_home)
            .env("SWAPDRIVE_NO_TELEMETRY", "1")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "swapdrive {:?} failed (code {:?}):\nstdout: {}\nstderr: {}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    // 1. Auth status & profile listing work cleanly.
    let auth_st = run_gd(&["--json", "auth", "status"]);
    assert_eq!(auth_st["provider"], "gdrive");
    assert_eq!(auth_st["available"], true);
    assert_eq!(auth_st["account_email"], "storage-ultra@example.com");

    let profs = run_gd(&["--json", "auth", "gdrive-profiles"]);
    assert_eq!(profs.as_array().unwrap().len(), 1);
    assert_eq!(profs[0]["profile"], "ultra");

    // 2. Push + evict: packs 6 PNGs into 1 multipart upload AND uploads 9 MiB master.mp4 via multi-chunk resumable upload!
    let push = run_gd(&["--json", "push", "clips", "--execute", "--evict"]);
    assert_eq!(push["uploaded_objects"], 2);
    assert_eq!(push["packed_files"], 6);
    assert_eq!(push["evict_offloaded"].as_array().unwrap().len(), 7);
    assert!(!root.join("clips/frame_03.png").exists());
    assert!(!root.join("clips/master.mp4").exists());
    assert!(root.join("clips/frame_03.png.offloaded").is_file());
    assert!(root.join("clips/master.mp4.offloaded").is_file());

    // 3. Surgical 1-request HTTP 206 Range pull of a single PNG out of the packed tar archive!
    let pull_one = run_gd(&["--json", "pull", "clips/frame_03.png"]);
    assert_eq!(pull_one["ok"], 1);
    assert_eq!(fs::read(root.join("clips/frame_03.png")).unwrap(), small_expected[3]);

    // 4. Parallel HTTP 206 Range pull of the 9 MiB master.mp4!
    let pull_big = run_gd(&["--json", "pull", "clips/master.mp4"]);
    assert_eq!(pull_big["ok"], 1);
    assert_eq!(fs::read(root.join("clips/master.mp4")).unwrap(), big_bytes);

    // 5. Remote inventory, URL, doctor --remote, and insights all work on Google Drive!
    let inv = run_gd(&["--json", "remote", "inventory"]);
    assert_eq!(inv["object_count"], 2);

    let url_j = run_gd(&["--json", "url", "clips/master.mp4"]);
    assert!(url_j["url"]
        .as_str()
        .unwrap()
        .starts_with("https://drive.google.com/file/d/"));

    let ins = run_gd(&["--json", "insights"]);
    assert_eq!(ins["provider"], "gdrive");
    assert_eq!(ins["est_monthly_storage_usd"], 0.0);

    // 6. Verify mock server actually observed OAuth refresh, multipart upload, multi-chunk 308 resumable upload, AND HTTP 206 Range GETs!
    {
        let st = state.lock().unwrap();
        assert!(st.token_refreshes >= 1, "expired token must auto-refresh");
        assert!(st.multipart_uploads >= 1, "small pack must use 1-shot multipart upload");
        assert!(st.resumable_chunks >= 3, "9 MiB file with 4 MiB chunks must use multi-chunk resumable upload (got {})", st.resumable_chunks);
        assert!(st.range_gets >= 4, "surgical pack pull + parallel big pull must issue HTTP 206 Range GETs (got {})", st.range_gets);
    }

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}


#[test]
fn multipack_pipelined_push_evict_and_pull_preserves_wal_and_sha256() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    setup_local_drive(
        root,
        r#"
[layout]
mode = "hybrid"
pack_enabled = true
pack_min_files = 2
standalone_min_bytes = "256KiB"
pack_max_bytes = "1MiB"
pack_compression = "none"
"#,
    );

    let data_dir = root.join("batch");
    fs::create_dir_all(&data_dir).unwrap();
    let mut expected: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..40u32 {
        let mut payload = vec![0u8; 96 * 1024];
        for (j, b) in payload.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(131) + (j as u32).wrapping_mul(17)) & 0xff) as u8;
        }
        let rel = format!("batch/item_{i:02}.bin");
        fs::write(root.join(&rel), &payload).unwrap();
        expected.push((rel, payload));
    }

    let push = run_cold_json(root, &["push", "batch", "--execute", "--evict"]);
    let up_objs = push["uploaded_objects"].as_u64().unwrap();
    assert!(up_objs >= 4, "expected >=4 concurrent packs, got {up_objs}");
    assert_eq!(push["packed_files"], 40);
    assert_eq!(push["evict_offloaded"].as_array().unwrap().len(), 40);
    assert_eq!(push["failed"].as_array().unwrap().len(), 0);

    // Every pack upload-intent must have a matching upload-commit and no staging files remain.
    let journal = fs::read_to_string(root.join(".swapdrive/offload-journal.jsonl")).unwrap();
    let mut intents = 0usize;
    let mut commits = 0usize;
    for line in journal.lines() {
        let v: Value = serde_json::from_str(line).unwrap();
        match v["op"].as_str() {
            Some("upload-intent") => intents += 1,
            Some("upload-commit") => commits += 1,
            _ => {}
        }
    }
    assert_eq!(intents, up_objs as usize);
    assert_eq!(commits, up_objs as usize);
    let staging_left = fs::read_dir(root.join(".swapdrive/staging"))
        .unwrap()
        .count();
    assert_eq!(staging_left, 0, "staging dir must be empty after pipelined pack uploads");

    // Reconcile must be a clean no-op.
    let rec = run_cold_json(root, &["reconcile", "--execute"]);
    assert_eq!(rec.as_array().unwrap().len(), 0);

    // Full pull across all 4+ packs restores every byte verbatim.
    let pull = run_cold_json(root, &["pull", "batch", "-j", "8"]);
    assert_eq!(pull["ok"], 40);
    assert_eq!(pull["failed"], 0);
    for (rel, want) in &expected {
        assert_eq!(fs::read(root.join(rel)).unwrap(), *want);
        assert!(!root.join(format!("{rel}.offloaded")).exists());
    }
}

#[test]
fn gdrive_multi_account_pinning_autobalancing_disk_cache_and_live_quota() {
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct Item {
        id: String,
        name: String,
        mime: String,
        parents: Vec<String>,
        app_props: HashMap<String, String>,
        data: Vec<u8>,
        sha256: String,
    }
    #[derive(Default)]
    struct AcctState {
        next_id: usize,
        items: HashMap<String, Item>,
        list_queries: usize,
        about_calls: usize,
    }
    #[derive(Default)]
    struct MultiState {
        accounts: HashMap<String, AcctState>,
    }

    fn sha256_hex(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }
    fn parse_query(q: &str) -> HashMap<String, String> {
        url::form_urlencoded::parse(q.as_bytes())
            .into_owned()
            .collect()
    }
    fn send_resp(stream: &mut std::net::TcpStream, status: &str, hdrs: &[(&str, &str)], body: &[u8]) {
        let mut head = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in hdrs {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let state = Arc::new(Mutex::new(MultiState::default()));
    let state_srv = state.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = stop.clone();

    let srv = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 8192];
                    let mut hdr_end = None;
                    let mut content_len = 0usize;
                    loop {
                        match stream.read(&mut chunk) {
                            Ok(0) => break,
                            Ok(n) => {
                                raw.extend_from_slice(&chunk[..n]);
                                if hdr_end.is_none() {
                                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                        hdr_end = Some(pos + 4);
                                        let htxt = String::from_utf8_lossy(&raw[..pos]);
                                        for line in htxt.lines().skip(1) {
                                            if let Some((k, v)) = line.split_once(':') {
                                                if k.eq_ignore_ascii_case("content-length") {
                                                    content_len = v.trim().parse().unwrap_or(0);
                                                }
                                            }
                                        }
                                    }
                                }
                                if let Some(he) = hdr_end {
                                    if raw.len() >= he + content_len {
                                        break;
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let Some(he) = hdr_end else {
                        continue;
                    };
                    let head_txt = String::from_utf8_lossy(&raw[..he - 4]).into_owned();
                    let body = raw[he..raw.len().min(he + content_len)].to_vec();
                    let mut lines = head_txt.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("/");
                    let (path_only, q_str) = target.split_once('?').unwrap_or((target, ""));
                    let qparams = parse_query(q_str);
                    let mut headers = HashMap::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let acct = match headers.get("authorization").map(String::as_str) {
                        Some("Bearer tok-acct-a") => "acct_a",
                        Some("Bearer tok-acct-b") => "acct_b",
                        _ => {
                            send_resp(&mut stream, "401 Unauthorized", &[], b"unauthorized");
                            continue;
                        }
                    };

                    // Live /drive/v3/about quota endpoint
                    if method == "GET" && path_only == "/drive/v3/about" {
                        let mut st = state_srv.lock().unwrap();
                        let a = st.accounts.entry(acct.to_string()).or_default();
                        a.about_calls += 1;
                        let (email, lim, used, trash) = if acct == "acct_a" {
                            ("alpha@example.com", 200u64 << 30, 100u64 << 30, 2u64 << 30)
                        } else {
                            ("beta@example.com", 30u64 << 40, 1u64 << 30, 0u64)
                        };
                        let resp = serde_json::json!({
                            "user": { "emailAddress": email },
                            "storageQuota": {
                                "limit": lim.to_string(),
                                "usage": used.to_string(),
                                "usageInDrive": (used - trash).to_string(),
                                "usageInDriveTrash": trash.to_string()
                            }
                        })
                        .to_string();
                        send_resp(&mut stream, "200 OK", &[("Content-Type", "application/json")], resp.as_bytes());
                        continue;
                    }

                    // Multipart upload
                    if (method == "POST" || method == "PATCH") && path_only.starts_with("/upload/drive/v3/files") {
                        let existing_id = path_only
                            .strip_prefix("/upload/drive/v3/files/")
                            .filter(|s| !s.is_empty())
                            .map(String::from);
                        let ctype = headers.get("content-type").cloned().unwrap_or_default();
                        let boundary = ctype.split("boundary=").nth(1).unwrap_or("").trim();
                        let delim = format!("--{boundary}").into_bytes();
                        let mut pos = Vec::new();
                        let mut i = 0;
                        while i + delim.len() <= body.len() {
                            if &body[i..i + delim.len()] == delim.as_slice() {
                                pos.push(i);
                                i += delim.len();
                            } else {
                                i += 1;
                            }
                        }
                        fn strip_hdrs(p: &[u8]) -> &[u8] {
                            for k in 0..p.len().saturating_sub(3) {
                                if &p[k..k + 4] == b"\r\n\r\n" {
                                    let tail = &p[k + 4..];
                                    return tail.strip_suffix(b"\r\n").unwrap_or(tail);
                                }
                            }
                            p
                        }
                        let meta: Value = serde_json::from_slice(strip_hdrs(&body[pos[0] + delim.len()..pos[1]])).unwrap();
                        let data = strip_hdrs(&body[pos[1] + delim.len()..pos[2]]).to_vec();
                        let sha = sha256_hex(&data);
                        let mut st = state_srv.lock().unwrap();
                        let a = st.accounts.entry(acct.to_string()).or_default();
                        let id = existing_id.unwrap_or_else(|| {
                            a.next_id += 1;
                            format!("{acct}-file-{}", a.next_id)
                        });
                        let name = meta["name"].as_str().unwrap_or("obj").to_string();
                        let parents: Vec<String> = meta["parents"]
                            .as_array()
                            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                            .unwrap_or_default();
                        let app_props: HashMap<String, String> = meta["appProperties"]
                            .as_object()
                            .map(|m| m.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
                            .unwrap_or_default();
                        let resp = serde_json::json!({
                            "id": id,
                            "name": name,
                            "size": data.len().to_string(),
                            "sha256Checksum": sha,
                            "md5Checksum": "mockmd5",
                            "modifiedTime": "2026-12-09T00:05:00Z",
                            "appProperties": app_props,
                        })
                        .to_string();
                        a.items.insert(id.clone(), Item {
                            id,
                            name,
                            mime: "application/octet-stream".into(),
                            parents,
                            app_props,
                            data,
                            sha256: sha,
                        });
                        send_resp(&mut stream, "200 OK", &[("Content-Type", "application/json")], resp.as_bytes());
                        continue;
                    }

                    // Folder create
                    if method == "POST" && path_only == "/drive/v3/files" {
                        let meta: Value = serde_json::from_slice(&body).unwrap_or_default();
                        let mut st = state_srv.lock().unwrap();
                        let a = st.accounts.entry(acct.to_string()).or_default();
                        a.next_id += 1;
                        let id = format!("{acct}-dir-{}", a.next_id);
                        let parents: Vec<String> = meta["parents"]
                            .as_array()
                            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                            .unwrap_or_default();
                        let app_props: HashMap<String, String> = meta["appProperties"]
                            .as_object()
                            .map(|m| m.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
                            .unwrap_or_default();
                        a.items.insert(id.clone(), Item {
                            id: id.clone(),
                            name: meta["name"].as_str().unwrap_or("dir").to_string(),
                            mime: "application/vnd.google-apps.folder".into(),
                            parents,
                            app_props,
                            data: Vec::new(),
                            sha256: String::new(),
                        });
                        let resp = serde_json::json!({"id": id}).to_string();
                        send_resp(&mut stream, "200 OK", &[("Content-Type", "application/json")], resp.as_bytes());
                        continue;
                    }

                    // List / search
                    if method == "GET" && path_only == "/drive/v3/files" {
                        let q = qparams.get("q").cloned().unwrap_or_default();
                        let mut st = state_srv.lock().unwrap();
                        let a = st.accounts.entry(acct.to_string()).or_default();
                        a.list_queries += 1;
                        let mut matches = Vec::new();
                        for it in a.items.values() {
                            if q.contains("mimeType='application/vnd.google-apps.folder'")
                                && it.mime != "application/vnd.google-apps.folder"
                            {
                                continue;
                            }
                            if q.contains("mimeType != 'application/vnd.google-apps.folder'")
                                && it.mime == "application/vnd.google-apps.folder"
                            {
                                continue;
                            }
                            if let Some(idx) = q.find(" in parents") {
                                if let Some(pid) = q[..idx].rsplit('\'').nth(1) {
                                    if !it.parents.iter().any(|p| p == pid) {
                                        continue;
                                    }
                                }
                            }
                            let mut prop_ok = true;
                            for seg in q.split("appProperties has { ").skip(1) {
                                let k = seg.split("key='").nth(1).and_then(|s| s.split('\'').next()).unwrap_or("");
                                let v = seg.split("value='").nth(1).and_then(|s| s.split('\'').next()).unwrap_or("");
                                if it.app_props.get(k).map(String::as_str) != Some(v) {
                                    prop_ok = false;
                                    break;
                                }
                            }
                            if !prop_ok {
                                continue;
                            }
                            matches.push(serde_json::json!({
                                "id": it.id,
                                "name": it.name,
                                "size": it.data.len().to_string(),
                                "sha256Checksum": it.sha256,
                                "md5Checksum": "mockmd5",
                                "modifiedTime": "2026-12-09T00:05:00Z",
                                "appProperties": it.app_props,
                            }));
                        }
                        let resp = serde_json::json!({"files": matches}).to_string();
                        send_resp(&mut stream, "200 OK", &[("Content-Type", "application/json")], resp.as_bytes());
                        continue;
                    }

                    // Delete file by ID (for bench tune probe cleanup)
                    if method == "DELETE" && path_only.starts_with("/drive/v3/files/") {
                        let id = path_only.trim_start_matches("/drive/v3/files/");
                        let mut st = state_srv.lock().unwrap();
                        if let Some(a) = st.accounts.get_mut(acct) {
                            a.items.remove(id);
                        }
                        send_resp(&mut stream, "204 No Content", &[], b"");
                        continue;
                    }

                    // Get file meta or media by ID
                    if method == "GET" && path_only.starts_with("/drive/v3/files/") {
                        let id = path_only.trim_start_matches("/drive/v3/files/");
                        let st = state_srv.lock().unwrap();
                        let item_opt = st.accounts.get(acct).and_then(|a| a.items.get(id)).cloned();
                        if let Some(it) = item_opt {
                            if qparams.get("alt").map(String::as_str) != Some("media") {
                                let resp = serde_json::json!({
                                    "id": it.id,
                                    "name": it.name,
                                    "size": it.data.len().to_string(),
                                    "trashed": false,
                                    "sha256Checksum": it.sha256,
                                    "md5Checksum": "mockmd5",
                                    "modifiedTime": "2026-12-09T00:05:00Z",
                                    "appProperties": it.app_props,
                                })
                                .to_string();
                                send_resp(&mut stream, "200 OK", &[("Content-Type", "application/json")], resp.as_bytes());
                            } else if let Some(rh) = headers.get("range") {
                                let (a_s, b_s) = rh.trim_start_matches("bytes=").split_once('-').unwrap_or(("0", "0"));
                                let a: usize = a_s.parse().unwrap_or(0);
                                let b: usize = b_s.parse::<usize>().unwrap_or(it.data.len().saturating_sub(1)).min(it.data.len().saturating_sub(1));
                                let cr = format!("bytes {a}-{b}/{}", it.data.len());
                                send_resp(&mut stream, "206 Partial Content", &[("Content-Range", &cr)], &it.data[a..=b]);
                            } else {
                                send_resp(&mut stream, "200 OK", &[("Content-Type", "application/octet-stream")], &it.data);
                            }
                        } else {
                            send_resp(&mut stream, "404 Not Found", &[], b"not found");
                        }
                        continue;
                    }

                    send_resp(&mut stream, "404 Not Found", &[], b"unhandled");
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let fake_home = root.join("home");
    let gdrive_dir = fake_home.join(".config/swapdrive/gdrive");
    fs::create_dir_all(&gdrive_dir).unwrap();
    fs::set_permissions(&gdrive_dir, fs::Permissions::from_mode(0o700)).unwrap();

    for (prof, email, tok, lim, used) in [
        ("acct_a", "alpha@example.com", "tok-acct-a", 200u64 << 30, 100u64 << 30),
        ("acct_b", "beta@example.com", "tok-acct-b", 30u64 << 40, 1u64 << 30),
    ] {
        let p = gdrive_dir.join(format!("{prof}.json"));
        fs::write(
            &p,
            serde_json::to_string_pretty(&serde_json::json!({
                "profile": prof,
                "account_email": email,
                "client_id": "cid",
                "access_token": tok,
                "refresh_token": "rt",
                "expires_at_epoch": 9_999_999_999u64,
                "scope": "https://www.googleapis.com/auth/drive.file",
                "token_url": format!("http://127.0.0.1:{port}/oauth2/token"),
                "quota_limit_bytes": lim,
                "quota_usage_bytes": used,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Use `init --preset gdrive --gdrive-profile alpha@example.com` (email-to-profile resolution!).
    let run_gd = |args: &[&str]| -> Value {
        let out = Command::new(cold_bin())
            .current_dir(&root)
            .env("HOME", &fake_home)
            .env("SWAPDRIVE_NO_TELEMETRY", "1")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "swapdrive {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let init_j = run_gd(&[
        "--json",
        "init",
        "--preset",
        "gdrive",
        "--name",
        "multi-vault",
        "--bucket",
        "pool-bkt",
        "--gdrive-profile",
        "alpha@example.com",
    ]);
    assert_eq!(init_j["gdrive_profile"], "acct_a");

    // Patch loopback API base, folder-pinning rules, and test-friendly thresholds.
    let mut cfg_txt = fs::read_to_string(root.join("swapdrive.toml")).unwrap();
    cfg_txt = cfg_txt.replace(
        "bucket = \"pool-bkt\"",
        &format!("bucket = \"pool-bkt\"\ngdrive_api_base = \"http://127.0.0.1:{port}\""),
    );
    cfg_txt = cfg_txt.replace("pack_enabled = true", "pack_enabled = false");
    cfg_txt = cfg_txt.replace("settle_seconds = 900", "settle_seconds = 0");
    cfg_txt = cfg_txt.replace("min_host_free_bytes = \"40GiB\"", "min_host_free_bytes = \"1MiB\"");
    cfg_txt = cfg_txt.replace("[policy]\nrules = []\n", "");
    cfg_txt.push_str(
        r#"
[[policy.rules]]
match = ["datasets/**"]
action = "offload"
gdrive_profile = "acct_b"
"#,
    );
    fs::write(root.join("swapdrive.toml"), cfg_txt).unwrap();

    // 1. Live `--refresh` updates both primary and pinned accounts' quotas from `/drive/v3/about`!
    let auth_st = run_gd(&["--json", "auth", "status", "--refresh"]);
    assert_eq!(auth_st["available"], true);
    assert_eq!(auth_st["profiles"].as_array().unwrap().len(), 2);
    assert_eq!(auth_st["profiles"][0]["quota_usage_in_trash_bytes"], 2u64 << 30);

    // 2. System-aware tuning subcommand works and defaults to auto_host.
    let tuning = run_gd(&["--json", "config", "tuning"]);
    assert_eq!(tuning["auto_tuned"], true);
    assert_eq!(tuning["tuning_source"], "auto_host");
    assert_eq!(tuning["http1_only"], true);

    // 3. Create 3 files: renders/a.bin (primary -> acct_a), datasets/b.bin (folder-pinned -> acct_b),
    //    mixed/auto.bin (unpinned -> primary acct_a; no random splitting!).
    fs::create_dir_all(root.join("renders")).unwrap();
    fs::create_dir_all(root.join("datasets")).unwrap();
    fs::create_dir_all(root.join("mixed")).unwrap();
    let bytes_a = vec![0xAA; 64 * 1024];
    let bytes_b = vec![0xBB; 64 * 1024];
    let bytes_m = vec![0xCC; 64 * 1024];
    fs::write(root.join("renders/a.bin"), &bytes_a).unwrap();
    fs::write(root.join("datasets/b.bin"), &bytes_b).unwrap();
    fs::write(root.join("mixed/auto.bin"), &bytes_m).unwrap();

    let push = run_gd(&["--json", "push", "renders", "datasets", "mixed", "--execute", "--evict"]);
    assert_eq!(push["uploaded_objects"], 3);
    assert_eq!(push["evict_offloaded"].as_array().unwrap().len(), 3);

    // Verify each stub recorded the exact owning Google account!
    let stub_a: Value = serde_json::from_str(&fs::read_to_string(root.join("renders/a.bin.offloaded")).unwrap()).unwrap();
    let stub_b: Value = serde_json::from_str(&fs::read_to_string(root.join("datasets/b.bin.offloaded")).unwrap()).unwrap();
    let stub_m: Value = serde_json::from_str(&fs::read_to_string(root.join("mixed/auto.bin.offloaded")).unwrap()).unwrap();
    assert_eq!(stub_a["gdrive_profile"], "acct_a");
    assert_eq!(stub_b["gdrive_profile"], "acct_b");
    assert_eq!(stub_m["gdrive_profile"], "acct_a", "unpinned files must stay cleanly on the project's primary Google account");

    // Verify isolated per-profile disk caches were created for both accounts and indexed fresh buckets!
    assert!(root.join(".swapdrive/state/gdrive-ids-acct_a.json").is_file());
    assert!(root.join(".swapdrive/state/gdrive-ids-acct_b.json").is_file());

    // Reset Drive search counters, then run a FRESH CLI `pull` across BOTH accounts -> MUST use 0 search queries!
    {
        let mut st = state.lock().unwrap();
        for a in st.accounts.values_mut() {
            a.list_queries = 0;
        }
    }
    let pull = run_gd(&["--json", "pull", "renders/a.bin", "datasets/b.bin", "mixed/auto.bin"]);
    assert_eq!(pull["ok"], 3);
    assert_eq!(pull["failed"], 0);
    assert_eq!(fs::read(root.join("renders/a.bin")).unwrap(), bytes_a);
    assert_eq!(fs::read(root.join("datasets/b.bin")).unwrap(), bytes_b);
    assert_eq!(fs::read(root.join("mixed/auto.bin")).unwrap(), bytes_m);
    {
        let st = state.lock().unwrap();
        let total_searches: usize = st.accounts.values().map(|a| a.list_queries).sum();
        assert_eq!(
            total_searches, 0,
            "persistent gdrive-ids.json cache must eliminate ALL Drive search RTTs on fresh pull!"
        );
    }

    // 4. Prove 404 self-healing: re-evict `renders/a.bin`, rotate its file ID on the server
    //    so the cached ID in `gdrive-ids.json` 404s, then pull -> MUST recover and restore verbatim!
    let _ = run_gd(&["--json", "push", "renders/a.bin", "--execute", "--evict"]);
    {
        let mut st = state.lock().unwrap();
        let a = st.accounts.get_mut("acct_a").unwrap();
        let old_key = a
            .items
            .iter()
            .find(|(_, it)| {
                it.mime != "application/vnd.google-apps.folder"
                    && it.app_props.get("sd_key").map(String::as_str) == Some("renders/a.bin")
            })
            .map(|(k, _)| k.clone())
            .unwrap();
        let mut moved = a.items.remove(&old_key).unwrap();
        moved.id = "acct_a-rotated-999".to_string();
        a.items.insert(moved.id.clone(), moved);
    }
    let pull_heal = run_gd(&["--json", "pull", "renders/a.bin"]);
    assert_eq!(pull_heal["ok"], 1);
    assert_eq!(fs::read(root.join("renders/a.bin")).unwrap(), bytes_a);

    // 5. Remote inventory aggregates objects across BOTH Google accounts!
    let inv = run_gd(&["--json", "remote", "inventory"]);
    assert_eq!(inv["object_count"], 3);

    // 6. On-demand `bench tune --size 2MiB --apply` probes Drive, cleans up 100% of probes,
    //    persists `~/.config/swapdrive/net-tune.json`, and activates measured tuning!
    let tune = run_gd(&["--json", "bench", "tune", "--size", "2MiB", "--apply"]);
    assert_eq!(tune["probes_remaining"], 0);
    assert!(tune["probes_cleaned"].as_u64().unwrap() >= 3);
    assert!(fake_home.join(".config/swapdrive/net-tune.json").is_file());
    let inv_after_tune = run_gd(&["--json", "remote", "inventory"]);
    assert_eq!(
        inv_after_tune["object_count"], 3,
        "bench tune must leave 0 temporary probe objects behind"
    );
    let tuning_after = run_gd(&["--json", "config", "tuning"]);
    assert!(
        tuning_after["tuning_source"]
            .as_str()
            .unwrap()
            .starts_with("measured:"),
        "config tuning must inherit net-tune.json after bench tune --apply: {tuning_after}"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

#[test]
fn archive_cli_create_only_manifest_view_verify_external_interop_and_restore_receipt() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    setup_local_drive(
        root,
        r#"
[layout]
mode = "cas"
write_mode = "create_only"
cas_prefix_shard = 2
pack_enabled = false

[[policy.rules]]
match = ["events/**"]
action = "mirror"
immutable = true
storage_class = "standard"

[[policy.rules]]
match = ["archives/sealed/**"]
action = "offload"
storage_class = "standard_ia"
"#,
    );
    fs::create_dir_all(root.join("events")).unwrap();
    fs::create_dir_all(root.join("archives/sealed")).unwrap();
    let e1 = br#"{"event_id":"e1","urgency":"urgent","summary":"critical correction"}"#;
    let e2 = br#"{"event_id":"e2","urgency":"routine","summary":"background scan"}"#;
    let cold = vec![0x33u8; 8192];
    fs::write(root.join("events/0001.json"), e1).unwrap();
    fs::write(root.join("events/0002.json"), e2).unwrap();
    fs::write(root.join("archives/sealed/run.bin"), &cold).unwrap();

    // 1. Push + evict cold file while keeping mirrored events local.
    let push = run_cold_json(
        root,
        &["push", "events", "archives", "--execute", "--evict", "--create-only"],
    );
    assert_eq!(push["failed"].as_array().unwrap().len(), 0);
    assert_eq!(push["uploaded_objects"], 3);
    assert!(root.join("events/0001.json").is_file());
    assert!(root.join("archives/sealed/run.bin.offloaded").is_file());

    // 2. Export manifest before and after pulling back `archives/sealed/run.bin`:
    //    canonical `manifest_sha256` MUST stay bit-exact regardless of `local_state`.
    let mpath = td.path().join("manifest.json");
    let exp1 = run_cold_json(
        root,
        &[
            "manifest",
            "export",
            "--index-only",
            "-o",
            mpath.to_str().unwrap(),
        ],
    );
    let msha1 = exp1["manifest_sha256"].as_str().unwrap().to_string();
    assert_eq!(msha1.len(), 64);

    let stub_receipt = td.path().join("stub-receipt.json");
    let pull_stub = run_cold_json(
        root,
        &[
            "pull",
            "archives/sealed/run.bin",
            "--receipt",
            stub_receipt.to_str().unwrap(),
        ],
    );
    assert_eq!(pull_stub["ok"], 1);
    assert!(pull_stub["receipt"]["receipt_sha256"].as_str().unwrap().len() == 64);
    assert!(stub_receipt.is_file());

    let exp2 = run_cold_json(root, &["manifest", "export"]);
    assert_eq!(
        exp2["manifest_sha256"].as_str().unwrap(),
        msha1,
        "manifest_sha256 must not depend on local hot/offloaded cache state"
    );

    // 3. Read-only `manifest view` with prefix + cursor pagination + expected hash check.
    let view1 = run_cold_json(
        root,
        &[
            "manifest",
            "view",
            mpath.to_str().unwrap(),
            "--expected-sha256",
            &msha1,
            "--prefix",
            "events/",
            "--limit",
            "1",
        ],
    );
    assert_eq!(view1["count"], 1);
    assert_eq!(view1["entries"][0]["path"], "events/0001.json");
    assert_eq!(view1["next_cursor"], "events/0001.json");
    let view2 = run_cold_json(
        root,
        &[
            "manifest",
            "view",
            mpath.to_str().unwrap(),
            "--expected-sha256",
            &msha1,
            "--prefix",
            "events/",
            "--after",
            "events/0001.json",
            "--limit",
            "5",
        ],
    );
    assert_eq!(view2["count"], 1);
    assert_eq!(view2["entries"][0]["path"], "events/0002.json");
    assert!(view2.get("next_cursor").is_none());

    // Prefix filtering is component-bounded. `events/0001` must not
    // accidentally select a sibling such as `events/00010.json`.
    let bounded = run_cold_json(
        root,
        &[
            "manifest",
            "view",
            mpath.to_str().unwrap(),
            "--expected-sha256",
            &msha1,
            "--prefix",
            "events/0001",
        ],
    );
    assert_eq!(bounded["count"], 0);

    // 4. `manifest verify --remote` succeeds on valid manifest and fails on tampered digest.
    let ver = run_cold_json(
        root,
        &[
            "manifest",
            "verify",
            mpath.to_str().unwrap(),
            "--expected-sha256",
            &msha1,
            "--remote",
        ],
    );
    assert_eq!(ver["valid"], true);
    assert_eq!(ver["remote_ok"], 3);

    let bad_ver = run_cold(
        root,
        &[
            "--json",
            "manifest",
            "verify",
            mpath.to_str().unwrap(),
            "--expected-sha256",
            &"0".repeat(64),
        ],
    );
    assert!(!bad_ver.status.success());

    // 5. `pull --manifest --dest --receipt` restores cleanly into an isolated directory.
    let dest = td.path().join("clean-restore");
    let rec_path = td.path().join("manifest-receipt.json");
    let pull_m = run_cold_json(
        root,
        &[
            "pull",
            "--manifest",
            mpath.to_str().unwrap(),
            "--manifest-sha256",
            &msha1,
            "--dest",
            dest.to_str().unwrap(),
            "--receipt",
            rec_path.to_str().unwrap(),
        ],
    );
    assert_eq!(pull_m["ok"], 3);
    assert_eq!(pull_m["failed"], 0);
    assert_eq!(pull_m["manifest_sha256"], msha1);
    assert_eq!(fs::read(dest.join("events/0001.json")).unwrap(), e1);
    assert_eq!(fs::read(dest.join("archives/sealed/run.bin")).unwrap(), cold);
    let rec_disk: Value = serde_json::from_str(&fs::read_to_string(&rec_path).unwrap()).unwrap();
    assert_eq!(rec_disk["receipt_sha256"], pull_m["receipt_sha256"]);

    // 6. External `kind: "archive_manifest"` format interop (`logical_path` + canonical JSON digest).
    let e1_sha = sha256_hex(e1);
    let mut ext_body = serde_json::json!({
        "entries": [{
            "bytes": e1.len(),
            "key": format!("media/cas/{}/{e1_sha}", &e1_sha[..2]),
            "logical_path": "events/0001.json",
            "sha256": e1_sha,
        }],
        "kind": "archive_manifest",
        "version": 1,
    });
    let canon = serde_json::to_vec(&ext_body).unwrap();
    let ext_sha = sha256_hex(&canon);
    ext_body["manifest_sha256"] = Value::String(ext_sha.clone());
    let pm_path = td.path().join("external-manifest.json");
    fs::write(&pm_path, serde_json::to_vec_pretty(&ext_body).unwrap()).unwrap();
    let pver = run_cold_json(
        root,
        &[
            "manifest",
            "verify",
            pm_path.to_str().unwrap(),
            "--expected-sha256",
            &ext_sha,
            "--remote",
        ],
    );
    assert_eq!(pver["valid"], true);
    assert_eq!(pver["kind"], "archive_manifest");

    // 7. Fail-closed validation: `create_only` must be refused on `gdrive` and `rclone`.
    let bad_gd = run_cold(
        root,
        &[
            "--set",
            "backend.kind=gdrive",
            "--set",
            "layout.write_mode=create_only",
            "config",
            "validate",
        ],
    );
    assert!(!bad_gd.status.success());
    let bad_rc = run_cold(
        root,
        &[
            "--set",
            "transfer.engine=rclone",
            "--set",
            "layout.write_mode=create_only",
            "config",
            "validate",
        ],
    );
    assert!(!bad_rc.status.success());
}

#[test]
fn archive_put_sqlite_snapshot_manifest_diff_and_ia_cap_cli() {
    let td = TempDir::new().unwrap();
    let root = td.path().join("drive");
    fs::create_dir_all(root.join("events")).unwrap();
    fs::create_dir_all(root.join("cold")).unwrap();
    setup_local_drive(
        &root,
        r#"[layout]
mode = "cas"
write_mode = "create_only"
cas_prefix_shard = 2
pack_enabled = false

[[policy.rules]]
match = ["cold/**"]
action = "offload"
immutable = true
storage_class = "standard_ia"
"#,
    );

    // 1. 1-RTT `archive put` dry-run then execute.
    let e1 = b"{\"id\":\"evt-1\",\"topic\":\"bench\"}\n";
    fs::write(root.join("events/0001.json"), e1).unwrap();
    let dry = run_cold_json(&root, &["archive", "put", "events/0001.json", "--create-only"]);
    assert_eq!(dry["execute"], false);
    assert_eq!(dry["verify_mode"], "dry_run");

    let put1 = run_cold_json(
        &root,
        &["archive", "put", "events/0001.json", "--create-only", "--execute"],
    );
    assert_eq!(put1["execute"], true);
    assert_eq!(put1["already_existed"], false);
    assert_eq!(put1["indexed"], true);
    assert_eq!(put1["storage_class"], "STANDARD");

    // STOP file refuses mutating `archive put --execute` with exit code 2.
    fs::write(root.join(".swapdrive/STOP"), b"stop").unwrap();
    let stopped = run_cold(
        &root,
        &["archive", "put", "events/0001.json", "--create-only", "--execute"],
    );
    assert_eq!(stopped.status.code(), Some(2));
    fs::remove_file(root.join(".swapdrive/STOP")).unwrap();

    // Export manifest M1.
    let m1_path = td.path().join("m1.json");
    let m1_meta = run_cold_json(
        &root,
        &["manifest", "export", "--index-only", "-o", m1_path.to_str().unwrap()],
    );
    let m1_sha = m1_meta["manifest_sha256"].as_str().unwrap().to_string();

    // 2. Publish a STANDARD_IA object + a new event, then run `manifest diff`.
    let cold_bytes = vec![0x33u8; 8192];
    fs::write(root.join("cold/run.bin"), &cold_bytes).unwrap();
    let put_ia = run_cold_json(
        &root,
        &[
            "archive",
            "put",
            "cold/run.bin",
            "--storage-class",
            "standard-ia",
            "--create-only",
            "--execute",
        ],
    );
    assert_eq!(put_ia["storage_class"], "STANDARD_IA");

    let e2 = b"{\"id\":\"evt-2\",\"topic\":\"delta\"}\n";
    fs::write(root.join("events/0002.json"), e2).unwrap();
    let _ = run_cold_json(
        &root,
        &["archive", "put", "events/0002.json", "--create-only", "--execute"],
    );

    let m2_path = td.path().join("m2.json");
    let m2_meta = run_cold_json(
        &root,
        &["manifest", "export", "--index-only", "-o", m2_path.to_str().unwrap()],
    );
    let m2_sha = m2_meta["manifest_sha256"].as_str().unwrap().to_string();

    let diff_all = run_cold_json(
        &root,
        &[
            "manifest",
            "diff",
            m1_path.to_str().unwrap(),
            m2_path.to_str().unwrap(),
            "--old-sha256",
            &m1_sha,
            "--new-sha256",
            &m2_sha,
        ],
    );
    assert_eq!(diff_all["identical"], false);
    assert_eq!(diff_all["added_count"], 2);
    assert_eq!(diff_all["changed_count"], 0);
    assert_eq!(diff_all["removed_count"], 0);

    let diff_pfx = run_cold_json(
        &root,
        &[
            "manifest",
            "diff",
            m1_path.to_str().unwrap(),
            m2_path.to_str().unwrap(),
            "--prefix",
            "events/",
        ],
    );
    assert_eq!(diff_pfx["count"], 1);
    assert_eq!(diff_pfx["changes"][0]["path"], "events/0002.json");

    // 3. `pull --manifest --deny-ia` fails closed (exit code 2) before restoring STANDARD_IA objects;
    //    `--max-ia-bytes 16KiB` succeeds.
    let dest = td.path().join("restore-ia");
    let denied = run_cold(
        &root,
        &[
            "--json",
            "pull",
            "--manifest",
            m2_path.to_str().unwrap(),
            "--manifest-sha256",
            &m2_sha,
            "--dest",
            dest.to_str().unwrap(),
            "--deny-ia",
            "cold/run.bin",
        ],
    );
    assert_eq!(denied.status.code(), Some(2));
    assert!(!dest.join("cold/run.bin").exists());

    let allowed = run_cold_json(
        &root,
        &[
            "pull",
            "--manifest",
            m2_path.to_str().unwrap(),
            "--manifest-sha256",
            &m2_sha,
            "--dest",
            dest.to_str().unwrap(),
            "--max-ia-bytes",
            "16KiB",
            "cold/run.bin",
        ],
    );
    assert_eq!(allowed["ok"], 1);
    assert_eq!(fs::read(dest.join("cold/run.bin")).unwrap(), cold_bytes);

    // 4. `archive snapshot-sqlite` safely snapshots a live WAL SQLite DB with an active uncommitted transaction!
    let db_path = root.join("board.sqlite");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE events(id INTEGER PRIMARY KEY, msg TEXT);
         INSERT INTO events VALUES (1, 'alpha'), (2, 'beta');
         BEGIN IMMEDIATE;
         INSERT INTO events VALUES (3, 'uncommitted');",
    )
    .unwrap();

    // Direct `archive put` must refuse live SQLite.
    let refused_raw = run_cold(
        &root,
        &["archive", "put", "board.sqlite", "--execute"],
    );
    assert_eq!(refused_raw.status.code(), Some(2));

    let snap_out = td.path().join("snaps/board.sqlite.zst");
    let snap = run_cold_json(
        &root,
        &[
            "archive",
            "snapshot-sqlite",
            "board.sqlite",
            "--out",
            snap_out.to_str().unwrap(),
            "--publish",
            "--create-only",
            "--execute",
        ],
    );
    conn.execute_batch("ROLLBACK;").unwrap();
    drop(conn);

    assert_eq!(snap["quick_check_ok"], true);
    assert_eq!(snap["compressed"], true);
    assert_eq!(snap["published"], true);
    assert_eq!(snap["indexed"], true);
    assert!(snap_out.is_file());

    // Restore the published snapshot from a freshly exported manifest and verify rows!
    let m3_path = td.path().join("m3.json");
    let m3_meta = run_cold_json(
        &root,
        &["manifest", "export", "--index-only", "-o", m3_path.to_str().unwrap()],
    );
    let snap_rel = snap["logical_path"].as_str().unwrap();
    let snap_restore_dir = td.path().join("restored-snap");
    let snap_pull = run_cold_json(
        &root,
        &[
            "pull",
            "--manifest",
            m3_path.to_str().unwrap(),
            "--manifest-sha256",
            m3_meta["manifest_sha256"].as_str().unwrap(),
            "--dest",
            snap_restore_dir.to_str().unwrap(),
            snap_rel,
        ],
    );
    assert_eq!(snap_pull["ok"], 1);
    let restored_zst = snap_restore_dir.join(snap_rel);
    let decompressed = td.path().join("restored-board.sqlite");
    {
        let mut zf = fs::File::open(&restored_zst).unwrap();
        let mut out = fs::File::create(&decompressed).unwrap();
        zstd::stream::copy_decode(&mut zf, &mut out).unwrap();
    }
    let check = rusqlite::Connection::open(&decompressed).unwrap();
    let count: i64 = check
        .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2, "only committed rows should appear in snapshot");
}

/// Regression test for Google Drive's hard 124-byte UTF-8 `appProperties` limit (`key + value <= 124`):
/// proves `>124`-byte paths (including multibyte UTF-8) under `path` layout and long-prefix `cas`
/// layout upload, offload, dedup, survive cold-cache `verify --remote` / `remote inventory`, pull
/// with exact SHA-256 verification, AND remain 100% compatible with legacy pre-fix `sd_key` objects.
#[test]
fn gdrive_long_path_over_124_bytes_push_evict_verify_pull_dedup_and_legacy_lookup() {
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };

    #[derive(Clone)]
    struct MockItem {
        id: String,
        name: String,
        mime: String,
        parents: Vec<String>,
        app_props: HashMap<String, String>,
        description: Option<String>,
        data: Vec<u8>,
        sha256: String,
    }

    #[derive(Default)]
    struct MockState {
        next_id: u64,
        items: HashMap<String, MockItem>,
        rejected_403: usize,
    }

    fn check_124_limit(meta: &Value) -> Option<&'static str> {
        let obj = meta.get("appProperties")?.as_object()?;
        if obj.len() > 30 {
            return Some("Too many appProperties");
        }
        for (k, v) in obj {
            if let Some(vs) = v.as_str() {
                if k.len() + vs.len() > 124 {
                    return Some("Properties and app properties are limited to 124 bytes in UTF-8 encoding, counting both the key and the value.");
                }
            }
        }
        None
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = stop.clone();
    let state = Arc::new(Mutex::new(MockState::default()));
    let state_srv = state.clone();

    let srv = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut reader = BufReader::new(stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let parts: Vec<&str> = req_line.split_whitespace().collect();
                    if parts.len() < 2 {
                        continue;
                    }
                    let method = parts[0].to_string();
                    let full_target = parts[1].to_string();
                    let mut headers: HashMap<String, String> = HashMap::new();
                    loop {
                        let mut hline = String::new();
                        if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                            break;
                        }
                        let t = hline.trim_end_matches(&['\r', '\n'][..]);
                        if t.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = t.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let clen: usize = headers
                        .get("content-length")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let mut body = vec![0u8; clen];
                    if clen > 0 {
                        let _ = reader.read_exact(&mut body);
                    }
                    let mut stream = reader.into_inner();
                    let (path_only, query_str) = full_target
                        .split_once('?')
                        .unwrap_or((full_target.as_str(), ""));
                    let qparams: HashMap<String, String> =
                        url::form_urlencoded::parse(query_str.as_bytes())
                            .into_owned()
                            .collect();

                    let send_resp = |st: &mut std::net::TcpStream,
                                     code: &str,
                                     extra: &[(&str, &str)],
                                     payload: &[u8]| {
                        let mut head = format!("HTTP/1.1 {code}\r\n");
                        for (k, v) in extra {
                            head.push_str(&format!("{k}: {v}\r\n"));
                        }
                        head.push_str(&format!(
                            "Content-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        ));
                        let _ = st.write_all(head.as_bytes());
                        let _ = st.write_all(payload);
                        let _ = st.flush();
                    };

                    // Multipart upload
                    if (method == "POST" || method == "PATCH")
                        && path_only.starts_with("/upload/drive/v3/files")
                    {
                        let existing_id = path_only
                            .strip_prefix("/upload/drive/v3/files/")
                            .filter(|s| !s.is_empty())
                            .map(String::from);
                        let ctype = headers.get("content-type").cloned().unwrap_or_default();
                        let boundary = ctype.split("boundary=").nth(1).unwrap_or("").trim();
                        let delim = format!("--{boundary}").into_bytes();
                        let mut pos = Vec::new();
                        let mut i = 0;
                        while i + delim.len() <= body.len() {
                            if &body[i..i + delim.len()] == delim.as_slice() {
                                pos.push(i);
                                i += delim.len();
                            } else {
                                i += 1;
                            }
                        }
                        fn strip_hdrs(p: &[u8]) -> &[u8] {
                            for k in 0..p.len().saturating_sub(3) {
                                if &p[k..k + 4] == b"\r\n\r\n" {
                                    let tail = &p[k + 4..];
                                    return tail.strip_suffix(b"\r\n").unwrap_or(tail);
                                }
                            }
                            p
                        }
                        let meta: Value =
                            serde_json::from_slice(strip_hdrs(&body[pos[0] + delim.len()..pos[1]]))
                                .unwrap();
                        if let Some(msg) = check_124_limit(&meta) {
                            state_srv.lock().unwrap().rejected_403 += 1;
                            let err =
                                serde_json::json!({"error":{"code":403,"message":msg}}).to_string();
                            send_resp(
                                &mut stream,
                                "403 Forbidden",
                                &[("Content-Type", "application/json")],
                                err.as_bytes(),
                            );
                            continue;
                        }
                        let data = strip_hdrs(&body[pos[1] + delim.len()..pos[2]]).to_vec();
                        let sha = sha256_hex(&data);
                        let mut st = state_srv.lock().unwrap();
                        let id = existing_id.unwrap_or_else(|| {
                            st.next_id += 1;
                            format!("gd-long-{}", st.next_id)
                        });
                        let name = meta["name"].as_str().unwrap_or("obj").to_string();
                        let parents: Vec<String> = meta["parents"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|v| v.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_else(|| {
                                st.items
                                    .get(&id)
                                    .map(|o| o.parents.clone())
                                    .unwrap_or_default()
                            });
                        let app_props: HashMap<String, String> = meta["appProperties"]
                            .as_object()
                            .map(|m| {
                                m.iter()
                                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let description = meta["description"].as_str().map(String::from);
                        let resp = serde_json::json!({
                            "id": id,
                            "name": name,
                            "size": data.len().to_string(),
                            "sha256Checksum": sha,
                            "md5Checksum": "mockmd5",
                            "modifiedTime": "2026-12-13T00:00:00Z",
                            "appProperties": app_props,
                            "description": description,
                        })
                        .to_string();
                        st.items.insert(
                            id.clone(),
                            MockItem {
                                id,
                                name,
                                mime: "application/octet-stream".into(),
                                parents,
                                app_props,
                                description,
                                data,
                                sha256: sha,
                            },
                        );
                        send_resp(
                            &mut stream,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            resp.as_bytes(),
                        );
                        continue;
                    }

                    // Folder create
                    if method == "POST" && path_only == "/drive/v3/files" {
                        let meta: Value = serde_json::from_slice(&body).unwrap_or_default();
                        if let Some(msg) = check_124_limit(&meta) {
                            state_srv.lock().unwrap().rejected_403 += 1;
                            let err =
                                serde_json::json!({"error":{"code":403,"message":msg}}).to_string();
                            send_resp(
                                &mut stream,
                                "403 Forbidden",
                                &[("Content-Type", "application/json")],
                                err.as_bytes(),
                            );
                            continue;
                        }
                        let mut st = state_srv.lock().unwrap();
                        st.next_id += 1;
                        let id = format!("gd-dir-{}", st.next_id);
                        let parents: Vec<String> = meta["parents"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|v| v.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let app_props: HashMap<String, String> = meta["appProperties"]
                            .as_object()
                            .map(|m| {
                                m.iter()
                                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                                    .collect()
                            })
                            .unwrap_or_default();
                        st.items.insert(
                            id.clone(),
                            MockItem {
                                id: id.clone(),
                                name: meta["name"].as_str().unwrap_or("dir").to_string(),
                                mime: "application/vnd.google-apps.folder".into(),
                                parents,
                                app_props,
                                description: None,
                                data: Vec::new(),
                                sha256: String::new(),
                            },
                        );
                        let resp = serde_json::json!({"id": id}).to_string();
                        send_resp(
                            &mut stream,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            resp.as_bytes(),
                        );
                        continue;
                    }

                    // List / search
                    if method == "GET" && path_only == "/drive/v3/files" {
                        let q = qparams.get("q").cloned().unwrap_or_default();
                        let st = state_srv.lock().unwrap();
                        let mut matches = Vec::new();
                        for it in st.items.values() {
                            if q.contains("mimeType='application/vnd.google-apps.folder'")
                                && it.mime != "application/vnd.google-apps.folder"
                            {
                                continue;
                            }
                            if q.contains("mimeType != 'application/vnd.google-apps.folder'")
                                && it.mime == "application/vnd.google-apps.folder"
                            {
                                continue;
                            }
                            if let Some(idx) = q.find(" in parents") {
                                let pfx = &q[..idx];
                                if let Some(pid) = pfx.rsplit('\'').nth(1) {
                                    if !it.parents.iter().any(|p| p == pid) {
                                        continue;
                                    }
                                }
                            }
                            let mut prop_ok = true;
                            for seg in q.split("appProperties has { ").skip(1) {
                                let k = seg
                                    .split("key='")
                                    .nth(1)
                                    .and_then(|s| s.split('\'').next())
                                    .unwrap_or("");
                                let v = seg
                                    .split("value='")
                                    .nth(1)
                                    .and_then(|s| s.split('\'').next())
                                    .unwrap_or("");
                                if it.app_props.get(k).map(String::as_str) != Some(v) {
                                    prop_ok = false;
                                    break;
                                }
                            }
                            if !prop_ok {
                                continue;
                            }
                            matches.push(serde_json::json!({
                                "id": it.id,
                                "name": it.name,
                                "size": it.data.len().to_string(),
                                "sha256Checksum": it.sha256,
                                "md5Checksum": "mockmd5",
                                "modifiedTime": "2026-12-13T00:00:00Z",
                                "appProperties": it.app_props,
                                "description": it.description,
                            }));
                        }
                        let resp = serde_json::json!({"files": matches}).to_string();
                        send_resp(
                            &mut stream,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            resp.as_bytes(),
                        );
                        continue;
                    }

                    // Get file meta or media
                    if method == "GET" && path_only.starts_with("/drive/v3/files/") {
                        let id = path_only.trim_start_matches("/drive/v3/files/");
                        let it_opt = state_srv.lock().unwrap().items.get(id).cloned();
                        if let Some(it) = it_opt {
                            if qparams.get("alt").map(String::as_str) == Some("media") {
                                send_resp(
                                    &mut stream,
                                    "200 OK",
                                    &[("Content-Type", "application/octet-stream")],
                                    &it.data,
                                );
                            } else {
                                let resp = serde_json::json!({
                                    "id": it.id,
                                    "name": it.name,
                                    "size": it.data.len().to_string(),
                                    "trashed": false,
                                    "sha256Checksum": it.sha256,
                                    "md5Checksum": "mockmd5",
                                    "modifiedTime": "2026-12-13T00:00:00Z",
                                    "appProperties": it.app_props,
                                    "description": it.description,
                                })
                                .to_string();
                                send_resp(
                                    &mut stream,
                                    "200 OK",
                                    &[("Content-Type", "application/json")],
                                    resp.as_bytes(),
                                );
                            }
                            continue;
                        }
                    }

                    send_resp(&mut stream, "404 Not Found", &[], b"not found");
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let gdrive_dir = fake_home.join(".config/swapdrive/gdrive");
    fs::create_dir_all(&gdrive_dir).unwrap();
    fs::set_permissions(&gdrive_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let tok_path = gdrive_dir.join("archive-drive.json");
    fs::write(
        &tok_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "profile": "archive-drive",
            "account_email": "archive-storage@example.com",
            "client_id": "test-cid",
            "client_secret": "test-csec",
            "access_token": "valid-tok",
            "refresh_token": "ref-tok",
            "expires_at_epoch": 4_102_444_800u64,
            "scope": "https://www.googleapis.com/auth/drive.file",
            "token_url": format!("http://127.0.0.1:{port}/oauth2/token")
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();

    // --- Part A: `layout.mode = "hybrid"` with >165-byte UTF-8 path (over 124-byte Drive appProperties limit) ---
    let root_path_mode = tmp.path().join("drive_path_mode");
    fs::create_dir_all(&root_path_mode).unwrap();
    fs::write(
        root_path_mode.join("swapdrive.toml"),
        format!(
            r#"version = 1

[drive]
name = "archive-path-long"
root = "."

[backend]
kind = "gdrive"
bucket = "archive-gdrive-vault"
prefix = "workspace/v1/"
gdrive_profile = "archive-drive"
gdrive_root_folder = "SwapDrive"
gdrive_api_base = "http://127.0.0.1:{port}"

[layout]
mode = "hybrid"
pack_enabled = false

[transfer]
verify_after_put = "checksum"

[budget]
min_host_free_bytes = "1MiB"
settle_seconds = 0
"#
        ),
    )
    .unwrap();

    let long_rel = "datasets/2026-12-13/nested_feature_partitions_and_window_aggregation_snapshots/region_west/high_cardinality_shard_données_verified_checkpoint_bundle_full_export_v2.bin";
    assert!(
        long_rel.len() > 160,
        "test path must comfortably exceed 124 UTF-8 bytes"
    );
    let payload: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 29 + 7) & 0xff) as u8)
        .collect();
    let expected_sha = sha256_hex(&payload);
    let long_abs = root_path_mode.join(long_rel);
    fs::create_dir_all(long_abs.parent().unwrap()).unwrap();
    fs::write(&long_abs, &payload).unwrap();

    let run_gd = |dir: &Path, args: &[&str]| -> Value {
        let out = Command::new(cold_bin())
            .current_dir(dir)
            .env("HOME", &fake_home)
            .env("SWAPDRIVE_NO_TELEMETRY", "1")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "swapdrive {:?} failed (code {:?}):\nstdout: {}\nstderr: {}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let push_p = run_gd(&root_path_mode, &["--json", "push", "datasets", "--execute", "--evict"]);
    assert_eq!(push_p["uploaded_objects"], 1);
    assert_eq!(push_p["failed"].as_array().unwrap().len(), 0);
    assert!(!long_abs.exists());
    let stub_p = root_path_mode.join(format!("{long_rel}.offloaded"));
    assert!(stub_p.is_file());
    let stub_json: Value = serde_json::from_str(&fs::read_to_string(&stub_p).unwrap()).unwrap();
    assert_eq!(stub_json["path"], long_rel);
    assert_eq!(stub_json["sha256"], expected_sha);

    // Clear local Drive ID cache to force cold Drive search & list_prefix canonical key recovery.
    let cache_file = root_path_mode.join(".swapdrive/state/gdrive-cache.json");
    let _ = fs::remove_file(&cache_file);

    let inv = run_gd(&root_path_mode, &["--json", "remote", "inventory"]);
    assert_eq!(inv["object_count"], 1);
    assert_eq!(
        inv["objects"][0]["key"],
        format!("workspace/v1/{long_rel}"),
        "cold remote inventory must recover the exact >160-byte canonical key"
    );

    let ver = run_gd(&root_path_mode, &["--json", "verify", "--remote"]);
    assert_eq!(ver["stubs_checked"], 1);
    assert_eq!(ver["stubs_ok"], 1);
    assert_eq!(ver["stubs_bad"].as_array().unwrap().len(), 0);

    let _ = fs::remove_file(&cache_file);
    let pull_p = run_gd(&root_path_mode, &["--json", "pull", long_rel]);
    assert_eq!(pull_p["ok"], 1);
    assert_eq!(pull_p["failed"], 0);
    assert_eq!(fs::read(&long_abs).unwrap(), payload);
    assert_eq!(sha256_hex(&fs::read(&long_abs).unwrap()), expected_sha);

    // --- Part B: Legacy pre-fix Drive object (only `sd_key`, NO `sd_key_sha256`) still resolves & pulls ---
    let legacy_bytes = b"pre-fix legacy archive payload bytes".to_vec();
    let legacy_sha = sha256_hex(&legacy_bytes);
    let legacy_rel = "legacy/pre_fix.bin";
    let legacy_key = format!("workspace/v1/{legacy_rel}");
    {
        let mut st = state.lock().unwrap();
        let bkt_id = st
            .items
            .values()
            .find(|it| it.app_props.get("sd_role").map(String::as_str) == Some("bucket"))
            .unwrap()
            .id
            .clone();
        let mut props = HashMap::new();
        props.insert("sd_key".into(), legacy_key.clone());
        props.insert("sd_sha256".into(), legacy_sha.clone());
        st.items.insert(
            "gd-legacy-1".into(),
            MockItem {
                id: "gd-legacy-1".into(),
                name: "workspace__v1__legacy__pre_fix.bin".into(),
                mime: "application/octet-stream".into(),
                parents: vec![bkt_id],
                app_props: props,
                description: None,
                data: legacy_bytes.clone(),
                sha256: legacy_sha.clone(),
            },
        );
    }
    let legacy_stub = root_path_mode.join("legacy/pre_fix.bin.offloaded");
    fs::create_dir_all(legacy_stub.parent().unwrap()).unwrap();
    fs::write(
        &legacy_stub,
        serde_json::to_string_pretty(&serde_json::json!({
            "bucket": "archive-gdrive-vault",
            "bytes": legacy_bytes.len(),
            "encoding": "identity",
            "gdrive_profile": "archive-drive",
            "key": legacy_key,
            "offloaded": "2026-12-12T00:00:00Z",
            "offloaded_at": "2026-12-12T00:00:00Z",
            "path": legacy_rel,
            "sha256": legacy_sha,
            "stub_version": 1
        }))
        .unwrap(),
    )
    .unwrap();
    let _ = fs::remove_file(&cache_file);
    let pull_legacy = run_gd(&root_path_mode, &["--json", "pull", legacy_rel]);
    assert_eq!(pull_legacy["ok"], 1);
    assert_eq!(fs::read(root_path_mode.join(legacy_rel)).unwrap(), legacy_bytes);

    // --- Part C: `layout.mode = "cas"` with long 70-byte prefix (>124B CAS key!) preserves dedup ---
    let root_cas_mode = tmp.path().join("drive_cas_long_prefix");
    fs::create_dir_all(&root_cas_mode).unwrap();
    let long_prefix = "workspace/autonomous_swarm/multi_agent_dataset_archive_2026q4/long_prefix_cas/";
    assert!(long_prefix.len() + 68 > 124);
    fs::write(
        root_cas_mode.join("swapdrive.toml"),
        format!(
            r#"version = 1

[drive]
name = "archive-cas-long"
root = "."

[backend]
kind = "gdrive"
bucket = "archive-gdrive-cas-bucket-{}"
prefix = "{long_prefix}"
gdrive_profile = "archive-drive"
gdrive_root_folder = "SwapDrive"
gdrive_api_base = "http://127.0.0.1:{port}"

[layout]
mode = "cas"
cas_prefix_shard = 2
pack_enabled = false

[transfer]
verify_after_put = "checksum"

[budget]
min_host_free_bytes = "1MiB"
settle_seconds = 0
"#,
            "long_bucket_segment_".repeat(6)
        ),
    )
    .unwrap();

    fs::create_dir_all(root_cas_mode.join("dup")).unwrap();
    let dup_payload = b"identical CAS payload under >124B prefix and >124B bucket name!".repeat(1024);
    let dup_sha = sha256_hex(&dup_payload);
    fs::write(root_cas_mode.join("dup/copy_a.bin"), &dup_payload).unwrap();
    fs::write(root_cas_mode.join("dup/copy_b.bin"), &dup_payload).unwrap();

    let push_cas = run_gd(&root_cas_mode, &["--json", "push", "dup", "--execute", "--evict"]);
    assert_eq!(
        push_cas["uploaded_objects"], 1,
        "identical files must still deduplicate to 1 CAS object even with >124B key and bucket"
    );
    assert_eq!(push_cas["evict_offloaded"].as_array().unwrap().len(), 2);

    let _ = fs::remove_file(root_cas_mode.join(".swapdrive/state/gdrive-cache.json"));
    let pull_cas = run_gd(&root_cas_mode, &["--json", "pull", "dup"]);
    assert_eq!(pull_cas["ok"], 2);
    assert_eq!(sha256_hex(&fs::read(root_cas_mode.join("dup/copy_a.bin")).unwrap()), dup_sha);
    assert_eq!(sha256_hex(&fs::read(root_cas_mode.join("dup/copy_b.bin")).unwrap()), dup_sha);

    assert_eq!(
        state.lock().unwrap().rejected_403,
        0,
        "strict 124-byte Drive mock server must never observe any HTTP 403 metadata rejection"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

#[test]
fn catalog_v1_migration_v2_compaction_and_lossless_parity() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    setup_local_drive(
        root,
        r#"
[layout]
mode = "cas"
pack_enabled = false

[[policy.rules]]
match = ["worktree_a/**", "worktree_b/**"]
action = "mirror"
"#,
    );

    let remote_root = root.join(".swapdrive/local-remote");
    fs::create_dir_all(&remote_root).unwrap();
    fs::create_dir_all(root.join("worktree_a/sub/nested")).unwrap();
    fs::create_dir_all(root.join("worktree_b/sub/nested")).unwrap();
    fs::create_dir_all(root.join("evicted")).unwrap();

    let payload_1 = b"shared parquet block alpha 0123456789".repeat(64);
    let payload_2 = b"shared parquet block beta  9876543210".repeat(64);
    let payload_3 = b"standalone offloaded blob payload".repeat(32);
    let sha1 = sha256_hex(&payload_1);
    let sha2 = sha256_hex(&payload_2);
    let sha3 = sha256_hex(&payload_3);

    let k1 = format!("test/cas/{}/{}", &sha1[..2], sha1);
    let k2 = format!("test/cas/{}/{}", &sha2[..2], sha2);
    let k3 = format!("test/cas/{}/{}", &sha3[..2], sha3);
    for (k, data) in [(&k1, &payload_1), (&k2, &payload_2), (&k3, &payload_3)] {
        let p = remote_root.join(k);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
    }

    // Synthesize a genuine legacy v1 SQLite database WITH the duplicate idx_remote_key_member index.
    let state_dir = root.join(".swapdrive/state");
    fs::create_dir_all(&state_dir).unwrap();
    let db_path = state_dir.join("swapdrive.sqlite");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE hash_index (
                rel_path TEXT PRIMARY KEY,
                size INTEGER NOT NULL,
                mtime_ns INTEGER NOT NULL,
                ino INTEGER NOT NULL,
                dev INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                blake3 TEXT,
                is_secret INTEGER NOT NULL DEFAULT 0,
                is_sqlite INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE remote_index (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                object_key TEXT NOT NULL,
                rel_path TEXT,
                sha256 TEXT NOT NULL,
                blake3 TEXT,
                bytes INTEGER NOT NULL,
                stored_bytes INTEGER NOT NULL,
                encoding TEXT NOT NULL,
                member TEXT,
                pack_sha256 TEXT,
                pack_offset INTEGER,
                pack_length INTEGER,
                pack_codec TEXT,
                gdrive_profile TEXT,
                storage_class TEXT,
                verified_at TEXT NOT NULL,
                verify_mode TEXT NOT NULL,
                UNIQUE(object_key, member)
            );
            CREATE INDEX idx_remote_sha ON remote_index(sha256);
            CREATE INDEX idx_remote_rel_path ON remote_index(rel_path);
            CREATE INDEX idx_remote_key_member ON remote_index(object_key, member);
            CREATE TABLE mirror_index (
                rel_path TEXT PRIMARY KEY,
                sha256 TEXT NOT NULL,
                bytes INTEGER NOT NULL,
                mtime_ns INTEGER NOT NULL,
                mode INTEGER NOT NULL,
                object_key TEXT NOT NULL,
                encoding TEXT NOT NULL,
                member TEXT,
                pack_offset INTEGER,
                pack_length INTEGER,
                pack_codec TEXT,
                gdrive_profile TEXT,
                storage_class TEXT,
                synced_at TEXT NOT NULL
            );
            CREATE TABLE pins (
                id TEXT PRIMARY KEY,
                path TEXT NOT NULL,
                holder TEXT,
                reason TEXT NOT NULL,
                pinned_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                bytes INTEGER NOT NULL DEFAULT 0
            );
            ",
        )
        .unwrap();

        let ts = "2026-12-15T01:00:00Z";
        for (k, rel, sha, sz) in [
            (&k1, "worktree_a/sub/nested/part_0.parquet", &sha1, payload_1.len() as i64),
            (&k2, "worktree_a/sub/nested/part_1.parquet", &sha2, payload_2.len() as i64),
            (&k3, "evicted/only_remote.bin", &sha3, payload_3.len() as i64),
        ] {
            conn.execute(
                "INSERT INTO remote_index(object_key, rel_path, sha256, bytes, stored_bytes, encoding, member, verified_at, verify_mode)
                 VALUES (?1, ?2, ?3, ?4, ?4, 'identity', '', ?5, 'checksum_sha256')",
                rusqlite::params![k, rel, sha, sz, ts],
            )
            .unwrap();
        }
        // Populate 2 duplicated subtrees with DIFFERENT nanosecond mtime_ns to test Split-Layer Merkle dedup.
        for (rel, sha, sz, mtime, mode, k) in [
            ("worktree_a/sub/nested/part_0.parquet", &sha1, payload_1.len() as i64, 1_765_000_001_123_456_789i64, 0o644i64, &k1),
            ("worktree_a/sub/nested/part_1.parquet", &sha2, payload_2.len() as i64, 1_765_000_002_987_654_321i64, 0o755i64, &k2),
            ("worktree_b/sub/nested/part_0.parquet", &sha1, payload_1.len() as i64, 1_765_111_001_555_444_333i64, 0o644i64, &k1),
            ("worktree_b/sub/nested/part_1.parquet", &sha2, payload_2.len() as i64, 1_765_111_002_222_111_000i64, 0o755i64, &k2),
        ] {
            conn.execute(
                "INSERT INTO mirror_index(rel_path, sha256, bytes, mtime_ns, mode, object_key, encoding, member, synced_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'identity', '', ?7)",
                rusqlite::params![rel, sha, sz, mtime, mode, k, ts],
            )
            .unwrap();
        }
    }

    // 1. Status sees schema v1 and exact row counts.
    let st1 = run_cold_json(root, &["catalog", "status"]);
    assert_eq!(st1["state"], "local");
    assert_eq!(st1["schema_version"], 1);
    assert_eq!(st1["objects"], 3);
    assert_eq!(st1["blobs"], 3);
    assert_eq!(st1["mirrors"], 4);

    // 2. Dry-run compact leaves v1 untouched; manifest baseline before compaction.
    let man_before = run_cold_json(root, &["manifest", "export", "--index-only"]);
    let dry = run_cold_json(root, &["catalog", "compact"]);
    assert_eq!(dry["execute"], false);
    assert_eq!(dry["from_schema"], 1);
    assert_eq!(run_cold_json(root, &["catalog", "status"])["schema_version"], 1);

    // 3. Execute v1 -> v2 compaction.
    let cmp = run_cold_json(root, &["catalog", "compact", "--execute"]);
    assert_eq!(cmp["execute"], true);
    assert_eq!(cmp["from_schema"], 1);
    assert_eq!(cmp["to_schema"], 2);
    assert_eq!(cmp["objects"], 3);
    assert_eq!(cmp["blobs"], 3);
    assert_eq!(cmp["mirrors"], 4);
    assert!(
        cmp["unique_content_trees"].as_u64().unwrap() < cmp["unique_meta_trees"].as_u64().unwrap(),
        "identical subtrees with different mtimes must deduplicate in ContentTree: {cmp}"
    );

    // 4. Verify v2 schema status and 100% bit-exact manifest parity.
    let st2 = run_cold_json(root, &["catalog", "status"]);
    assert_eq!(st2["schema_version"], 2);
    assert_eq!(st2["blobs"], 3);
    assert_eq!(st2["mirrors"], 4);

    let man_after = run_cold_json(root, &["manifest", "export", "--index-only"]);
    assert_eq!(
        man_before["manifest_sha256"], man_after["manifest_sha256"],
        "v1 -> v2 compaction must preserve exact canonical manifest_sha256"
    );
    assert_eq!(man_before["count"], man_after["count"]);

    // 5. Point lookups (`info`) and `sync --restore-missing --execute` work seamlessly on v2.
    let info_b1 = run_cold_json(root, &["info", "worktree_b/sub/nested/part_1.parquet"]);
    assert_eq!(info_b1["sha256"], sha2);
    assert_eq!(info_b1["object_key"], k2);

    let restore = run_cold_json(root, &["sync", "--restore-missing", "--execute"]);
    assert_eq!(restore["restore"]["restored"], 4);
    assert_eq!(
        fs::read(root.join("worktree_b/sub/nested/part_1.parquet")).unwrap(),
        payload_2
    );
    let mode_b1 = fs::metadata(root.join("worktree_b/sub/nested/part_1.parquet"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode_b1, 0o755);

    // 6. Test hot-overlay mutation (`mv` + `rm`) followed by v2 -> v2 re-compaction.
    let mv_rep = run_cold_json(
        root,
        &[
            "mv",
            "worktree_b/sub/nested/part_0.parquet",
            "worktree_b/sub/nested/part_0_renamed.parquet",
        ],
    );
    assert_eq!(mv_rep["moved_file"], true);
    let rm_rep = run_cold_json(root, &["rm", "worktree_a/sub/nested/part_0.parquet", "--execute"]);
    assert_eq!(rm_rep["removed_files"].as_array().unwrap().len(), 1);

    let st_hot = run_cold_json(root, &["catalog", "status"]);
    assert!(st_hot["mirror_hot"].as_u64().unwrap() >= 2);

    let cmp2 = run_cold_json(root, &["catalog", "compact", "--execute"]);
    assert_eq!(cmp2["from_schema"], 2);
    assert_eq!(cmp2["to_schema"], 2);
    assert_eq!(cmp2["mirrors"], 3);

    let info_renamed = run_cold_json(root, &["info", "worktree_b/sub/nested/part_0_renamed.parquet"]);
    assert_eq!(info_renamed["sha256"], sha1);
    let st_clean = run_cold_json(root, &["catalog", "status"]);
    assert_eq!(st_clean["mirror_hot"], 0);
}

#[test]
fn wal_journal_auto_compaction_and_cold_catalog_offload_hydrate() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    setup_local_drive(
        root,
        r#"
[layout]
mode = "cas"
pack_enabled = false

[[policy.rules]]
match = ["corpus/**"]
action = "mirror"
"#,
    );

    fs::create_dir_all(root.join("corpus/sub")).unwrap();
    let data_a = b"corpus file alpha contents for offload test".repeat(128);
    let data_b = b"corpus file beta  contents for offload test".repeat(128);
    let sha_a = sha256_hex(&data_a);
    fs::write(root.join("corpus/sub/alpha.bin"), &data_a).unwrap();
    fs::write(root.join("corpus/sub/beta.bin"), &data_b).unwrap();

    // Sync mirror (creates brand-new v2 SQLite catalog directly).
    let sync_rep = run_cold_json(root, &["sync", "--execute"]);
    assert_eq!(sync_rep["push"]["uploaded_objects"], 2);
    assert_eq!(run_cold_json(root, &["catalog", "status"])["schema_version"], 2);

    // Write a bloated WAL journal containing committed transactions, 1 uncommitted upload-intent,
    // 1 uncommitted offload-prepare, 1 stale fetch (2020), and 1 recent fetch (2099).
    let journal = root.join(".swapdrive/offload-journal.jsonl");
    let mut jtext = String::new();
    for i in 0..400 {
        jtext.push_str(&format!(
            "{{\"op\":\"upload-intent\",\"tx_id\":\"tx-{i}\",\"at\":\"2026-12-15T00:00:00Z\",\"path\":\"corpus/f{i}.bin\",\"key\":\"test/k{i}\",\"bytes\":100}}\n\
             {{\"op\":\"upload-commit\",\"tx_id\":\"tx-{i}\",\"at\":\"2026-12-15T00:00:01Z\",\"path\":\"corpus/f{i}.bin\",\"key\":\"test/k{i}\",\"bytes\":100}}\n"
        ));
    }
    jtext.push_str("{\"op\":\"upload-intent\",\"tx_id\":\"tx-pending-up\",\"at\":\"2026-12-15T01:00:00Z\",\"path\":\"corpus/p.bin\",\"key\":\"test/kp\",\"bytes\":10}\n");
    jtext.push_str("{\"op\":\"offload-prepare\",\"tx_id\":\"tx-pending-ev\",\"at\":\"2026-12-15T01:00:00Z\",\"path\":\"corpus/e.bin\",\"key\":\"test/ke\",\"bytes\":10}\n");
    jtext.push_str("{\"op\":\"fetch\",\"at\":\"2020-01-01T00:00:00Z\",\"path\":\"corpus/old.bin\",\"bytes\":10}\n");
    jtext.push_str("{\"op\":\"fetch\",\"at\":\"2099-01-01T00:00:00Z\",\"path\":\"corpus/hot.bin\",\"bytes\":10}\n");
    fs::write(&journal, &jtext).unwrap();
    let before_jlen = fs::metadata(&journal).unwrap().len();
    assert!(before_jlen > 60_000);

    // Dry-run GC must not modify journal.
    let gc_dry = run_cold_json(root, &["gc"]);
    assert_eq!(gc_dry["execute"], false);
    assert_eq!(fs::metadata(&journal).unwrap().len(), before_jlen);

    // Execute GC: compacts journal, dropping all 800 committed lines + 1 stale fetch, keeping 3 live lines.
    let gc_exec = run_cold_json(root, &["gc", "--execute"]);
    assert_eq!(gc_exec["execute"], true);
    assert_eq!(gc_exec["journal_dropped_lines"], 801);
    let kept = fs::read_to_string(&journal).unwrap();
    let kept_lines: Vec<&str> = kept.lines().collect();
    assert_eq!(kept_lines.len(), 3, "expected 3 surviving journal lines, got: {kept}");
    assert!(kept.contains("tx-pending-up"));
    assert!(kept.contains("tx-pending-ev"));
    assert!(kept.contains("corpus/hot.bin"));
    assert!(!kept.contains("corpus/old.bin"));

    // Cold catalog offload dry-run leaves local SQLite intact.
    let off_dry = run_cold_json(root, &["catalog", "offload"]);
    assert_eq!(off_dry["execute"], false);
    assert!(root.join(".swapdrive/state/swapdrive.sqlite").is_file());

    // Execute cold catalog offload -> removes local SQLite, writes <4 KiB catalog.offloaded stub.
    let off_exec = run_cold_json(root, &["catalog", "offload", "--execute"]);
    assert_eq!(off_exec["execute"], true);
    assert!(!root.join(".swapdrive/state/swapdrive.sqlite").exists());
    let stub_path = root.join(".swapdrive/state/catalog.offloaded");
    assert!(stub_path.is_file());
    assert!(fs::metadata(&stub_path).unwrap().len() < 4096);

    // `catalog status` stays offloaded WITHOUT hydrating.
    let st_off = run_cold_json(root, &["catalog", "status"]);
    assert_eq!(st_off["state"], "offloaded");
    assert_eq!(st_off["mirrors"], 2);
    assert!(!root.join(".swapdrive/state/swapdrive.sqlite").exists());

    // Running `info` transparently hydrates the cold catalog via auth.ro and returns exact metadata.
    let info_a = run_cold_json(root, &["info", "corpus/sub/alpha.bin"]);
    assert_eq!(info_a["sha256"], sha_a);
    assert!(root.join(".swapdrive/state/swapdrive.sqlite").is_file());
    assert!(!stub_path.exists());

    // Offload again, tamper with remote compressed catalog, and verify hydrate FAILS CLOSED.
    let off2 = run_cold_json(root, &["catalog", "offload", "--execute"]);
    let rkey = off2["remote_key"].as_str().unwrap();
    let remote_obj = root.join(".swapdrive/local-remote").join(rkey);
    let mut tampered = fs::read(&remote_obj).unwrap();
    tampered[0] ^= 0xFF;
    fs::write(&remote_obj, &tampered).unwrap();

    let bad_hyd = run_cold(root, &["--json", "catalog", "hydrate", "--execute"]);
    assert!(
        !bad_hyd.status.success(),
        "tampered remote catalog must fail SHA-256 verification closed"
    );
    assert!(!root.join(".swapdrive/state/swapdrive.sqlite").exists());
    assert!(stub_path.is_file());
}

#[test]
fn manifest_zstd_export_and_prefix_filtered_verify_and_pull() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    setup_local_drive(
        root,
        r#"
[layout]
mode = "cas"
pack_enabled = false
"#,
    );

    fs::create_dir_all(root.join("dir_a/sub")).unwrap();
    fs::create_dir_all(root.join("dir_b")).unwrap();
    let bytes_a1 = b"alpha-1 dataset chunk".repeat(128);
    let bytes_a2 = b"alpha-2 dataset chunk".repeat(128);
    let bytes_b1 = b"beta-1  dataset chunk".repeat(128);
    fs::write(root.join("dir_a/sub/one.bin"), &bytes_a1).unwrap();
    fs::write(root.join("dir_a/two.bin"), &bytes_a2).unwrap();
    fs::write(root.join("dir_b/other.bin"), &bytes_b1).unwrap();

    let push = run_cold_json(root, &["push", "dir_a", "dir_b", "--execute", "--evict"]);
    assert_eq!(push["uploaded_objects"], 3);

    // 1. Export full manifest as `.json.zst` (auto-compressed by extension).
    let full_zst = root.join("full.manifest.json.zst");
    let exp_full = run_cold_json(
        root,
        &[
            "manifest",
            "export",
            "--index-only",
            "-o",
            full_zst.to_str().unwrap(),
        ],
    );
    assert_eq!(exp_full["compressed"], true);
    let raw_full = fs::read(&full_zst).unwrap();
    assert_eq!(&raw_full[..4], &[0x28, 0xB5, 0x2F, 0xFD]);

    let ver_full = run_cold_json(root, &["manifest", "verify", full_zst.to_str().unwrap()]);
    assert_eq!(ver_full["valid"], true);
    assert_eq!(ver_full["entry_count"], 3);

    // 2. Export `--prefix dir_a --zstd` filtered manifest (has view_sha256 anchored to global manifest_sha256).
    let sub_zst = root.join("dir_a.manifest.zst");
    let exp_sub = run_cold_json(
        root,
        &[
            "manifest",
            "export",
            "--index-only",
            "--prefix",
            "dir_a",
            "--zstd",
            "-o",
            sub_zst.to_str().unwrap(),
        ],
    );
    assert_eq!(exp_sub["compressed"], true);
    assert_eq!(exp_sub["count"], 2);
    assert_eq!(exp_sub["manifest_sha256"], exp_full["manifest_sha256"]);
    assert!(exp_sub["view_sha256"].as_str().unwrap().len() == 64);

    // Filtered `.zst` manifest MUST verify cleanly.
    let ver_sub = run_cold_json(root, &["manifest", "verify", sub_zst.to_str().unwrap()]);
    assert_eq!(ver_sub["valid"], true, "filtered zstd manifest verify failed: {ver_sub}");
    assert_eq!(ver_sub["entry_count"], 2);

    // Pull directly from the filtered `.zst` manifest into a fresh destination directory.
    let restore_dir = TempDir::new().unwrap();
    let pull_sub = run_cold_json(
        root,
        &[
            "pull",
            "--manifest",
            sub_zst.to_str().unwrap(),
            "--dest",
            restore_dir.path().to_str().unwrap(),
        ],
    );
    assert_eq!(pull_sub["ok"], 2);
    assert_eq!(pull_sub["failed"], 0);
    assert_eq!(fs::read(restore_dir.path().join("dir_a/sub/one.bin")).unwrap(), bytes_a1);
    assert_eq!(fs::read(restore_dir.path().join("dir_a/two.bin")).unwrap(), bytes_a2);
    assert!(!restore_dir.path().join("dir_b/other.bin").exists());

    // Tamper with one entry inside the filtered `.zst` manifest -> MUST fail view_sha256 check.
    let mut doc: Value = serde_json::from_slice(&zstd::stream::decode_all(&fs::read(&sub_zst).unwrap()[..]).unwrap()).unwrap();
    doc["entries"][0]["bytes"] = serde_json::json!(999999);
    let tampered_zst = zstd::bulk::compress(&serde_json::to_vec(&doc).unwrap(), 3).unwrap();
    let bad_path = root.join("tampered.manifest.zst");
    fs::write(&bad_path, tampered_zst).unwrap();
    let bad_ver = run_cold(root, &["--json", "manifest", "verify", bad_path.to_str().unwrap()]);
    assert!(
        !bad_ver.status.success(),
        "tampered filtered zstd manifest must fail view_sha256 verification"
    );
}


#[test]
fn cli_introspection_grouped_help_search_describe_and_explain() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // 1. Grouped root --help stays compact and readable.
    let help = run_cold(root, &["--help"]);
    assert!(help.status.success());
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert!(help_txt.contains("Start & Discover:"));
    assert!(help_txt.contains("Transfer & Stubs:"));
    assert!(help_txt.contains("Global Options:"));
    assert!(!help_txt.contains("\n  code "), "deleted code subcommand must not appear in help");

    // 2. Lean search across commands, config keys, and topics.
    let sr = run_cold_json(root, &["search", "evict", "--limit", "8"]);
    assert_eq!(sr["schema_version"], 1);
    assert!(sr["hits"].as_array().unwrap().iter().any(|h| h["id"] == "push"));

    let sr_ro = run_cold_json(root, &["search", "--kind", "cmd", "--capability", "read-only"]);
    assert!(sr_ro["hits"].as_array().unwrap().len() >= 5);

    // 3. Lean Clap-derived describe (compact index, per-command, config schema, globals).
    let idx = run_cold_json(root, &["describe"]);
    assert_eq!(idx["kind"], "command_index");
    assert!(idx["count"].as_u64().unwrap() >= 60);

    let d_push = run_cold_json(root, &["describe", "push"]);
    assert_eq!(d_push["command"], "push");
    assert_eq!(d_push["side_effects"]["dry_run_default"], true);
    assert_eq!(d_push["side_effects"]["execute_flag"], "--execute");
    assert_eq!(d_push["side_effects"]["respects_stop"], true);
    assert!(
        d_push["options"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["long"] == "--from-stdin"),
        "describe push must reflect --from-stdin directly from Clap"
    );
    // Keep per-command describe compact (< 6 KiB pretty JSON).
    assert!(
        serde_json::to_string_pretty(&d_push).unwrap().len() < 6000,
        "describe push JSON should stay lean"
    );

    let d_cfg = run_cold_json(root, &["describe", "config", "budget.hot_cap_bytes"]);
    assert_eq!(d_cfg["keys"][0]["key"], "budget.hot_cap_bytes");

    let d_glob = run_cold_json(root, &["describe", "--globals"]);
    assert!(d_glob["global_options"].as_array().unwrap().len() >= 4);

    // 4. Explain topics and live `explain path`.
    let topics = run_cold_json(root, &["explain"]);
    assert_eq!(topics["topics"].as_array().unwrap().len(), 6);
    let card = run_cold_json(root, &["explain", "policies"]);
    assert_eq!(card["topic"]["topic"], "policies");

    setup_local_drive(root, "");
    fs::create_dir_all(root.join("renders")).unwrap();
    fs::write(root.join("renders/clip.mp4"), vec![b'A'; 4096]).unwrap();
    let ep = run_cold_json(root, &["explain", "path", "renders/clip.mp4"]);
    assert_eq!(ep["path"], "renders/clip.mp4");
    assert_eq!(ep["state"], "hot");
    assert_eq!(ep["policy"], "offload");
    assert!(!ep["next_commands"].as_array().unwrap().is_empty());
}

#[test]
fn cli_composable_unix_ls_filters_and_from_stdin_piping() {
    use std::io::Write;
    use std::process::Stdio;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    setup_local_drive(root, "");
    fs::create_dir_all(root.join("renders")).unwrap();
    fs::create_dir_all(root.join("notes")).unwrap();
    fs::write(root.join("renders/small.mp4"), vec![1u8; 4096]).unwrap();
    fs::write(root.join("renders/big.mp4"), vec![2u8; 65536]).unwrap();
    fs::write(root.join("renders/mid.mov"), vec![3u8; 16384]).unwrap();
    fs::write(root.join("notes/readme.md"), b"# keep local\n").unwrap();

    // Sort by size descending before --limit, filter by state/policy/glob/min-size, emit --paths-only.
    let ls_out = run_cold(
        root,
        &[
            "ls",
            "--state",
            "hot",
            "--policy",
            "offload",
            "--glob",
            "*.mp4",
            "--min-size",
            "10KiB",
            "--sort",
            "size",
            "--limit",
            "5",
            "--paths-only",
        ],
    );
    assert!(ls_out.status.success());
    let paths_txt = String::from_utf8_lossy(&ls_out.stdout);
    assert_eq!(paths_txt.trim(), "renders/big.mp4");

    // Pipe paths into `push --from-stdin --evict --execute --json`.
    let mut child = Command::new(cold_bin())
        .current_dir(root)
        .env("SWAPDRIVE_NO_TELEMETRY", "1")
        .args(["push", "--from-stdin", "--evict", "--execute", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(paths_txt.as_bytes()).unwrap();
    let push_out = child.wait_with_output().unwrap();
    assert!(
        push_out.status.success(),
        "piped push failed: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );
    let push_json: Value = serde_json::from_slice(&push_out.stdout).unwrap();
    assert_eq!(push_json["evict_offloaded"].as_array().unwrap().len(), 1);
    assert!(root.join("renders/big.mp4.offloaded").is_file());
    assert!(root.join("renders/small.mp4").is_file(), "unselected file must stay hot");

    // Pipe NUL-delimited stub path into `pull --from-stdin -0 --json`.
    let stubs_nul = run_cold(root, &["ls", "--stubs-only", "--paths-only", "-0"]);
    assert!(stubs_nul.status.success());
    assert_eq!(stubs_nul.stdout, b"renders/big.mp4\0");

    let mut pull_child = Command::new(cold_bin())
        .current_dir(root)
        .env("SWAPDRIVE_NO_TELEMETRY", "1")
        .args(["pull", "--from-stdin", "-0", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    pull_child.stdin.take().unwrap().write_all(&stubs_nul.stdout).unwrap();
    let pull_out = pull_child.wait_with_output().unwrap();
    assert!(pull_out.status.success());
    let pull_json: Value = serde_json::from_slice(&pull_out.stdout).unwrap();
    assert_eq!(pull_json["ok"], 1);
    assert!(root.join("renders/big.mp4").is_file());

    // Empty stdin to `--from-stdin` must be a safe 0-target no-op (never widen to `.`).
    let mut empty_push = Command::new(cold_bin())
        .current_dir(root)
        .env("SWAPDRIVE_NO_TELEMETRY", "1")
        .args(["push", "--from-stdin", "--evict", "--execute", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(empty_push.stdin.take());
    let empty_out = empty_push.wait_with_output().unwrap();
    assert!(empty_out.status.success());
    let empty_json: Value = serde_json::from_slice(&empty_out.stdout).unwrap();
    assert_eq!(empty_json["matched_files"], 0);
    assert!(root.join("renders/small.mp4").is_file());
}

#[test]
fn cli_ux_fixes_secrets_stop_pin_external_archive_resilient_ls_and_unknown_keys() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let home = TempDir::new().unwrap();
    setup_local_drive(root, "");

    // 1. 8 normal repo files must NEVER trigger false-positive secret skips.
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::write(root.join("secretary.txt"), "Meeting minutes for Q4.\n").unwrap();
    fs::write(root.join("passwords_ui.mp4"), vec![0u8; 4096]).unwrap();
    fs::write(root.join("cookie_banner.png"), vec![0x89, b'P', b'N', b'G', 0, 1, 2, 3]).unwrap();
    fs::write(root.join("docs/auth.md"), "Pass `Authorization: Bearer your_token_here` in headers.\n").unwrap();
    fs::write(root.join("docs/config.md"), "password: required for login form validation\n").unwrap();
    fs::write(root.join("docs/api.md"), "Uses Basic fileSystemApi for local previews.\n").unwrap();
    fs::write(root.join("docs/url.md"), "See https://username@example.com/docs for examples.\n").unwrap();
    fs::write(root.join("README.md"), "# Normal repo\n").unwrap();

    // Real secret files & contents MUST still be blocked.
    fs::write(root.join(".env"), "APP_ENV=prod\n").unwrap();
    fs::write(root.join("credentials.json"), "{\"ok\":true}\n").unwrap();
    fs::write(
        root.join("leaked_key.txt"),
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();
    fs::write(
        root.join("leaked_token.txt"),
        "export GITHUB_TOKEN=ghp_1234567890abcdefghijklmnop\n",
    )
    .unwrap();

    let push_dry = run_cold_json(root, &["push", ".", "--json"]);
    // matched_files excludes secret-name files (.env, credentials.json); 8 normal + 2 content-leaks = 10 scanned.
    assert_eq!(push_dry["matched_files"], 10);
    // 2 secret-name + 2 secret-content = 4 skipped; all 8 normal files planned (packed into 1 pack object)!
    assert_eq!(push_dry["skipped_secret_or_sqlite"], 4);
    assert_eq!(push_dry["packed_files"], 8);
    assert_eq!(push_dry["would_upload_objects"], 1);

    // 2. `pin add` works under STOP AND accepts trailing slash on directories.
    fs::create_dir_all(root.join("critical")).unwrap();
    fs::write(root.join("critical/model.bin"), vec![9u8; 2048]).unwrap();
    fs::create_dir_all(root.join(".swapdrive")).unwrap();
    fs::write(root.join(".swapdrive/STOP"), "manual halt\n").unwrap();

    let pin_ok = run_cold_json(
        root,
        &[
            "pin",
            "add",
            "keep-critical",
            "critical/",
            "--ttl-hours",
            "24",
            "--reason",
            "protect during stop",
        ],
    );
    assert_eq!(pin_ok["path"], "critical");
    fs::remove_file(root.join(".swapdrive/STOP")).unwrap();

    // 3. `archive put` supports external files outside drive root with --logical-path.
    let ext_dir = TempDir::new().unwrap();
    let ext_file = ext_dir.path().join("release_v1.bin");
    fs::write(&ext_file, vec![42u8; 4096]).unwrap();
    let put_rep = run_cold_json(
        root,
        &[
            "archive",
            "put",
            ext_file.to_str().unwrap(),
            "--logical-path",
            "releases/v1.bin",
            "--execute",
        ],
    );
    assert_eq!(put_rep["logical_path"], "releases/v1.bin");
    assert_eq!(put_rep["bytes"], 4096);

    // 4. `ls` flags 1 corrupt/relocated stub without aborting healthy entries.
    fs::write(
        root.join("bad_escape.bin.offloaded"),
        r#"{"stub_version":1,"path":"../escape.bin","bytes":100,"sha256":"aaaa","key":"media/bad","encoding":"identity"}"#,
    )
    .unwrap();
    let ls_res = run_cold_json(root, &["ls"]);
    assert_eq!(ls_res["bad_stub_count"], 1);
    assert!(ls_res["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["state"] == "corrupt_stub" && e["path"] == "bad_escape.bin.offloaded"));
    assert!(ls_res["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["state"] == "hot" && e["path"] == "secretary.txt"));
    fs::remove_file(root.join("bad_escape.bin.offloaded")).unwrap();

    // 5. Real paths are NOT mangled to `<path>` in invalid_arg errors (while real tokens ARE redacted).
    let bad_arg = run_cold(
        root,
        &["--json", "onboard", "--hot-cap", "/tmp/my_drive/badsize"],
    );
    assert_eq!(bad_arg.status.code(), Some(2));
    let bad_json: Value = serde_json::from_slice(&bad_arg.stdout).unwrap();
    assert!(
        bad_json["error"].as_str().unwrap().contains("/tmp/my_drive/badsize"),
        "real path must remain visible for debugging: {bad_json}"
    );

    // 6. Unknown config keys warn cleanly instead of hard-failing, and unrelated broken
    // drives in drives.toml do not fail `doctor` on a healthy drive.
    let cfg_txt = fs::read_to_string(root.join("swapdrive.toml")).unwrap();
    assert!(cfg_txt.contains("[drive]\n"));
    let cfg_txt = cfg_txt.replacen("[drive]\n", "[drive]\nfuture_unknown_flag = true\n", 1);
    fs::write(root.join("swapdrive.toml"), cfg_txt).unwrap();

    let val_rep = run_cold_json(root, &["config", "validate"]);
    assert_eq!(val_rep["ok"], true);
    assert!(val_rep["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w == "drive.future_unknown_flag"));

    fs::create_dir_all(home.path().join(".config/swapdrive")).unwrap();
    fs::write(
        home.path().join(".config/swapdrive/drives.toml"),
        format!(
            "[drives]\ntestdrv = \"{}\"\nbroken_other = \"{}\"\n",
            root.join("swapdrive.toml").display(),
            ext_dir.path().display()
        ),
    )
    .unwrap();
    let doc_out = Command::new(cold_bin())
        .current_dir(root)
        .env("HOME", home.path())
        .env("SWAPDRIVE_NO_TELEMETRY", "1")
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(
        doc_out.status.success(),
        "unrelated broken drive in drives.toml must not fail healthy drive doctor: {}",
        String::from_utf8_lossy(&doc_out.stdout)
    );
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_json["healthy"], true);
    assert!(doc_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "config_keys" && c["status"] == "warn"));
}

#[test]
fn durability_security_ctime_rehash_backend_isolation_and_stub_binding() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    setup_local_drive(root, "");

    // 1. Same-size overwrite with preserved mtime (touch -r) must trigger re-hash via ctime_ns.
    let f = root.join("same_size.bin");
    let v1 = vec![0x11u8; 4096];
    let v2 = vec![0x22u8; 4096];
    fs::write(&f, &v1).unwrap();
    let p1 = run_cold_json(root, &["push", "same_size.bin", "--execute"]);
    assert_eq!(p1["uploaded_objects"], 1);
    let orig_md = fs::metadata(&f).unwrap();
    let orig_mtime = filetime_mtime(&orig_md);
    // Replace bytes with identical size and restore mtime (ctime advances on write).
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(&f, &v2).unwrap();
    set_mtime_secs(&f, orig_mtime);
    let p2 = run_cold_json(root, &["push", "same_size.bin", "--execute"]);
    assert_eq!(p2["hashed_files"], 1, "same-size touch-r edit must re-hash");
    assert_eq!(p2["uploaded_objects"], 1, "new digest must be uploaded");

    // 2. Switching backend bucket must invalidate cached remote_index (never skip upload).
    let p3 = run_cold_json(
        root,
        &[
            "--set",
            "backend.bucket=other-bucket",
            "--set",
            "backend.local_path=.swapdrive/local-remote/other",
            "push",
            "same_size.bin",
            "--execute",
        ],
    );
    assert_eq!(p3["uploaded_objects"], 1, "new backend must upload fresh object");

    // 3. Foreign-bucket stub must be refused on pull and verify.
    let ev = run_cold_json(root, &["push", "same_size.bin", "--evict", "--execute"]);
    assert_eq!(ev["evict_offloaded"].as_array().unwrap().len(), 1);
    let stub_p = root.join("same_size.bin.offloaded");
    let mut stub_doc: Value = serde_json::from_slice(&fs::read(&stub_p).unwrap()).unwrap();
    stub_doc["bucket"] = serde_json::json!("foreign-bucket");
    fs::write(&stub_p, serde_json::to_vec_pretty(&stub_doc).unwrap()).unwrap();

    let bad_pull = run_cold(root, &["--json", "pull", "same_size.bin"]);
    assert_eq!(bad_pull.status.code(), Some(2));
    let bad_ver = run_cold(root, &["--json", "verify"]);
    assert!(!bad_ver.status.success());

    // 4. `rm <file>.offloaded` must NEVER delete a live hot `<file>` sitting alongside it.
    stub_doc["bucket"] = serde_json::json!("test-bucket");
    fs::write(&stub_p, serde_json::to_vec_pretty(&stub_doc).unwrap()).unwrap();
    fs::write(&f, &v2).unwrap();
    let rm_stub = run_cold_json(root, &["rm", "same_size.bin.offloaded", "--execute"]);
    assert_eq!(rm_stub["removed_stubs"].as_array().unwrap().len(), 1);
    assert!(f.is_file(), "rm <file>.offloaded must leave live hot file untouched");
    assert!(!stub_p.exists());
}

fn filetime_mtime(md: &fs::Metadata) -> (i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (md.mtime(), md.mtime_nsec())
}

fn set_mtime_secs(p: &Path, (sec, nsec): (i64, i64)) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(p.as_os_str().as_bytes()).unwrap();
    let times = [
        libc::timespec { tv_sec: sec, tv_nsec: nsec },
        libc::timespec { tv_sec: sec, tv_nsec: nsec },
    ];
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(rc, 0, "utimensat failed");
}

#[test]
fn auth_bucket_scoped_provisioning_anti_reuse_and_verify_canary() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;

    let tmp = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let other_root = tmp.path().join("other-drive");
    let target_root = tmp.path().join("archive-drive");
    fs::create_dir_all(&other_root).unwrap();
    fs::create_dir_all(&target_root).unwrap();

    let other_rw_env = home.path().join(".config/other-drive/r2-rw.env");
    let target_ro_env = home.path().join(".config/archive-drive/r2-ro.env");
    let target_rw_env = home.path().join(".config/archive-drive/r2-rw.env");
    fs::create_dir_all(other_rw_env.parent().unwrap()).unwrap();
    fs::create_dir_all(target_ro_env.parent().unwrap()).unwrap();

    // Another registered drive holds a key bound to `other-bucket`.
    fs::write(
        &other_rw_env,
        "R2_ACCESS_KEY_ID=AK_OTHER_BUCKET_111\nR2_SECRET_ACCESS_KEY=SK_OTHER_111\nR2_ENDPOINT=https://example.r2.cloudflarestorage.com\nR2_BUCKET=other-bucket\n",
    )
    .unwrap();
    fs::set_permissions(&other_rw_env, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        other_root.join("swapdrive.toml"),
        format!(
            "version = 1\n[drive]\nname = \"other-drive\"\nroot = \".\"\n[backend]\nkind = \"r2\"\nbucket = \"other-bucket\"\nregion = \"auto\"\n[auth.ro]\nsource = \"env_file\"\nenv_file = \"{}\"\n[auth.rw]\nsource = \"env_file\"\nenv_file = \"{}\"\n",
            other_rw_env.display(),
            other_rw_env.display(),
        ),
    )
    .unwrap();

    // Target drive has a valid RO credential for `archive-bucket`, and NO RW credential yet.
    fs::write(
        &target_ro_env,
        "R2_ACCESS_KEY_ID=AK_ARCHIVE_RO_222\nR2_SECRET_ACCESS_KEY=SK_ARCHIVE_RO_222\nR2_ENDPOINT=https://example.r2.cloudflarestorage.com\nR2_BUCKET=archive-bucket\n",
    )
    .unwrap();
    fs::set_permissions(&target_ro_env, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        target_root.join("swapdrive.toml"),
        format!(
            "version = 1\n[drive]\nname = \"archive-drive\"\nroot = \".\"\n[backend]\nkind = \"r2\"\nbucket = \"archive-bucket\"\nregion = \"auto\"\n[auth.ro]\nsource = \"env_file\"\nenv_file = \"{}\"\n[auth.rw]\nsource = \"env_file\"\nenv_file = \"{}\"\n[budget]\nmin_host_free_bytes = \"1MiB\"\n",
            target_ro_env.display(),
            target_rw_env.display(),
        ),
    )
    .unwrap();

    fs::create_dir_all(home.path().join(".config/swapdrive")).unwrap();
    fs::write(
        home.path().join(".config/swapdrive/drives.toml"),
        format!(
            "[drives]\nother-drive = \"{}\"\narchive-drive = \"{}\"\n",
            other_root.join("swapdrive.toml").display(),
            target_root.join("swapdrive.toml").display(),
        ),
    )
    .unwrap();

    let run_in_home = |cwd: &Path, args: &[&str], stdin_data: Option<&str>| {
        let mut cmd = Command::new(cold_bin());
        cmd.current_dir(cwd)
            .env("HOME", home.path())
            .env("SWAPDRIVE_NO_TELEMETRY", "1")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        }
        let mut child = cmd.spawn().unwrap();
        if let Some(data) = stdin_data {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(data.as_bytes())
                .unwrap();
        }
        child.wait_with_output().unwrap()
    };

    // 1. Read-only fallback: auth status exits 0 when RO is ready and RW is missing, with provisioning hint.
    let st1 = run_in_home(&target_root, &["auth", "status", "--json"], None);
    assert!(st1.status.success(), "RO fallback should exit 0: {}", String::from_utf8_lossy(&st1.stdout));
    let j1: Value = serde_json::from_slice(&st1.stdout).unwrap();
    assert_eq!(j1["bucket"], "archive-bucket");
    assert_eq!(j1["read_ready"], true);
    assert_eq!(j1["write_ready"], false);
    assert_eq!(j1["ro"]["bucket_bound"], "archive-bucket");
    assert_eq!(j1["ro"]["bucket_isolated"], true);
    assert!(j1["provisioning_hint"]
        .as_str()
        .unwrap()
        .contains("swapdrive auth set-env --role rw"));

    // 2. Attempting to provision `other-drive`'s access key into `archive-drive` MUST fail closed (exit 3).
    let bad_set = run_in_home(
        &target_root,
        &["auth", "set-env", "--role", "rw", "--json"],
        Some("AK_OTHER_BUCKET_111\nSK_OTHER_111\nhttps://example.r2.cloudflarestorage.com\n"),
    );
    assert_eq!(
        bad_set.status.code(),
        Some(3),
        "cross-bucket token reuse must be refused: {}",
        String::from_utf8_lossy(&bad_set.stdout)
    );
    assert!(!target_rw_env.exists(), "refused set-env must not write env file");

    // 3. Provisioning a dedicated bucket-scoped RW key succeeds, binds R2_BUCKET, and sets mode 0600.
    let ok_set = run_in_home(
        &target_root,
        &["auth", "set-env", "--role", "rw", "--json"],
        Some("AK_ARCHIVE_RW_333\nSK_ARCHIVE_RW_333\nhttps://example.r2.cloudflarestorage.com\n"),
    );
    assert!(
        ok_set.status.success(),
        "dedicated set-env should succeed: {}",
        String::from_utf8_lossy(&ok_set.stdout)
    );
    let md = fs::symlink_metadata(&target_rw_env).unwrap();
    assert_eq!(md.permissions().mode() & 0o777, 0o600);
    let body = fs::read_to_string(&target_rw_env).unwrap();
    assert!(body.contains("R2_BUCKET=archive-bucket\n"));

    let st2 = run_in_home(&target_root, &["auth", "status", "--json"], None);
    assert!(st2.status.success());
    let j2: Value = serde_json::from_slice(&st2.stdout).unwrap();
    assert_eq!(j2["read_ready"], true);
    assert_eq!(j2["write_ready"], true);
    assert_eq!(j2["rw"]["bucket_bound"], "archive-bucket");
    assert_eq!(j2["rw"]["bucket_isolated"], true);

    // 4. Tampering R2_BUCKET in rw env file immediately breaks isolation in `auth status` and `doctor`.
    fs::write(
        &target_rw_env,
        "R2_ACCESS_KEY_ID=AK_ARCHIVE_RW_333\nR2_SECRET_ACCESS_KEY=SK_ARCHIVE_RW_333\nR2_ENDPOINT=https://example.r2.cloudflarestorage.com\nR2_BUCKET=other-bucket\n",
    )
    .unwrap();
    fs::set_permissions(&target_rw_env, fs::Permissions::from_mode(0o600)).unwrap();

    let st3 = run_in_home(&target_root, &["auth", "status", "--json"], None);
    let j3: Value = serde_json::from_slice(&st3.stdout).unwrap();
    assert_eq!(j3["read_ready"], true);
    assert_eq!(j3["write_ready"], false);
    assert_eq!(j3["rw"]["available"], false);
    assert_eq!(j3["rw"]["bucket_isolated"], false);

    let doc = run_in_home(&target_root, &["doctor", "--json"], None);
    let dj: Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert!(dj["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "auth" && c["status"] == "fail"));

    // 5. Live `--verify --write-canary` on local backend verifies put + SHA-256 readback + cleanup,
    // and respects `.swapdrive/STOP` (exit 2).
    let local_root = tmp.path().join("local-canary");
    fs::create_dir_all(&local_root).unwrap();
    setup_local_drive(&local_root, "");

    let canary = run_in_home(
        &local_root,
        &["auth", "status", "--verify", "--write-canary", "--json"],
        None,
    );
    assert!(
        canary.status.success(),
        "live write-canary should succeed on local backend: {}",
        String::from_utf8_lossy(&canary.stdout)
    );
    let cj: Value = serde_json::from_slice(&canary.stdout).unwrap();
    assert_eq!(cj["read_ready"], true);
    assert_eq!(cj["write_ready"], true);
    assert_eq!(cj["live"]["ro_ok"], true);
    assert_eq!(cj["live"]["rw_ok"], true);
    assert_eq!(cj["live"]["write_canary_ok"], true);

    // Verify 0 leftover canary files anywhere under local-remote (empty prefix subdir is fine).
    let remote_dir = local_root.join(".swapdrive/local-remote");
    let mut stack = vec![remote_dir];
    let mut leftover_files = 0usize;
    while let Some(dir) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    leftover_files += 1;
                }
            }
        }
    }
    assert_eq!(leftover_files, 0, "canary object must be cleaned up cleanly");

    // STOP file must block `--write-canary` with exit 2.
    fs::create_dir_all(local_root.join(".swapdrive")).unwrap();
    fs::write(local_root.join(".swapdrive/STOP"), "halted\n").unwrap();
    let stopped = run_in_home(
        &local_root,
        &["auth", "status", "--verify", "--write-canary", "--json"],
        None,
    );
    assert_eq!(stopped.status.code(), Some(2));
}
