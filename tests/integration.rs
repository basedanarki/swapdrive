use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn cold_bin() -> &'static str {
    env!("CARGO_BIN_EXE_swapdrive")
}

fn run_cold(cwd: &Path, args: &[&str]) -> std::process::Output {
    Command::new(cold_bin())
        .current_dir(cwd)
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


