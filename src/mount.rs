use crate::auth::resolve_credentials;
use crate::config::{BackendKind, SwapConfig, MountEngine};
use crate::error::SwapError;
use anyhow::{Context, Result};
use serde::Serialize;
use std::fs::{self, File};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[derive(Clone, Debug, Serialize)]
pub struct MountStatus {
    pub engine: String,
    pub mount_dir: String,
    pub cache_dir: String,
    pub mounted: bool,
    pub pid: Option<u32>,
    pub pid_alive: bool,
    pub watch_pid: Option<u32>,
    pub stop_present: bool,
    pub read_only: bool,
}

fn pid_file(state_dir: &Path) -> PathBuf {
    state_dir.join("mount.pid")
}

fn watch_pid_file(state_dir: &Path) -> PathBuf {
    state_dir.join("watch.pid")
}

fn log_file(state_dir: &Path) -> PathBuf {
    state_dir.join("rclone.log")
}

fn read_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse::<u32>().ok()
}

fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

/// Non-blocking mount-table lookup using `getfsstat(MNT_NOWAIT)` on macOS.
/// Never calls `canonicalize()`/`lstat()` on `mount_dir` itself so a busy or hung NFS mount never stalls.
pub fn is_path_mounted(mount_dir: &Path) -> bool {
    let want = crate::apfs::normalize_mount_path_no_touch(mount_dir);
    #[cfg(target_os = "macos")]
    {
        let mounts = crate::apfs::list_mount_points_nowait();
        if !mounts.is_empty() {
            return mounts.contains(&want) || mounts.contains(mount_dir);
        }
    }
    let want_s = want.to_string_lossy();
    let Ok(out) = Command::new("/sbin/mount")
        .output()
        .or_else(|_| Command::new("mount").output())
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some((_, after_on)) = line.split_once(" on ") {
            let mnt = after_on
                .rsplit_once(" (")
                .map(|(p, _)| p)
                .unwrap_or(after_on)
                .trim();
            if mnt == want_s.as_ref() {
                return true;
            }
        }
    }
    false
}

pub fn mount_status(root: &Path, cfg: &SwapConfig) -> MountStatus {
    let mdir = cfg.mount_dir_path(root);
    let cdir = cfg.cache_dir_path(root);
    let sdir = cfg.mount_state_dir_path(root);
    let pid = read_pid(&pid_file(&sdir));
    let alive = pid.map(pid_is_alive).unwrap_or(false);
    let wpid = read_pid(&watch_pid_file(&sdir)).filter(|&p| pid_is_alive(p));
    MountStatus {
        engine: format!("{:?}", cfg.mount.engine).to_ascii_lowercase(),
        mount_dir: mdir.display().to_string(),
        cache_dir: cdir.display().to_string(),
        mounted: is_path_mounted(&mdir),
        pid,
        pid_alive: alive,
        watch_pid: wpid,
        stop_present: cfg.is_stop_present(root),
        read_only: cfg.mount.read_only,
    }
}

pub fn unmount_only(root: &Path, cfg: &SwapConfig) -> Result<()> {
    let mdir = cfg.mount_dir_path(root);
    let sdir = cfg.mount_state_dir_path(root);
    let pid = read_pid(&pid_file(&sdir));

    if is_path_mounted(&mdir) {
        let ok = Command::new("/sbin/umount")
            .arg(&mdir)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
            || Command::new("/sbin/umount")
                .args(["-f"])
                .arg(&mdir)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        if !ok {
            return Err(SwapError::refused(format!(
                "could not unmount {}; retry after closing active readers",
                mdir.display()
            )));
        }
    }

    if let Some(p) = pid {
        if pid_is_alive(p) {
            unsafe {
                libc::kill(p as libc::pid_t, libc::SIGTERM);
            }
            for _ in 0..10 {
                if !pid_is_alive(p) {
                    break;
                }
                thread::sleep(Duration::from_millis(500));
            }
            if pid_is_alive(p) {
                unsafe {
                    libc::kill(p as libc::pid_t, libc::SIGKILL);
                }
            }
        }
    }
    let _ = fs::remove_file(pid_file(&sdir));
    Ok(())
}

pub fn start_mount(root: &Path, cfg: &SwapConfig, cfg_path: &Path) -> Result<MountStatus> {
    if cfg.mount.engine == MountEngine::Disabled {
        return Err(SwapError::refused("mount.engine is \"disabled\" in swapdrive.toml"));
    }
    if cfg.backend.kind == BackendKind::Local {
        return Err(SwapError::refused(
            "mount is only needed for remote S3/R2 backends (local backend is already on disk)",
        ));
    }
    if cfg.backend.kind == BackendKind::Gdrive {
        return Err(SwapError::refused(
            "mount is only available for S3/R2 backends; use `swapdrive pull` for 1-request Range restores from Google Drive",
        ));
    }
    if cfg.is_stop_present(root) {
        let _ = unmount_only(root, cfg);
        return Err(SwapError::refused(format!(
            "STOP file is present ({:?}); refusing to mount",
            cfg.stop_file_path(root)
        )));
    }
    let st = mount_status(root, cfg);
    if st.mounted || st.pid_alive {
        return Err(SwapError::refused(format!(
            "mount already active at {}",
            st.mount_dir
        )));
    }

    let creds = resolve_credentials(&cfg.auth.ro, cfg.backend.endpoint.as_deref())?;
    let bucket = creds
        .bucket_override
        .clone()
        .unwrap_or_else(|| cfg.backend.bucket.clone());
    let region = creds
        .region_override
        .clone()
        .unwrap_or_else(|| cfg.backend.region.clone());

    let mdir = cfg.mount_dir_path(root);
    let cdir = cfg.cache_dir_path(root);
    let sdir = cfg.mount_state_dir_path(root);
    fs::create_dir_all(&mdir)?;
    fs::create_dir_all(&cdir)?;
    fs::create_dir_all(&sdir)?;

    if fs::read_dir(&mdir)?.next().is_some() {
        return Err(SwapError::refused(format!(
            "mount_dir {} must be empty before mounting",
            mdir.display()
        )));
    }

    let remote_spec = {
        let pfx = cfg.normalized_prefix();
        if pfx.is_empty() {
            format!("swapro:{bucket}")
        } else {
            format!("swapro:{bucket}/{}", pfx.trim_end_matches('/'))
        }
    };

    let log_out = File::create(log_file(&sdir))?;
    let log_err = log_out.try_clone()?;

    let mut cmd = Command::new(&cfg.mount.rclone_bin);
    let mut serve_port: Option<u16> = None;

    match cfg.mount.engine {
        MountEngine::RcloneNfs => {
            cmd.args(["nfsmount", &remote_spec])
                .arg(&mdir);
        }
        MountEngine::RcloneServeNfs => {
            let listener = TcpListener::bind("127.0.0.1:0")
                .context("failed binding loopback port for rclone serve nfs")?;
            let port = listener.local_addr()?.port();
            drop(listener);
            serve_port = Some(port);
            cmd.args([
                "serve",
                "nfs",
                &remote_spec,
                "--addr",
                &format!("127.0.0.1:{port}"),
                "--nfs-cache-type",
                &cfg.mount.nfs_cache_type,
            ]);
        }
        MountEngine::Disabled => unreachable!(),
    }

    cmd.args(["--config", "/dev/null"]);
    if cfg.mount.read_only {
        cmd.arg("--read-only");
    }
    cmd.args([
        "--vfs-cache-mode",
        &cfg.mount.vfs_cache_mode,
        "--cache-dir",
    ])
    .arg(&cdir)
    .args([
        "--vfs-cache-max-size",
        &cfg.mount.vfs_cache_max_size,
        "--vfs-cache-max-age",
        &cfg.mount.vfs_cache_max_age,
        "--vfs-cache-min-free-space",
        &cfg.mount.vfs_cache_min_free_space,
        "--vfs-read-chunk-size",
        &cfg.mount.vfs_read_chunk_size,
        "--vfs-read-chunk-size-limit",
        &cfg.mount.vfs_read_chunk_size_limit,
        "--vfs-read-chunk-streams",
        &cfg.mount.vfs_read_chunk_streams.to_string(),
        "--vfs-read-ahead",
        &cfg.mount.vfs_read_ahead,
        "--buffer-size",
        &cfg.mount.buffer_size,
        "--dir-cache-time",
        &cfg.mount.dir_cache_time,
        "--attr-timeout",
        &cfg.mount.attr_timeout,
    ])
    .args(&cfg.mount.extra_args)
    .env_remove("RCLONE_CONFIG_SWAPRO_ACCESS_KEY_ID")
    .env_remove("RCLONE_CONFIG_SWAPRO_SECRET_ACCESS_KEY")
    .env_remove("RCLONE_CONFIG_SWAPRO_ENDPOINT")
    .env("RCLONE_CONFIG_SWAPRO_TYPE", "s3")
    .env("RCLONE_CONFIG_SWAPRO_PROVIDER", "Cloudflare")
    .env("RCLONE_CONFIG_SWAPRO_REGION", &region)
    .env("RCLONE_CONFIG_SWAPRO_NO_CHECK_BUCKET", "true")
    .env("RCLONE_CONFIG_SWAPRO_ENDPOINT", &creds.endpoint)
    .env("RCLONE_CONFIG_SWAPRO_ACCESS_KEY_ID", creds.access_key_id.expose())
    .env(
        "RCLONE_CONFIG_SWAPRO_SECRET_ACCESS_KEY",
        creds.secret_access_key.expose(),
    )
    .stdin(Stdio::null())
    .stdout(Stdio::from(log_out))
    .stderr(Stdio::from(log_err));

    let child = cmd
        .spawn()
        .with_context(|| format!("failed spawning {}", cfg.mount.rclone_bin))?;
    let pid = child.id();
    fs::write(pid_file(&sdir), format!("{pid}\n"))?;
    drop(child);

    thread::sleep(Duration::from_millis(1200));
    if !pid_is_alive(pid) {
        let _ = fs::remove_file(pid_file(&sdir));
        anyhow::bail!(
            "rclone exited during startup; inspect {}",
            log_file(&sdir).display()
        );
    }

    if let Some(port) = serve_port {
        let mut opts = cfg.mount.mount_nfs_opts.clone();
        opts.push(format!("port={port}"));
        opts.push(format!("mountport={port}"));
        if cfg.mount.read_only && !opts.iter().any(|o| o == "rdonly") {
            opts.push("rdonly".to_string());
        }
        let opt_str = opts.join(",");
        let st_mnt = Command::new("/sbin/mount_nfs")
            .args(["-o", &opt_str, "127.0.0.1:/"])
            .arg(&mdir)
            .output()
            .context("failed invoking /sbin/mount_nfs")?;
        if !st_mnt.status.success() {
            let _ = unmount_only(root, cfg);
            anyhow::bail!(
                "mount_nfs failed: {}",
                String::from_utf8_lossy(&st_mnt.stderr).trim()
            );
        }
    }

    // Spawn detached STOP-file auto-unmount sidecar watcher if stop_file is configured.
    if cfg.stop_file_path(root).is_some() {
        if let Ok(exe) = std::env::current_exe() {
            if let Ok(w) = Command::new(exe)
                .arg("--config")
                .arg(cfg_path)
                .args(["mount", "watch-stop"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                let _ = fs::write(watch_pid_file(&sdir), format!("{}\n", w.id()));
            }
        }
    }

    Ok(mount_status(root, cfg))
}

pub fn stop_mount(root: &Path, cfg: &SwapConfig) -> Result<MountStatus> {
    let sdir = cfg.mount_state_dir_path(root);
    if let Some(wp) = read_pid(&watch_pid_file(&sdir)) {
        if pid_is_alive(wp) {
            unsafe {
                libc::kill(wp as libc::pid_t, libc::SIGTERM);
            }
        }
    }
    let _ = fs::remove_file(watch_pid_file(&sdir));
    unmount_only(root, cfg)?;
    Ok(mount_status(root, cfg))
}

pub fn check_stop(root: &Path, cfg: &SwapConfig) -> Result<bool> {
    if cfg.is_stop_present(root) {
        if is_path_mounted(&cfg.mount_dir_path(root)) {
            unmount_only(root, cfg)?;
        }
        return Ok(true);
    }
    Ok(false)
}

pub fn watch_stop_loop(root: &Path, cfg: &SwapConfig) -> Result<()> {
    let poll = Duration::from_secs(cfg.mount.stop_poll_secs.max(1));
    let sdir = cfg.mount_state_dir_path(root);
    loop {
        if cfg.is_stop_present(root) {
            let _ = unmount_only(root, cfg);
            break;
        }
        if let Some(pid) = read_pid(&pid_file(&sdir)) {
            if !pid_is_alive(pid) && !is_path_mounted(&cfg.mount_dir_path(root)) {
                break;
            }
        } else if !is_path_mounted(&cfg.mount_dir_path(root)) {
            break;
        }
        thread::sleep(poll);
    }
    let _ = fs::remove_file(watch_pid_file(&sdir));
    Ok(())
}
