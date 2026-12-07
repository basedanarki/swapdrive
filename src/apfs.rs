use crate::config::ApfsAccounting;
use crate::error::SwapError;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
use std::process::Command;

/// Sparse-aware physical byte count (handles delayed allocation and sparse extents).
/// For tiny freshly written APFS files (<= `tiny_fallback` bytes) with delayed allocation
/// (`st_blocks == 0`), fall back to `st_size`.
#[inline]
pub fn physical_sparse_bytes(meta: &Metadata, tiny_fallback: u64) -> u64 {
    let size = meta.size();
    let blocks = meta.blocks();
    if blocks == 0 && size > 0 && size <= tiny_fallback {
        return size;
    }
    size.min(blocks.saturating_mul(512))
}

/// Exact bytes freeing `path` would reclaim on macOS APFS via `getattrlist(ATTR_CMNEXT_PRIVATESIZE)`.
/// Zero for APFS CoW clones whose extents are shared with another file or snapshot.
/// Falls back to `physical_sparse_bytes` on non-macOS or when the volume does not support the attribute.
#[cfg(target_os = "macos")]
pub fn private_bytes(path: &Path, meta: &Metadata, tiny_fallback: u64) -> u64 {
    #[repr(C)]
    struct AttrList {
        bitmapcount: u16,
        reserved: u16,
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    const ATTR_BIT_MAP_COUNT: u16 = 5;
    const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
    const ATTR_CMNEXT_PRIVATESIZE: u32 = 0x0000_0008;
    const FSOPT_NOFOLLOW: libc::c_ulong = 0x01;
    const FSOPT_ATTR_CMN_EXTENDED: libc::c_ulong = 0x20;

    extern "C" {
        fn getattrlist(
            path: *const libc::c_char,
            attrlist: *mut AttrList,
            attrbuf: *mut libc::c_void,
            attrbufsize: libc::size_t,
            options: libc::c_ulong,
        ) -> libc::c_int;
    }

    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return physical_sparse_bytes(meta, tiny_fallback);
    };
    let mut want = AttrList {
        bitmapcount: ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: ATTR_CMN_RETURNED_ATTRS,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: ATTR_CMNEXT_PRIVATESIZE,
    };
    let mut got = [0u8; 32];
    let rc = unsafe {
        getattrlist(
            c_path.as_ptr(),
            &mut want,
            got.as_mut_ptr().cast(),
            got.len(),
            FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED,
        )
    };
    if rc == 0 {
        let returned_fork = u32::from_ne_bytes([got[20], got[21], got[22], got[23]]);
        if (returned_fork & ATTR_CMNEXT_PRIVATESIZE) != 0 {
            let raw = i64::from_ne_bytes([
                got[24], got[25], got[26], got[27], got[28], got[29], got[30], got[31],
            ]);
            if raw >= 0 {
                let sz = raw as u64;
                if sz == 0 && meta.blocks() == 0 && meta.size() > 0 && meta.size() <= tiny_fallback {
                    return meta.size();
                }
                return sz;
            }
        }
    }
    physical_sparse_bytes(meta, tiny_fallback)
}

#[cfg(not(target_os = "macos"))]
pub fn private_bytes(_path: &Path, meta: &Metadata, tiny_fallback: u64) -> u64 {
    physical_sparse_bytes(meta, tiny_fallback)
}

#[inline]
pub fn accounted_bytes(
    mode: ApfsAccounting,
    path: &Path,
    meta: &Metadata,
    tiny_fallback: u64,
) -> (u64, u64, u64) {
    let logical = meta.size();
    let physical = physical_sparse_bytes(meta, tiny_fallback);
    let private = match mode {
        ApfsAccounting::Auto | ApfsAccounting::PrivateSize => {
            private_bytes(path, meta, tiny_fallback)
        }
        ApfsAccounting::SparseBlocks => physical,
        ApfsAccounting::Logical => logical,
    };
    (private, physical, logical)
}

/// Return all active mount point paths on the host using non-blocking `getfsstat(MNT_NOWAIT)` on macOS.
/// Never issues blocking NFS/FUSE RPCs even if a loopback or remote mount is stalled.
#[cfg(target_os = "macos")]
pub fn list_mount_points_nowait() -> HashSet<PathBuf> {
    let mut set = HashSet::new();
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count <= 0 {
        return set;
    }
    let cap = (count as usize).saturating_add(16);
    let mut buf: Vec<libc::statfs> = vec![unsafe { std::mem::zeroed() }; cap];
    let byte_len = (buf.len() * std::mem::size_of::<libc::statfs>()) as libc::c_int;
    let got = unsafe { libc::getfsstat(buf.as_mut_ptr(), byte_len, libc::MNT_NOWAIT) };
    if got <= 0 {
        return set;
    }
    for sfs in &buf[..(got as usize).min(buf.len())] {
        let raw = unsafe { std::ffi::CStr::from_ptr(sfs.f_mntonname.as_ptr()) }.to_bytes();
        let trimmed = if raw.len() > 1 {
            raw.strip_suffix(b"/").unwrap_or(raw)
        } else {
            raw
        };
        let p = PathBuf::from(std::ffi::OsStr::from_bytes(trimmed));
        set.insert(p);
    }
    set
}

#[cfg(not(target_os = "macos"))]
pub fn list_mount_points_nowait() -> HashSet<PathBuf> {
    HashSet::new()
}

/// Normalize a mount-point path lexically by canonicalizing ONLY its parent directory,
/// never calling `lstat`/`realpath` on the mountpoint inode itself (avoids NFS RPC stalls).
pub fn normalize_mount_path_no_touch(mount_dir: &Path) -> PathBuf {
    let Some(name) = mount_dir.file_name() else {
        return mount_dir.to_path_buf();
    };
    match mount_dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent
            .canonicalize()
            .unwrap_or_else(|_| parent.to_path_buf())
            .join(name),
        _ => mount_dir.to_path_buf(),
    }
}

/// Fast non-blocking mount-point check combining `st_dev != root_dev` with the pre-fetched
/// `getfsstat(MNT_NOWAIT)` mount table (no per-directory `statfs` syscall).
#[inline]
pub fn is_mount_point_fast(
    path: &Path,
    meta: &Metadata,
    root_dev: u64,
    mounts: &HashSet<PathBuf>,
) -> bool {
    meta.dev() != root_dev || mounts.contains(path)
}

/// Compute sparse physical (`min(st_size, st_blocks*512)`) and logical bytes inside a single
/// directory tree (such as `r2-vfs-cache`) without crossing mounts or following symlinks.
pub fn dir_sparse_usage(dir: &Path, tiny_fallback: u64, mounts: &HashSet<PathBuf>) -> (u64, u64, u64) {
    if mounts.contains(dir) {
        return (0, 0, 0);
    }
    let Ok(root_md) = fs::symlink_metadata(dir) else {
        return (0, 0, 0);
    };
    if root_md.file_type().is_symlink() || !root_md.is_dir() {
        return (0, 0, 0);
    }
    let root_dev = root_md.dev();
    let mut files = 0u64;
    let mut physical = 0u64;
    let mut logical = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if mounts.contains(&p) {
                continue;
            }
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() || m.dev() != root_dev {
                continue;
            }
            if m.is_dir() {
                stack.push(p);
            } else if m.is_file() {
                files += 1;
                physical = physical.saturating_add(physical_sparse_bytes(&m, tiny_fallback));
                logical = logical.saturating_add(m.size());
            }
        }
    }
    (files, physical, logical)
}

/// Available non-superuser bytes on the filesystem hosting `path`.
pub fn host_free_bytes(path: &Path) -> Result<u64> {
    let probe = if path.exists() {
        path
    } else {
        path.parent().unwrap_or_else(|| Path::new("/"))
    };
    let c_path = CString::new(probe.as_os_str().as_bytes())
        .context("path contains interior null byte")?;
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("statvfs failed for {}", probe.display()));
    }
    Ok((vfs.f_bavail as u64).saturating_mul(vfs.f_frsize as u64))
}

/// Normalize and validate a repo-relative path, rejecting traversal, backslashes, absolute paths,
/// null bytes, and symlinks on ANY component under `root`.
pub fn safe_rel_path(root: &Path, rel: &str) -> Option<(String, PathBuf)> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.starts_with('/') {
        return None;
    }
    let mut norm = rel;
    while let Some(rest) = norm.strip_prefix("./") {
        norm = rest;
    }
    if norm.is_empty() || norm.starts_with('/') || norm.ends_with('/') {
        return None;
    }
    let parts: Vec<&str> = norm.split('/').collect();
    if parts.iter().any(|seg| matches!(*seg, "" | "." | "..")) {
        return None;
    }
    if fs::symlink_metadata(root).ok()?.file_type().is_symlink() {
        return None;
    }
    let mut cur = root.to_path_buf();
    for seg in &parts {
        cur.push(seg);
        if let Ok(md) = fs::symlink_metadata(&cur) {
            if md.file_type().is_symlink() {
                return None;
            }
        }
    }
    Some((parts.join("/"), cur))
}

/// Open a regular file strictly with `O_RDONLY | O_NOFOLLOW`.
pub fn open_nofollow_readonly(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open O_NOFOLLOW failed: {}", path.display()))?;
    let md = f.metadata()?;
    if !md.is_file() {
        return Err(SwapError::refused(format!(
            "not a regular file: {}",
            path.display()
        )));
    }
    Ok(f)
}

/// Create a brand-new temp file atomically with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`.
pub fn create_unique_nofollow(path: &Path, mode: u32) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("create O_EXCL|O_NOFOLLOW failed: {}", path.display()))
}

/// Fsync a directory so atomic renames are durable across power loss.
pub fn fsync_dir(dir: &Path) -> Result<()> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .with_context(|| format!("open dir for fsync failed: {}", dir.display()))?;
    #[cfg(target_os = "macos")]
    {
        // Ordered APFS write barrier; caller issues full F_FULLFSYNC on the WAL journal commit row.
        let rc = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_BARRIERFSYNC) };
        if rc == 0 {
            return Ok(());
        }
    }
    f.sync_all()
        .with_context(|| format!("fsync dir failed: {}", dir.display()))?;
    Ok(())
}

/// Copy-on-write clone `src` to a non-existent `dst` (`clonefile(2)` on macOS APFS,
/// `FICLONE` ioctl on Linux Btrfs/XFS/Bcachefs), falling back to a regular byte copy if unsupported.
/// Returns `Ok(true)` when a zero-copy reflink succeeded, `Ok(false)` when a byte copy was used.
pub fn reflink_or_copy(src: &Path, dst: &Path) -> Result<bool> {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn clonefile(
                src: *const libc::c_char,
                dst: *const libc::c_char,
                flags: u32,
            ) -> libc::c_int;
        }
        const CLONE_NOFOLLOW: u32 = 0x0001;
        if let (Ok(cs), Ok(cd)) = (
            CString::new(src.as_os_str().as_bytes()),
            CString::new(dst.as_os_str().as_bytes()),
        ) {
            let rc = unsafe { clonefile(cs.as_ptr(), cd.as_ptr(), CLONE_NOFOLLOW) };
            if rc == 0 {
                return Ok(true);
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        const FICLONE: libc::c_ulong = 0x4004_9409;
        if let (Ok(sf), Ok(df)) = (
            open_nofollow_readonly(src),
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(dst),
        ) {
            let rc = unsafe { libc::ioctl(df.as_raw_fd(), FICLONE, sf.as_raw_fd()) };
            if rc == 0 {
                return Ok(true);
            }
            drop(df);
            let _ = fs::remove_file(dst);
        }
    }
    fs::copy(src, dst).with_context(|| {
        format!(
            "failed copying {} to {}",
            src.display(),
            dst.display()
        )
    })?;
    Ok(false)
}

/// Advisory `flock` lock guard released automatically on drop.
pub struct FileLock {
    _file: File,
}

impl FileLock {
    pub fn try_exclusive(path: &Path) -> Result<Option<Self>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("open lock file failed: {}", path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err).context("flock LOCK_EX|LOCK_NB failed");
        }
        Ok(Some(Self { _file: file }))
    }

    pub fn lock_existing_exclusive(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("open existing lock target failed: {}", path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error()).context("flock LOCK_EX failed");
        }
        Ok(Self { _file: file })
    }
}

/// Return absolute file paths under `root` currently held open by any process of this UID.
/// Uses native `libproc` vnode inspection on macOS (zero subprocess spawn, zero DNS/socket/NFS stat stalls),
/// `/proc/<pid>/fd` on Linux, and falls back to `lsof -nPb` elsewhere.
/// Returns `None` if inspection fails (caller MUST conservatively refuse eviction!).
#[cfg(target_os = "macos")]
pub fn open_files_under(root: &Path) -> Option<HashSet<String>> {
    const PROC_UID_ONLY: u32 = 4;
    const PROC_PIDFDVNODEPATHINFO: libc::c_int = 2;

    #[repr(C)]
    struct ProcFileInfo {
        fi_openflags: u32,
        fi_status: u32,
        fi_offset: libc::off_t,
        fi_type: i32,
        fi_guardflags: u32,
    }

    #[repr(C)]
    struct VnodeFdInfoWithPath {
        pfi: ProcFileInfo,
        pvip: libc::vnode_info_path,
    }

    let mut prefix = root.to_string_lossy().into_owned();
    if !prefix.ends_with('/') {
        prefix.push('/');
    }
    let canon_prefix = fs::canonicalize(root).ok().and_then(|c| {
        let mut s = c.to_string_lossy().into_owned();
        if !s.ends_with('/') {
            s.push('/');
        }
        (s != prefix).then_some(s)
    });
    let uid = unsafe { libc::getuid() };
    let nbytes = unsafe { libc::proc_listpids(PROC_UID_ONLY, uid, std::ptr::null_mut(), 0) };
    if nbytes <= 0 {
        return None;
    }
    let cap = (nbytes as usize / std::mem::size_of::<libc::pid_t>()) + 64;
    let mut pids = vec![0i32; cap];
    let got = unsafe {
        libc::proc_listpids(
            PROC_UID_ONLY,
            uid,
            pids.as_mut_ptr().cast(),
            (pids.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int,
        )
    };
    if got <= 0 {
        return None;
    }
    let count = (got as usize) / std::mem::size_of::<libc::pid_t>();
    let mut set = HashSet::new();
    let fd_size = std::mem::size_of::<libc::proc_fdinfo>();
    let vpi_size = std::mem::size_of::<VnodeFdInfoWithPath>() as libc::c_int;
    let mut fds: Vec<libc::proc_fdinfo> = Vec::with_capacity(256);

    for &pid in &pids[..count] {
        if pid <= 0 {
            continue;
        }
        let need =
            unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if need <= 0 {
            continue;
        }
        let n_fds = (need as usize / fd_size) + 16;
        fds.resize_with(n_fds, || unsafe { std::mem::zeroed() });
        let fgot = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast(),
                (fds.len() * fd_size) as libc::c_int,
            )
        };
        if fgot <= 0 {
            continue;
        }
        let fcnt = fgot as usize / fd_size;
        for fd in &fds[..fcnt] {
            if fd.proc_fdtype != libc::PROX_FDTYPE_VNODE as u32 {
                continue;
            }
            let mut vpi: VnodeFdInfoWithPath = unsafe { std::mem::zeroed() };
            let vr = unsafe {
                libc::proc_pidfdinfo(
                    pid,
                    fd.proc_fd,
                    PROC_PIDFDVNODEPATHINFO,
                    (&mut vpi as *mut VnodeFdInfoWithPath).cast(),
                    vpi_size,
                )
            };
            if vr <= 0 {
                continue;
            }
            let raw_bytes: &[u8] = unsafe {
                std::slice::from_raw_parts(
                    vpi.pvip.vip_path.as_ptr().cast::<u8>(),
                    std::mem::size_of_val(&vpi.pvip.vip_path),
                )
            };
            let nul = raw_bytes.iter().position(|&b| b == 0).unwrap_or(raw_bytes.len());
            if let Ok(p) = std::str::from_utf8(&raw_bytes[..nul]) {
                if p.starts_with(&prefix) {
                    set.insert(p.to_string());
                } else if let Some(ref cp) = canon_prefix {
                    if let Some(rest) = p.strip_prefix(cp.as_str()) {
                        set.insert(format!("{prefix}{rest}"));
                        set.insert(p.to_string());
                    }
                }
            }
        }
    }
    Some(set)
}

#[cfg(target_os = "linux")]
pub fn open_files_under(root: &Path) -> Option<HashSet<String>> {
    let mut prefix = root.to_string_lossy().into_owned();
    if !prefix.ends_with('/') {
        prefix.push('/');
    }
    let uid = unsafe { libc::getuid() };
    let mut set = HashSet::new();
    let procs = fs::read_dir("/proc").ok()?;
    for ent in procs.flatten() {
        let name = ent.file_name();
        let Some(s) = name.to_str() else { continue };
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(md) = ent.metadata() {
            if md.uid() != uid {
                continue;
            }
        }
        let Ok(fds) = fs::read_dir(ent.path().join("fd")) else {
            continue;
        };
        for f in fds.flatten() {
            if let Ok(target) = fs::read_link(f.path()) {
                let ts = target.to_string_lossy();
                if ts.starts_with(&prefix) {
                    set.insert(ts.into_owned());
                }
            }
        }
    }
    Some(set)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn open_files_under(root: &Path) -> Option<HashSet<String>> {
    let uid = unsafe { libc::getuid() };
    let mut prefix = root.to_string_lossy().into_owned();
    if !prefix.ends_with('/') {
        prefix.push('/');
    }
    let uid_s = uid.to_string();
    let out = Command::new("/usr/sbin/lsof")
        .args(["-nPb", "-Fn", "-u", &uid_s])
        .output()
        .or_else(|_| {
            Command::new("lsof")
                .args(["-nPb", "-Fn", "-u", &uid_s])
                .output()
        })
        .ok()?;
    if !out.status.success() && out.stdout.is_empty() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut set = HashSet::new();
    for line in stdout.lines() {
        if let Some(p) = line.strip_prefix('n') {
            if p.starts_with(&prefix) {
                set.insert(p.to_string());
            }
        }
    }
    Some(set)
}

/// Current file identity tuple `(st_dev, st_ino, st_size, st_mtime_ns)` used for TOCTOU checks.
#[inline]
pub fn stat_identity(meta: &Metadata) -> (u64, u64, u64, i128) {
    let mtime_ns = (meta.mtime() as i128) * 1_000_000_000 + (meta.mtime_nsec() as i128);
    (meta.dev(), meta.ino(), meta.size(), mtime_ns)
}

#[inline]
pub fn mtime_ns(meta: &Metadata) -> i64 {
    meta.mtime()
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.mtime_nsec())
}

#[inline]
pub fn ctime_secs(meta: &Metadata) -> i64 {
    meta.ctime()
}

/// Check Unix `access(path, W_OK)`.
pub fn is_writable(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK) == 0 }
}

/// Restore `(atime, mtime)` in nanoseconds on `path`.
pub fn set_mtime_ns(path: &Path, ns: i64) -> Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())?;
    let secs = ns.div_euclid(1_000_000_000);
    let nsecs = ns.rem_euclid(1_000_000_000);
    let ts = [
        libc::timespec {
            tv_sec: secs as libc::time_t,
            tv_nsec: nsecs as libc::c_long,
        },
        libc::timespec {
            tv_sec: secs as libc::time_t,
            tv_nsec: nsecs as libc::c_long,
        },
    ];
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), ts.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("utimensat failed for {}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod open_file_tests {
    use super::open_files_under;
    use std::fs::File;
    use tempfile::TempDir;

    #[test]
    fn detects_open_file_in_current_process() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let p = root.join("held.bin");
        let _f = File::create(&p).unwrap();
        let open = open_files_under(&root).expect("open_files_under must succeed");
        assert!(
            open.contains(&p.to_string_lossy().into_owned()),
            "expected open file {} in {:?}",
            p.display(),
            open
        );
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "macos")]
    use std::process::Command;
    use super::*;
    #[cfg(target_os = "macos")]
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn safe_rel_path_blocks_traversal_and_symlinks() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::write(root.join("a/b/file.txt"), b"ok").unwrap();
        std::os::unix::fs::symlink(root.join("a/b/file.txt"), root.join("a/link")).unwrap();

        assert!(safe_rel_path(&root, "a/b/file.txt").is_some());
        assert_eq!(safe_rel_path(&root, "./a/b/file.txt").unwrap().0, "a/b/file.txt");
        assert!(safe_rel_path(&root, "../escape").is_none());
        assert!(safe_rel_path(&root, "a/../b").is_none());
        assert!(safe_rel_path(&root, "/etc/passwd").is_none());
        assert!(safe_rel_path(&root, "a\\b").is_none());
        assert!(safe_rel_path(&root, "a/b/").is_none());
        assert!(safe_rel_path(&root, "a/link").is_none());
    }

    #[test]
    fn sparse_file_accounting_avoids_logical_overcount() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("sparse.bin");
        let f = File::create(&p).unwrap();
        f.set_len(16 * 1024 * 1024).unwrap();
        drop(f);
        let md = fs::symlink_metadata(&p).unwrap();
        let phys = physical_sparse_bytes(&md, 65536);
        assert!(phys < 1024 * 1024, "expected sparse physical << 16MiB, got {phys}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apfs_clone_reports_zero_private_bytes() {
        let dir = TempDir::new().unwrap();
        let src = dir.path().join("orig.bin");
        let dst = dir.path().join("clone.bin");
        let mut f = File::create(&src).unwrap();
        let buf = vec![0xA5u8; 256 * 1024];
        f.write_all(&buf).unwrap();
        f.sync_all().unwrap();
        drop(f);

        let status = Command::new("/bin/cp")
            .args(["-c", src.to_str().unwrap(), dst.to_str().unwrap()])
            .status()
            .unwrap();
        if status.success() {
            let md_src = fs::symlink_metadata(&src).unwrap();
            let md_dst = fs::symlink_metadata(&dst).unwrap();
            let priv_src = private_bytes(&src, &md_src, 65536);
            let priv_dst = private_bytes(&dst, &md_dst, 65536);
            assert_eq!(priv_src, 0, "cloned source should have 0 private bytes on APFS");
            assert_eq!(priv_dst, 0, "cloned target should have 0 private bytes on APFS");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn getfsstat_nowait_lists_root_mount_without_blocking() {
        let mounts = list_mount_points_nowait();
        assert!(mounts.contains(Path::new("/")), "expected / in getfsstat mount table");
        let dir = TempDir::new().unwrap();
        let leaf = dir.path().join("nonexistent-nfs-leaf");
        let norm = normalize_mount_path_no_touch(&leaf);
        assert!(norm.ends_with("nonexistent-nfs-leaf"));
    }
}
