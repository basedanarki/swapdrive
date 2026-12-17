use crate::config::ApfsAccounting;
use crate::error::SwapError;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::ffi::{CString, OsString};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Component, Path, PathBuf};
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

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BulkObjKind {
    Reg,
    Dir,
    Lnk,
    Other,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Debug)]
pub struct BulkDirEntry {
    pub name: OsString,
    pub kind: BulkObjKind,
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u64,
    pub mtime_secs: i64,
    pub mtime_ns: i64,
    pub ctime_secs: i64,
    pub ctime_ns: i64,
    pub logical_bytes: u64,
    pub alloc_bytes: u64,
    pub private_bytes: Option<u64>,
    pub is_mount_point: bool,
    pub has_error: bool,
}

/// Bulk-read directory entries + POSIX stat + mount status + APFS `ATTR_CMNEXT_PRIVATESIZE`
/// via macOS `getattrlistbulk(2)` in ~1 kernel syscall per 150-300 entries.
///
/// Returns:
/// - `None` when `getattrlistbulk` is unsupported on this volume (caller falls back to `read_dir`)
/// - `Some(Err(errno))` when opening the directory failed (e.g. `EACCES`)
/// - `Some(Ok(entries))` on success
#[cfg(target_os = "macos")]
pub fn read_dir_bulk_apfs(
    dir: &Path,
    want_private_size: bool,
    want_full_stat: bool,
    tiny_fallback: u64,
) -> Option<std::result::Result<Vec<BulkDirEntry>, i32>> {
    use std::cell::RefCell;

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

    struct FdGuard(libc::c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }

    const ATTR_BIT_MAP_COUNT: u16 = 5;
    const ATTR_CMN_NAME: u32 = 0x0000_0001;
    const ATTR_CMN_DEVID: u32 = 0x0000_0002;
    const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
    const ATTR_CMN_MODTIME: u32 = 0x0000_0400;
    const ATTR_CMN_CHGTIME: u32 = 0x0000_0800;
    const ATTR_CMN_ACCESSMASK: u32 = 0x0002_0000;
    const ATTR_CMN_FILEID: u32 = 0x0200_0000;
    const ATTR_CMN_ERROR: u32 = 0x2000_0000;
    const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;

    const ATTR_DIR_MOUNTSTATUS: u32 = 0x0000_0004;
    const DIR_MNTSTATUS_MNTPOINT: u32 = 0x0000_0001;

    const ATTR_FILE_LINKCOUNT: u32 = 0x0000_0001;
    const ATTR_FILE_ALLOCSIZE: u32 = 0x0000_0004;
    const ATTR_FILE_DATALENGTH: u32 = 0x0000_0200;

    const ATTR_CMNEXT_PRIVATESIZE: u32 = 0x0000_0008;
    const FSOPT_ATTR_CMN_EXTENDED: u64 = 0x0000_0020;

    const VREG: u32 = 1;
    const VDIR: u32 = 2;
    const VLNK: u32 = 5;

    extern "C" {
        fn getattrlistbulk(
            dirfd: libc::c_int,
            alist: *mut libc::c_void,
            attrbuf: *mut libc::c_void,
            bufsize: libc::size_t,
            options: u64,
        ) -> libc::c_int;
    }

    #[inline]
    fn read_u32(buf: &[u8], off: &mut usize) -> Option<u32> {
        let end = off.checked_add(4)?;
        let b: [u8; 4] = buf.get(*off..end)?.try_into().ok()?;
        *off = end;
        Some(u32::from_ne_bytes(b))
    }

    #[inline]
    fn read_i32(buf: &[u8], off: &mut usize) -> Option<i32> {
        let end = off.checked_add(4)?;
        let b: [u8; 4] = buf.get(*off..end)?.try_into().ok()?;
        *off = end;
        Some(i32::from_ne_bytes(b))
    }

    #[inline]
    fn read_u64(buf: &[u8], off: &mut usize) -> Option<u64> {
        let end = off.checked_add(8)?;
        let b: [u8; 8] = buf.get(*off..end)?.try_into().ok()?;
        *off = end;
        Some(u64::from_ne_bytes(b))
    }

    #[inline]
    fn read_i64(buf: &[u8], off: &mut usize) -> Option<i64> {
        let end = off.checked_add(8)?;
        let b: [u8; 8] = buf.get(*off..end)?.try_into().ok()?;
        *off = end;
        Some(i64::from_ne_bytes(b))
    }

    let c_dir = CString::new(dir.as_os_str().as_bytes()).ok()?;
    let fd = unsafe {
        libc::open(
            c_dir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return Some(Err(err));
    }
    let _guard = FdGuard(fd);

    let mut commonattr = ATTR_CMN_RETURNED_ATTRS
        | ATTR_CMN_ERROR
        | ATTR_CMN_NAME
        | ATTR_CMN_DEVID
        | ATTR_CMN_OBJTYPE;
    let mut fileattr = ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH;
    if want_full_stat {
        commonattr |= ATTR_CMN_MODTIME | ATTR_CMN_CHGTIME | ATTR_CMN_ACCESSMASK | ATTR_CMN_FILEID;
        fileattr |= ATTR_FILE_LINKCOUNT;
    }

    let mut want = AttrList {
        bitmapcount: ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr,
        volattr: 0,
        dirattr: ATTR_DIR_MOUNTSTATUS,
        fileattr,
        forkattr: if want_private_size {
            ATTR_CMNEXT_PRIVATESIZE
        } else {
            0
        },
    };
    let options = if want_private_size {
        FSOPT_ATTR_CMN_EXTENDED
    } else {
        0
    };

    thread_local! {
        static BULK_BUF: RefCell<Vec<u8>> = RefCell::new(vec![0u8; 256 * 1024]);
    }

    let mut entries = Vec::new();
    BULK_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        loop {
            let count = unsafe {
                getattrlistbulk(
                    fd,
                    (&mut want as *mut AttrList).cast(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    options,
                )
            };
            if count == 0 {
                return Some(Ok(entries));
            }
            if count < 0 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                if matches!(err, libc::ENOTSUP | libc::EINVAL | libc::ERANGE) {
                    return None;
                }
                return Some(Err(err));
            }

            let mut pos = 0usize;
            for _ in 0..(count as usize) {
                if pos + 24 > buf.len() {
                    return None;
                }
                let entry_len =
                    u32::from_ne_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]])
                        as usize;
                if entry_len < 24 || pos + entry_len > buf.len() {
                    return None;
                }
                let rec = &buf[pos..pos + entry_len];
                pos += entry_len;

                let mut c = 4usize;
                let ret_cmn = read_u32(rec, &mut c)?;
                let _ret_vol = read_u32(rec, &mut c)?;
                let ret_dir = read_u32(rec, &mut c)?;
                let ret_file = read_u32(rec, &mut c)?;
                let ret_fork = read_u32(rec, &mut c)?;

                // Per man 2 getattrlistbulk: ATTR_CMN_ERROR immediately follows ATTR_CMN_RETURNED_ATTRS.
                let mut entry_err = 0u32;
                if (ret_cmn & ATTR_CMN_ERROR) != 0 {
                    entry_err = read_u32(rec, &mut c)?;
                }

                let mut name_bytes: &[u8] = &[];
                if (ret_cmn & ATTR_CMN_NAME) != 0 {
                    let ref_start = c;
                    let data_off = read_i32(rec, &mut c)?;
                    let data_len = read_u32(rec, &mut c)? as usize;
                    if data_off < 0 {
                        return None;
                    }
                    let ns = ref_start.checked_add(data_off as usize)?;
                    let ne = ns.checked_add(data_len)?;
                    let raw = rec.get(ns..ne)?;
                    name_bytes = match raw.iter().position(|&b| b == 0) {
                        Some(z) => &raw[..z],
                        None => raw,
                    };
                }

                if entry_err != 0 {
                    entries.push(BulkDirEntry {
                        name: OsString::from_vec(name_bytes.to_vec()),
                        kind: BulkObjKind::Other,
                        dev: 0,
                        ino: 0,
                        mode: 0,
                        nlink: 1,
                        mtime_secs: 0,
                        mtime_ns: 0,
                        ctime_secs: 0,
                        ctime_ns: 0,
                        logical_bytes: 0,
                        alloc_bytes: 0,
                        private_bytes: None,
                        is_mount_point: false,
                        has_error: true,
                    });
                    continue;
                }

                let mut dev = 0u64;
                if (ret_cmn & ATTR_CMN_DEVID) != 0 {
                    dev = read_i32(rec, &mut c)? as u64;
                }
                let mut kind = BulkObjKind::Other;
                if (ret_cmn & ATTR_CMN_OBJTYPE) != 0 {
                    kind = match read_u32(rec, &mut c)? {
                        VREG => BulkObjKind::Reg,
                        VDIR => BulkObjKind::Dir,
                        VLNK => BulkObjKind::Lnk,
                        _ => BulkObjKind::Other,
                    };
                }
                let mut mtime_secs = 0i64;
                let mut mtime_ns = 0i64;
                if (ret_cmn & ATTR_CMN_MODTIME) != 0 {
                    mtime_secs = read_i64(rec, &mut c)?;
                    let nsec = read_i64(rec, &mut c)?;
                    mtime_ns = mtime_secs
                        .saturating_mul(1_000_000_000)
                        .saturating_add(nsec);
                }
                let mut ctime_secs = 0i64;
                let mut ctime_ns = 0i64;
                if (ret_cmn & ATTR_CMN_CHGTIME) != 0 {
                    ctime_secs = read_i64(rec, &mut c)?;
                    let cnsec = read_i64(rec, &mut c)?;
                    ctime_ns = ctime_secs
                        .saturating_mul(1_000_000_000)
                        .saturating_add(cnsec);
                }
                let mut mode = 0u32;
                if (ret_cmn & ATTR_CMN_ACCESSMASK) != 0 {
                    mode = read_u32(rec, &mut c)? & 0o7777;
                }
                let mut ino = 0u64;
                if (ret_cmn & ATTR_CMN_FILEID) != 0 {
                    ino = read_u64(rec, &mut c)?;
                }

                let mut is_mount_point = false;
                if (ret_dir & ATTR_DIR_MOUNTSTATUS) != 0 {
                    is_mount_point = (read_u32(rec, &mut c)? & DIR_MNTSTATUS_MNTPOINT) != 0;
                }

                let mut nlink = 1u64;
                if (ret_file & ATTR_FILE_LINKCOUNT) != 0 {
                    nlink = read_u32(rec, &mut c)? as u64;
                }
                let mut alloc_bytes = 0u64;
                if (ret_file & ATTR_FILE_ALLOCSIZE) != 0 {
                    alloc_bytes = read_i64(rec, &mut c)?.max(0) as u64;
                }
                let mut logical_bytes = 0u64;
                if (ret_file & ATTR_FILE_DATALENGTH) != 0 {
                    logical_bytes = read_i64(rec, &mut c)?.max(0) as u64;
                }

                let mut priv_opt = None;
                if (ret_fork & ATTR_CMNEXT_PRIVATESIZE) != 0 {
                    let raw = read_i64(rec, &mut c)?;
                    if raw >= 0 {
                        let sz = raw as u64;
                        let adjusted = if sz == 0
                            && alloc_bytes == 0
                            && logical_bytes > 0
                            && logical_bytes <= tiny_fallback
                        {
                            logical_bytes
                        } else {
                            sz
                        };
                        priv_opt = Some(adjusted);
                    }
                }

                entries.push(BulkDirEntry {
                    name: OsString::from_vec(name_bytes.to_vec()),
                    kind,
                    dev,
                    ino,
                    mode,
                    nlink,
                    mtime_secs,
                    mtime_ns,
                    ctime_secs,
                    ctime_ns,
                    logical_bytes,
                    alloc_bytes,
                    private_bytes: priv_opt,
                    is_mount_point,
                    has_error: false,
                });
            }
        }
    })
}

#[inline]
pub fn accounted_bytes_from_raw(
    mode: ApfsAccounting,
    logical: u64,
    alloc_bytes: u64,
    private_opt: Option<u64>,
    tiny_fallback: u64,
) -> (u64, u64, u64) {
    let physical = if alloc_bytes == 0 && logical > 0 && logical <= tiny_fallback {
        logical
    } else {
        logical.min(alloc_bytes)
    };
    let private = match mode {
        ApfsAccounting::Auto | ApfsAccounting::PrivateSize => private_opt.unwrap_or(physical),
        ApfsAccounting::SparseBlocks => physical,
        ApfsAccounting::Logical => logical,
    };
    (private, physical, logical)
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

/// Total capacity in bytes on the filesystem hosting `path`.
pub fn host_disk_bytes(path: &Path) -> Result<(u64, u64)> {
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
    let total = (vfs.f_blocks as u64).saturating_mul(vfs.f_frsize as u64);
    let avail = (vfs.f_bavail as u64).saturating_mul(vfs.f_frsize as u64);
    Ok((total, avail))
}

pub fn host_total_bytes(path: &Path) -> Result<u64> {
    Ok(host_disk_bytes(path)?.0)
}

/// Atomically place `src_part` at `dest` WITHOUT clobbering an existing file at `dest`.
/// Returns `Ok(true)` if `dest` was created from `src_part` (and `src_part` moved/removed),
/// or `Ok(false)` if `dest` already existed (leaving `dest` completely untouched).
/// Uses native single-syscall atomic no-replace rename first (`renamex_np(RENAME_EXCL)` on macOS,
/// `renameat2(RENAME_NOREPLACE)` on Linux), falling back to `hard_link` + `remove_file` only if the
/// filesystem does not support atomic exclusive rename, and failing closed (never plain `rename`)
/// if neither atomic primitive is available.
pub fn place_file_no_clobber(src_part: &Path, dest: &Path) -> Result<bool> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let src_c = CString::new(src_part.as_os_str().as_bytes())
            .context("source path contains interior null byte")?;
        let dst_c = CString::new(dest.as_os_str().as_bytes())
            .context("destination path contains interior null byte")?;
        #[cfg(target_os = "macos")]
        let rc = unsafe { libc::renamex_np(src_c.as_ptr(), dst_c.as_ptr(), libc::RENAME_EXCL) };
        #[cfg(target_os = "linux")]
        let rc = {
            const RENAME_NOREPLACE: libc::c_uint = 1;
            unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    libc::AT_FDCWD,
                    src_c.as_ptr(),
                    libc::AT_FDCWD,
                    dst_c.as_ptr(),
                    RENAME_NOREPLACE,
                ) as libc::c_int
            }
        };
        if rc == 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::AlreadyExists || err.raw_os_error() == Some(libc::EEXIST) {
            return Ok(false);
        }
        let unsupported = matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS) | Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP) | Some(libc::EINVAL)
        );
        if !unsupported {
            return Err(err).with_context(|| {
                format!(
                    "atomic no-clobber rename {} -> {} failed",
                    src_part.display(),
                    dest.display()
                )
            });
        }
    }

    match fs::hard_link(src_part, dest) {
        Ok(()) => {
            if let Err(e) = fs::remove_file(src_part) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    let _ = fs::remove_file(src_part);
                }
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e).with_context(|| {
            format!(
                "atomic non-clobbering placement {} -> {} unsupported or failed (refused unsafe rename)",
                src_part.display(),
                dest.display()
            )
        }),
    }
}

/// Set mtime and permissions directly on an already-open file descriptor (`futimens` + `fchmod`)
/// and return its updated `fstat` metadata without any extra path lookups.
pub fn finalize_fd_mtime_mode(
    file: &File,
    mtime_ns_opt: Option<i64>,
    mode_opt: Option<u32>,
) -> Option<Metadata> {
    let fd = file.as_raw_fd();
    if let Some(ns) = mtime_ns_opt {
        let secs = ns.div_euclid(1_000_000_000) as libc::time_t;
        let sub = ns.rem_euclid(1_000_000_000) as libc::c_long;
        let times = [
            libc::timespec {
                tv_sec: secs,
                tv_nsec: sub,
            },
            libc::timespec {
                tv_sec: secs,
                tv_nsec: sub,
            },
        ];
        unsafe {
            let _ = libc::futimens(fd, times.as_ptr());
        }
    }
    if let Some(mode) = mode_opt {
        unsafe {
            let _ = libc::fchmod(fd, (mode & 0o777) as libc::mode_t);
        }
    }
    file.metadata().ok()
}

/// Strip repeated leading `./` / `.\` prefixes along with any consecutive slashes following them
/// so `.//ALT.TOML` -> `ALT.TOML` and `././/ok.bin` -> `ok.bin`, never leaving a leading `/`.
pub fn strip_leading_dot_slashes(s: &str) -> &str {
    let mut t = s.trim();
    while let Some(rest) = t.strip_prefix("./").or_else(|| t.strip_prefix(".\\")) {
        t = rest.trim_start_matches(['/', '\\']);
    }
    t
}

/// Returns true if `s` (after stripping leading `./`, `.\`, and redundant slash runs after them)
/// starts with a Windows drive-letter prefix such as `C:/...`, `C:\...`, `./C:/...`, `.//C:/...`,
/// or `c:foo`.
pub fn has_windows_drive_prefix(s: &str) -> bool {
    let t = strip_leading_dot_slashes(s);
    let b = t.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Returns true if `c` is a Unicode control character (C0/DEL/C1) or bidirectional override/isolate
/// format character (U+061C, U+200E..=U+200F, U+202A..=U+202E, U+2066..=U+2069) that can spoof
/// paths or inject terminal escapes.
pub fn is_unsafe_control_or_bidi(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Returns true if `s` contains any control/bidi character or backslash invalid in canonical relative paths.
pub fn has_invalid_rel_chars(s: &str) -> bool {
    s.contains('\\') || s.chars().any(is_unsafe_control_or_bidi)
}

/// Returns true if `s` starts with either a Windows drive-letter prefix (`C:/...`, `c:foo`) or
/// a colon-terminated first path segment (`ab:/c`, `x:`), which are refused as remote object keys.
pub fn has_invalid_root_colon_prefix(s: &str) -> bool {
    if has_windows_drive_prefix(s) {
        return true;
    }
    let t = strip_leading_dot_slashes(s);
    t.split(['/', '\\'])
        .next()
        .is_some_and(|seg| !seg.is_empty() && seg.ends_with(':'))
}

/// Resolve the true on-disk casing of an already-validated symlink-free relative path under `root`
/// (e.g. `renders` -> `Renders`, `HOT.BIN` -> `Hot.bin` on case-insensitive APFS), preserving any
/// non-existent tail components verbatim so `push`, `ls`, `info`, `explain`, and `rm` never emit
/// wrong-case keys or stubs.
pub fn canonical_rel_under_root(root: &Path, rel: &str) -> String {
    let root_can = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let full = root.join(rel);
    if let Ok(md) = fs::symlink_metadata(&full) {
        if !md.file_type().is_symlink() {
            if let Ok(can) = full.canonicalize() {
                if let Ok(r) = can.strip_prefix(&root_can) {
                    let s = r.to_string_lossy().replace('\\', "/");
                    if !s.is_empty() {
                        return s;
                    }
                }
            }
        }
    }
    let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    for split_at in (1..parts.len()).rev() {
        let mut pfx = root.to_path_buf();
        for seg in &parts[..split_at] {
            pfx.push(seg);
        }
        if let Ok(md) = fs::symlink_metadata(&pfx) {
            if !md.file_type().is_symlink() {
                if let Ok(can) = pfx.canonicalize() {
                    if let Ok(r) = can.strip_prefix(&root_can) {
                        let base = r.to_string_lossy().replace('\\', "/");
                        let tail = parts[split_at..].join("/");
                        return if base.is_empty() {
                            tail
                        } else {
                            format!("{base}/{tail}")
                        };
                    }
                }
            }
        }
    }
    rel.to_string()
}

/// Normalize and validate a repo-relative path, rejecting traversal, backslashes, absolute paths,
/// Windows drive-letter prefixes, null bytes, and symlinks on ANY component under `root`.
pub fn safe_rel_path(root: &Path, rel: &str) -> Option<(String, PathBuf)> {
    if rel.is_empty()
        || has_invalid_rel_chars(rel)
        || rel.starts_with('/')
        || has_invalid_root_colon_prefix(rel)
    {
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

fn c_segment(seg: &std::ffi::OsStr) -> Result<CString> {
    let bytes = seg.as_bytes();
    if bytes.is_empty() || bytes.contains(&b'/') || bytes.contains(&0) {
        return Err(SwapError::refused(format!(
            "invalid path segment: {:?}",
            seg
        )));
    }
    Ok(CString::new(bytes)?)
}

fn openat_dir(parent_fd: libc::c_int, seg: &CString, allow_follow: bool) -> std::io::Result<File> {
    let mut flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    if !allow_follow {
        flags |= libc::O_NOFOLLOW;
    }
    let fd = unsafe { libc::openat(parent_fd, seg.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Walk `path` one component at a time using descriptor-pinned `openat(..., O_DIRECTORY | O_NOFOLLOW)`,
/// optionally creating missing directories via `mkdirat` (handling concurrent `EEXIST` safely).
/// Rejects parent traversal (`..`) and symlinks at every depth (permitting only macOS depth-1 OS root
/// aliases `/var`, `/tmp`, `/etc`). Returns a pinned directory `File` handle with zero TOCTOU exposure.
pub fn open_dir_nofollow_walk(path: &Path, create_missing: bool) -> Result<(File, PathBuf)> {
    if path.as_os_str().is_empty() {
        return Err(SwapError::refused("directory path must not be empty"));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(SwapError::refused(format!(
                "path must not contain parent traversal: {}",
                path.display()
            )));
        }
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let root_c = CString::new("/")?;
    let mut cur_fd = openat_dir(libc::AT_FDCWD, &root_c, false)
        .context("failed opening root directory /")?;
    let mut cur_path = PathBuf::from("/");
    let mut depth = 0usize;

    for comp in abs.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                return Err(SwapError::refused(format!(
                    "path must not contain parent traversal: {}",
                    path.display()
                )));
            }
            Component::Prefix(_) => {}
            Component::Normal(seg) => {
                depth += 1;
                cur_path.push(seg);
                let cseg = c_segment(seg)?;
                let is_macos_root_alias = cfg!(target_os = "macos")
                    && depth == 1
                    && matches!(seg.to_str(), Some("var" | "tmp" | "etc"));
                match openat_dir(cur_fd.as_raw_fd(), &cseg, is_macos_root_alias) {
                    Ok(next_fd) => {
                        cur_fd = next_fd;
                    }
                    Err(e) if create_missing && e.kind() == std::io::ErrorKind::NotFound => {
                        let rc = unsafe { libc::mkdirat(cur_fd.as_raw_fd(), cseg.as_ptr(), 0o755) };
                        if rc != 0 {
                            let mk_err = std::io::Error::last_os_error();
                            if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                                return Err(mk_err).with_context(|| {
                                    format!("mkdirat failed at {}", cur_path.display())
                                });
                            }
                        }
                        cur_fd = openat_dir(cur_fd.as_raw_fd(), &cseg, false).map_err(|oe| {
                            if oe.raw_os_error() == Some(libc::ELOOP)
                                || oe.raw_os_error() == Some(libc::ENOTDIR)
                            {
                                SwapError::refused(format!(
                                    "directory traverses symlink or non-directory: {}",
                                    cur_path.display()
                                ))
                            } else {
                                anyhow::Error::from(oe)
                                    .context(format!("openat failed at {}", cur_path.display()))
                            }
                        })?;
                    }
                    Err(e)
                        if e.raw_os_error() == Some(libc::ELOOP)
                            || e.raw_os_error() == Some(libc::ENOTDIR) =>
                    {
                        return Err(SwapError::refused(format!(
                            "path traverses symlink or non-directory: {}",
                            cur_path.display()
                        )));
                    }
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("openat directory failed at {}", cur_path.display())
                        });
                    }
                }
            }
        }
    }
    Ok((cur_fd, cur_path))
}

/// Walk relative directory components under an already-pinned `root_fd` using `openat(..., O_NOFOLLOW)`
/// and `mkdirat` (handling concurrent `EEXIST` cleanly).
pub fn open_rel_dir_nofollow_create(root_fd: &File, rel_dir: &str) -> Result<File> {
    let mut cur_fd = root_fd.try_clone()?;
    if rel_dir.is_empty() || rel_dir == "." {
        return Ok(cur_fd);
    }
    for seg in rel_dir.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(SwapError::refused(format!(
                "invalid relative directory path: {rel_dir:?}"
            )));
        }
        let cseg = CString::new(seg)?;
        match openat_dir(cur_fd.as_raw_fd(), &cseg, false) {
            Ok(next_fd) => cur_fd = next_fd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let rc = unsafe { libc::mkdirat(cur_fd.as_raw_fd(), cseg.as_ptr(), 0o755) };
                if rc != 0 {
                    let mk_err = std::io::Error::last_os_error();
                    if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(mk_err)
                            .with_context(|| format!("mkdirat failed for {rel_dir:?}"));
                    }
                }
                cur_fd = openat_dir(cur_fd.as_raw_fd(), &cseg, false).map_err(|oe| {
                    if oe.raw_os_error() == Some(libc::ELOOP)
                        || oe.raw_os_error() == Some(libc::ENOTDIR)
                    {
                        SwapError::refused(format!(
                            "relative directory traverses symlink or non-directory: {rel_dir:?}"
                        ))
                    } else {
                        anyhow::Error::from(oe)
                            .context(format!("openat failed for {rel_dir:?}"))
                    }
                })?;
            }
            Err(e)
                if e.raw_os_error() == Some(libc::ELOOP)
                    || e.raw_os_error() == Some(libc::ENOTDIR) =>
            {
                return Err(SwapError::refused(format!(
                    "relative directory traverses symlink or non-directory: {rel_dir:?}"
                )));
            }
            Err(e) => return Err(e).with_context(|| format!("openat failed for {rel_dir:?}")),
        }
    }
    Ok(cur_fd)
}

/// Open a regular file by walking every parent component with `openat(..., O_DIRECTORY | O_NOFOLLOW)`
/// and then opening the leaf with `openat(..., O_RDONLY | O_NOFOLLOW)`. Eliminates parent-symlink TOCTOU.
pub fn open_file_nofollow_walk(path: &Path) -> Result<(File, PathBuf)> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let parent = abs
        .parent()
        .ok_or_else(|| SwapError::refused(format!("file path has no parent: {}", path.display())))?;
    let leaf = abs
        .file_name()
        .ok_or_else(|| SwapError::refused(format!("file path has no filename: {}", path.display())))?;
    let (dir_fd, clean_parent) = open_dir_nofollow_walk(parent, false)?;
    let c_leaf = c_segment(leaf)?;
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(SwapError::refused(format!(
                "refused symlinked file: {}",
                abs.display()
            )));
        }
        return Err(err).with_context(|| format!("openat O_NOFOLLOW failed: {}", abs.display()));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let md = file.metadata()?;
    if !md.is_file() {
        return Err(SwapError::refused(format!(
            "not a regular file: {}",
            abs.display()
        )));
    }
    Ok((file, clean_parent.join(leaf)))
}

/// Open a regular file inside a pinned directory descriptor using `openat(..., O_RDONLY | O_NOFOLLOW)`.
pub fn open_file_in_dir_nofollow(dir_fd: &File, name: &str) -> Result<Option<File>> {
    let cname = CString::new(name)?;
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(SwapError::refused(format!(
                "refused symlinked file {name:?}"
            )));
        }
        return Err(err).with_context(|| format!("openat failed for {name:?}"));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let md = file.metadata()?;
    if !md.is_file() {
        return Err(SwapError::refused(format!(
            "target {name:?} is not a regular file"
        )));
    }
    Ok(Some(file))
}

/// Create a brand-new temp file inside a pinned directory descriptor via `openat(O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW)`.
pub fn create_unique_in_dir(dir_fd: &File, name: &str, mode: u32) -> Result<File> {
    let cname = CString::new(name)?;
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            cname.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("openat O_CREAT|O_EXCL|O_NOFOLLOW failed for {name:?}"));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Unlink a filename inside a pinned directory descriptor (best-effort ignores `ENOENT`).
pub fn unlink_in_dir(dir_fd: &File, name: &str) -> Result<()> {
    let cname = CString::new(name)?;
    let rc = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), cname.as_ptr(), 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::NotFound {
            return Err(err).with_context(|| format!("unlinkat failed for {name:?}"));
        }
    }
    Ok(())
}

/// Atomically place `src_name` at `dst_name` inside the SAME pinned directory descriptor WITHOUT
/// clobbering any existing entry at `dst_name` (including symlinks!). Zero path re-resolution.
pub fn place_file_no_clobber_in_dir(dir_fd: &File, src_name: &str, dst_name: &str) -> Result<bool> {
    let src_c = CString::new(src_name)?;
    let dst_c = CString::new(dst_name)?;
    let dfd = dir_fd.as_raw_fd();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        #[cfg(target_os = "macos")]
        let rc = unsafe { libc::renameatx_np(dfd, src_c.as_ptr(), dfd, dst_c.as_ptr(), libc::RENAME_EXCL) };
        #[cfg(target_os = "linux")]
        let rc = {
            const RENAME_NOREPLACE: libc::c_uint = 1;
            unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    dfd,
                    src_c.as_ptr(),
                    dfd,
                    dst_c.as_ptr(),
                    RENAME_NOREPLACE,
                ) as libc::c_int
            }
        };
        if rc == 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::AlreadyExists || err.raw_os_error() == Some(libc::EEXIST) {
            return Ok(false);
        }
        let unsupported = matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS) | Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP) | Some(libc::EINVAL)
        );
        if !unsupported {
            return Err(err).with_context(|| {
                format!("descriptor-pinned no-clobber rename {src_name:?} -> {dst_name:?} failed")
            });
        }
    }
    let lrc = unsafe { libc::linkat(dfd, src_c.as_ptr(), dfd, dst_c.as_ptr(), 0) };
    if lrc == 0 {
        let _ = unlink_in_dir(dir_fd, src_name);
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::AlreadyExists || err.raw_os_error() == Some(libc::EEXIST) {
        return Ok(false);
    }
    Err(err).with_context(|| format!("linkat {src_name:?} -> {dst_name:?} failed"))
}

/// Fsync an already-open directory descriptor.
pub fn fsync_dir_fd(dir_fd: &File) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let rc = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_BARRIERFSYNC) };
        if rc == 0 {
            return Ok(());
        }
    }
    dir_fd.sync_all().context("fsync directory fd failed")
}

/// Copy-on-write clone (or byte copy) from an already-open `src_file` into a brand-new `dst_name`
/// inside pinned `dst_dir_fd` (`fclonefileat` on macOS, `FICLONE` on Linux, byte-copy fallback).
pub fn reflink_or_copy_fd_into_dir(src_file: &File, dst_dir_fd: &File, dst_name: &str) -> Result<bool> {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn fclonefileat(
                srcfd: libc::c_int,
                dst_dirfd: libc::c_int,
                dst: *const libc::c_char,
                flags: u32,
            ) -> libc::c_int;
        }
        const CLONE_NOFOLLOW: u32 = 0x0001;
        if let Ok(cd) = CString::new(dst_name) {
            let rc = unsafe {
                fclonefileat(
                    src_file.as_raw_fd(),
                    dst_dir_fd.as_raw_fd(),
                    cd.as_ptr(),
                    CLONE_NOFOLLOW,
                )
            };
            if rc == 0 {
                return Ok(true);
            }
        }
    }
    let mut dst_f = create_unique_in_dir(dst_dir_fd, dst_name, 0o644)?;
    #[cfg(target_os = "linux")]
    {
        const FICLONE: libc::c_ulong = 0x4004_9409;
        let rc = unsafe { libc::ioctl(dst_f.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
        if rc == 0 {
            return Ok(true);
        }
    }
    let mut src_dup = src_file.try_clone()?;
    src_dup.seek(SeekFrom::Start(0))?;
    let res = (|| -> Result<()> {
        std::io::copy(&mut src_dup, &mut dst_f)?;
        dst_f.flush()?;
        Ok(())
    })();
    if let Err(e) = res {
        drop(dst_f);
        let _ = unlink_in_dir(dst_dir_fd, dst_name);
        return Err(e);
    }
    Ok(false)
}

/// Atomically write bytes to `path` using descriptor-pinned `open_dir_nofollow_walk` for all parents,
/// `fstatat(AT_SYMLINK_NOFOLLOW)` rejecting symlinked/directory targets, unique `O_EXCL|O_NOFOLLOW`
/// temp file, `sync_all`, descriptor-pinned `renameat`, and `fsync_dir_fd`.
pub fn write_file_atomic_nofollow(path: &Path, data: &[u8]) -> Result<()> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let parent = abs
        .parent()
        .ok_or_else(|| SwapError::refused(format!("output path has no parent: {}", path.display())))?;
    let leaf = abs
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| SwapError::refused(format!("output path has invalid filename: {}", path.display())))?;
    let (dir_fd, _) = open_dir_nofollow_walk(parent, true)?;
    let c_leaf = CString::new(leaf)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_rc == 0 {
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK || ftype == libc::S_IFDIR {
            return Err(SwapError::refused(format!(
                "refused symlinked or directory output target {}",
                abs.display()
            )));
        }
    }
    let tmp_name = format!(
        ".{leaf}.{}.{}.tmp",
        std::process::id(),
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let mut f = create_unique_in_dir(&dir_fd, &tmp_name, 0o644)?;
    let write_res = (|| -> Result<()> {
        f.write_all(data)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        drop(f);
        let _ = unlink_in_dir(&dir_fd, &tmp_name);
        return Err(e);
    }
    drop(f);
    let c_tmp = CString::new(tmp_name.as_str())?;
    let rrc = unsafe { libc::renameat(dir_fd.as_raw_fd(), c_tmp.as_ptr(), dir_fd.as_raw_fd(), c_leaf.as_ptr()) };
    if rrc != 0 {
        let err = std::io::Error::last_os_error();
        let _ = unlink_in_dir(&dir_fd, &tmp_name);
        return Err(err).with_context(|| format!("renameat failed for {}", abs.display()));
    }
    fsync_dir_fd(&dir_fd)?;
    Ok(())
}

/// Atomically copy a regular file `src` to `dst` via descriptor-pinned no-follow traversal.
pub fn copy_file_atomic_nofollow(src: &Path, dst: &Path) -> Result<()> {
    let (mut reader, _) = open_file_nofollow_walk(src)?;
    let abs = if dst.is_absolute() {
        dst.to_path_buf()
    } else {
        std::env::current_dir()?.join(dst)
    };
    let parent = abs
        .parent()
        .ok_or_else(|| SwapError::refused(format!("output path has no parent: {}", dst.display())))?;
    let leaf = abs
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| SwapError::refused(format!("output path has invalid filename: {}", dst.display())))?;
    let (dir_fd, _) = open_dir_nofollow_walk(parent, true)?;
    let c_leaf = CString::new(leaf)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_rc == 0 {
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK || ftype == libc::S_IFDIR {
            return Err(SwapError::refused(format!(
                "refused symlinked or directory output target {}",
                abs.display()
            )));
        }
    }
    let tmp_name = format!(
        ".{leaf}.{}.{}.tmp",
        std::process::id(),
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let mut writer = create_unique_in_dir(&dir_fd, &tmp_name, 0o644)?;
    let copy_res = (|| -> Result<()> {
        std::io::copy(&mut reader, &mut writer)?;
        writer.flush()?;
        writer.sync_all()?;
        Ok(())
    })();
    if let Err(e) = copy_res {
        drop(writer);
        let _ = unlink_in_dir(&dir_fd, &tmp_name);
        return Err(e);
    }
    drop(writer);
    let c_tmp = CString::new(tmp_name.as_str())?;
    let rrc = unsafe { libc::renameat(dir_fd.as_raw_fd(), c_tmp.as_ptr(), dir_fd.as_raw_fd(), c_leaf.as_ptr()) };
    if rrc != 0 {
        let err = std::io::Error::last_os_error();
        let _ = unlink_in_dir(&dir_fd, &tmp_name);
        return Err(err).with_context(|| format!("renameat failed for {}", abs.display()));
    }
    fsync_dir_fd(&dir_fd)?;
    Ok(())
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

/// Flush a file's data blocks to the storage device queue without issuing a per-file hardware
/// barrier on macOS (`fsync(2)` on macOS, `fdatasync` on Linux). Callers doing a batch of files
/// MUST follow Phase 1 with a single `barrier_sync_path` (`F_BARRIERFSYNC`) before Phase 2
/// renames, per macOS `man 2 fcntl`.
pub fn sync_file_for_barrier(f: &File) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let rc = unsafe { libc::fsync(f.as_raw_fd()) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error()).context("fsync failed");
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        f.sync_data()
            .with_context(|| "fdatasync failed".to_string())?;
        Ok(())
    }
}

/// Flush a file's data blocks with an ordered write barrier (`F_BARRIERFSYNC` on macOS APFS,
/// `fdatasync` on Linux/other Unix) before an atomic rename followed by `fsync_dir` and a full
/// `sync_all` (`F_FULLFSYNC`) WAL commit.
pub fn sync_file_ordered(f: &File) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let rc = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_BARRIERFSYNC) };
        if rc == 0 {
            return Ok(());
        }
    }
    f.sync_data()
        .with_context(|| "ordered file sync failed".to_string())?;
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
    file: File,
    clear_on_drop: bool,
}

impl Drop for FileLock {
    fn drop(&mut self) {
        if self.clear_on_drop {
            let _ = self.file.set_len(0);
        }
    }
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
        Ok(Some(Self {
            file,
            clear_on_drop: false,
        }))
    }

    /// Acquire a blocking exclusive advisory `flock` on `name` inside a pinned directory descriptor
    /// (used for cross-process single-flight coordination on immutable manifest cache fills).
    pub fn acquire_exclusive_blocking_in_dir(dir_fd: &File, name: &str) -> Result<Self> {
        let cname = CString::new(name)?;
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                cname.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("openat lock file failed for {name:?}"));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        loop {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("flock LOCK_EX failed");
        }
        Ok(Self {
            file,
            clear_on_drop: false,
        })
    }

    pub fn try_exclusive_with_content(path: &Path, content: &str) -> Result<Option<Self>> {
        let Some(mut lock) = Self::try_exclusive(path)? else {
            return Ok(None);
        };
        let _ = lock.file.set_len(0);
        let _ = lock.file.seek(SeekFrom::Start(0));
        let _ = lock.file.write_all(content.as_bytes());
        let _ = lock.file.flush();
        lock.clear_on_drop = true;
        Ok(Some(lock))
    }

    pub fn try_shared(path: &Path) -> Result<Option<Self>> {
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
            .with_context(|| format!("open shared lock file failed: {}", path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err).context("flock LOCK_SH|LOCK_NB failed");
        }
        Ok(Some(Self {
            file,
            clear_on_drop: false,
        }))
    }

    /// Acquire a shared reader lock only if the parent directory already exists (never creates
    /// state directories on passive read-only commands, and ignores read-only filesystem errors).
    pub fn try_shared_if_dir_exists(path: &Path) -> Option<Self> {
        let parent = path.parent()?;
        if !parent.is_dir() {
            return None;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .or_else(|_| {
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(path)
            })
            .ok()?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
        if rc != 0 {
            return None;
        }
        Some(Self {
            file,
            clear_on_drop: false,
        })
    }

    pub fn is_exclusively_locked(path: &Path) -> bool {
        let Ok(file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        else {
            return false;
        };
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock;
        }
        false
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
        Ok(Self {
            file,
            clear_on_drop: false,
        })
    }

    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    pub fn try_lock_existing_exclusive(path: &Path) -> Result<Option<Self>> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("open existing lock target failed: {}", path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err).context("flock LOCK_EX|LOCK_NB failed");
        }
        Ok(Some(Self {
            file,
            clear_on_drop: false,
        }))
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

#[inline]
pub fn ctime_ns(meta: &Metadata) -> i64 {
    meta.ctime()
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.ctime_nsec())
}

/// Strict file identity tuple `(st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns)` for
/// read-only TOCTOU checks where no rename occurs (catches `touch -r` / restored-mtime edits).
#[inline]
pub fn stat_identity_strict(meta: &Metadata) -> (u64, u64, u64, i128, i128) {
    let mtime = (meta.mtime() as i128) * 1_000_000_000 + (meta.mtime_nsec() as i128);
    let ctime = (meta.ctime() as i128) * 1_000_000_000 + (meta.ctime_nsec() as i128);
    (meta.dev(), meta.ino(), meta.size(), mtime, ctime)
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

    #[cfg(target_os = "macos")]
    #[test]
    fn getattrlistbulk_matches_lstat_and_private_bytes() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();

        // Normal file, APFS clone, sparse file, subdir, and symlink.
        let orig = root.join("orig.bin");
        let clone = root.join("clone.bin");
        let sparse = root.join("sparse.bin");
        let sub = root.join("subdir");
        let link = root.join("link.bin");

        let mut f = File::create(&orig).unwrap();
        f.write_all(&vec![0x5Au8; 256 * 1024]).unwrap();
        f.sync_all().unwrap();
        drop(f);
        let _ = Command::new("/bin/cp")
            .args(["-c", orig.to_str().unwrap(), clone.to_str().unwrap()])
            .status();
        let sf = File::create(&sparse).unwrap();
        sf.set_len(8 * 1024 * 1024).unwrap();
        drop(sf);
        fs::create_dir(&sub).unwrap();
        std::os::unix::fs::symlink(&orig, &link).unwrap();

        let entries = read_dir_bulk_apfs(&root, true, true, 65536)
            .expect("APFS volume should support getattrlistbulk")
            .expect("read_dir_bulk_apfs should succeed");
        assert_eq!(entries.len(), 5);

        for e in &entries {
            let p = root.join(&e.name);
            let md = fs::symlink_metadata(&p).unwrap();
            assert!(!e.has_error);
            assert_eq!(e.ino, md.ino(), "ino mismatch for {:?}", e.name);
            assert_eq!(e.dev, md.dev(), "dev mismatch for {:?}", e.name);
            assert_eq!(e.mode, md.mode() & 0o7777, "mode mismatch for {:?}", e.name);
            assert_eq!(e.mtime_secs, md.mtime(), "mtime mismatch for {:?}", e.name);
            assert_eq!(e.mtime_ns, mtime_ns(&md), "mtime_ns mismatch for {:?}", e.name);
            assert_eq!(e.ctime_secs, ctime_secs(&md), "ctime mismatch for {:?}", e.name);
            if md.file_type().is_file() {
                assert_eq!(e.kind, BulkObjKind::Reg);
                assert_eq!(e.nlink, md.nlink());
                assert_eq!(e.logical_bytes, md.size());
                let (b_priv, b_phys, b_log) = accounted_bytes_from_raw(
                    ApfsAccounting::Auto,
                    e.logical_bytes,
                    e.alloc_bytes,
                    e.private_bytes,
                    65536,
                );
                let (s_priv, s_phys, s_log) = accounted_bytes(ApfsAccounting::Auto, &p, &md, 65536);
                assert_eq!(b_log, s_log, "logical mismatch for {:?}", e.name);
                assert_eq!(b_phys, s_phys, "physical mismatch for {:?}", e.name);
                assert_eq!(b_priv, s_priv, "private mismatch for {:?}", e.name);
            } else if md.file_type().is_dir() {
                assert_eq!(e.kind, BulkObjKind::Dir);
            } else if md.file_type().is_symlink() {
                assert_eq!(e.kind, BulkObjKind::Lnk);
            }
        }
    }
}
