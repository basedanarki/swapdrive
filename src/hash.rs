use anyhow::{Context, Result};
use regex::bytes::Regex as BytesRegex;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

thread_local! {
    static HASH_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static SECRET_HEAD: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

pub const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Fast binary-header heuristic matching git/ripgrep/gitleaks:
/// any NUL byte in the first 512 bytes, or >=6.25% non-whitespace ASCII control bytes
/// (with at least 16 control bytes), marks high-entropy binary media (MP4/PNG/Parquet/Zstd)
/// so the default text secret scanner does not burn CPU regex-scanning megabytes of media frames.
#[inline]
pub fn is_likely_binary_header(head: &[u8]) -> bool {
    let probe = &head[..head.len().min(512)];
    if probe.is_empty() {
        return false;
    }
    if probe.contains(&0) {
        return true;
    }
    if probe.len() >= 128 {
        let ctrl = probe
            .iter()
            .filter(|&&b| b < 0x09 || (0x0E..0x20).contains(&b))
            .count();
        if ctrl >= 16 && ctrl * 16 >= probe.len() {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy)]
pub enum SecretContentScan<'a> {
    None,
    /// Uses `DEFAULT_SECRET_CONTENT_REGEX` lazily only on non-binary files.
    DefaultLazy,
    /// Always runs the caller's custom regex (no binary skip).
    Custom(&'a BytesRegex),
}

#[derive(Debug, Clone)]
pub struct HashOutcome {
    pub sha256: String,
    pub blake3: Option<String>,
    pub is_sqlite: bool,
    pub has_secret: bool,
}

/// Single-pass streaming hash over an open `File` (rewinds to offset 0 first).
/// Uses hardware-accelerated SHA-256 (ARMv8 Crypto on Apple Silicon) and optional BLAKE3.
/// Simultaneously inspects the file header for SQLite magic and optional secret content regex.
pub fn hash_reader_full(
    file: &mut File,
    buf_bytes: usize,
    compute_blake3: bool,
    secret_re: Option<&BytesRegex>,
    secret_scan_max: usize,
) -> Result<HashOutcome> {
    let scan = match secret_re {
        Some(re) => SecretContentScan::Custom(re),
        None => SecretContentScan::None,
    };
    hash_reader_full_fast(file, buf_bytes, compute_blake3, scan, secret_scan_max)
}

pub fn hash_reader_full_fast(
    file: &mut File,
    buf_bytes: usize,
    compute_blake3: bool,
    secret_scan: SecretContentScan<'_>,
    secret_scan_max: usize,
) -> Result<HashOutcome> {
    file.seek(SeekFrom::Start(0))?;
    let cap = buf_bytes.clamp(64 * 1024, 32 * 1024 * 1024);
    let mut sha = Sha256::new();
    let mut b3 = compute_blake3.then(blake3::Hasher::new);
    let mut magic_buf = [0u8; 16];
    let mut magic_len = 0usize;
    let want_secret = !matches!(secret_scan, SecretContentScan::None) && secret_scan_max > 0;
    let mut secret_done = !want_secret;
    let mut has_secret = false;

    let run_match = |buf: &[u8]| -> bool {
        match secret_scan {
            SecretContentScan::None => false,
            SecretContentScan::DefaultLazy => {
                if is_likely_binary_header(buf) {
                    return false;
                }
                crate::config::compile_secret_content_regex(
                    crate::config::DEFAULT_SECRET_CONTENT_REGEX,
                )
                .map(|re| re.is_match(buf))
                .unwrap_or(false)
            }
            SecretContentScan::Custom(re) => re.is_match(buf),
        }
    };

    HASH_BUF.with(|buf_cell| -> Result<()> {
        let mut buf = buf_cell.borrow_mut();
        if buf.len() < cap {
            buf.resize(cap, 0);
        }
        SECRET_HEAD.with(|head_cell| -> Result<()> {
            let mut head = head_cell.borrow_mut();
            head.clear();
            let mut first_chunk = true;
            loop {
                let n = file.read(&mut buf[..cap])?;
                if n == 0 {
                    break;
                }
                let slice = &buf[..n];
                if magic_len < 16 {
                    let take = (16 - magic_len).min(n);
                    magic_buf[magic_len..magic_len + take].copy_from_slice(&slice[..take]);
                    magic_len += take;
                }
                if !secret_done {
                    if first_chunk
                        && matches!(secret_scan, SecretContentScan::DefaultLazy)
                        && is_likely_binary_header(slice)
                    {
                        secret_done = true;
                    } else if first_chunk && n >= secret_scan_max {
                        // Zero-copy fast path: scan the first chunk in place without copying into `head`.
                        has_secret = run_match(&slice[..secret_scan_max]);
                        secret_done = true;
                    } else {
                        let take = (secret_scan_max - head.len()).min(n);
                        head.extend_from_slice(&slice[..take]);
                        if head.len() >= secret_scan_max {
                            has_secret = run_match(&head);
                            secret_done = true;
                            head.clear();
                        }
                    }
                }
                first_chunk = false;
                sha.update(slice);
                if let Some(ref mut h) = b3 {
                    h.update(slice);
                }
            }
            if !secret_done && !head.is_empty() {
                has_secret = run_match(&head);
            }
            head.clear();
            Ok(())
        })
    })?;

    let is_sqlite = magic_len == 16 && &magic_buf == SQLITE_MAGIC;

    Ok(HashOutcome {
        sha256: hex::encode(sha.finalize()),
        blake3: b3.map(|h| h.finalize().to_hex().to_string()),
        is_sqlite,
        has_secret,
    })
}

pub fn sha256_file_fast(file: &mut File, buf_bytes: usize) -> Result<String> {
    Ok(hash_reader_full(file, buf_bytes, false, None, 0)?.sha256)
}

pub fn sha256_path(path: &Path, buf_bytes: usize) -> Result<String> {
    let mut f = crate::apfs::open_nofollow_readonly(path)?;
    sha256_file_fast(&mut f, buf_bytes)
}

pub fn blake3_file_rayon(path: &Path) -> Result<String> {
    let mut h = blake3::Hasher::new();
    if h.update_mmap_rayon(path).is_err() {
        let mut f = crate::apfs::open_nofollow_readonly(path)
            .with_context(|| format!("blake3 open failed for {}", path.display()))?;
        HASH_BUF.with(|buf_cell| -> Result<()> {
            let mut buf = buf_cell.borrow_mut();
            let cap = 4 * 1024 * 1024;
            if buf.len() < cap {
                buf.resize(cap, 0);
            }
            loop {
                let n = f.read(&mut buf[..cap])?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(())
        })?;
    }
    Ok(h.finalize().to_hex().to_string())
}

#[cfg(test)]
pub fn is_sqlite_header(path: &Path) -> bool {
    let Ok(mut f) = crate::apfs::open_nofollow_readonly(path) else {
        return false;
    };
    let mut buf = [0u8; 16];
    f.read_exact(&mut buf).is_ok() && &buf == SQLITE_MAGIC
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FaststartStatus {
    Faststart,
    MoovAtEnd,
    NotMp4,
    Unknown,
}

/// Inspect top-level ISO BMFF (MP4/MOV/M4A) boxes via lightweight seeks (reads only headers).
/// Returns `Faststart` when `moov` appears before the first `mdat` (ideal for R2 HTTP Range scrubbing).
pub fn inspect_mp4_faststart(path: &Path) -> FaststartStatus {
    let Ok(mut f) = crate::apfs::open_nofollow_readonly(path) else {
        return FaststartStatus::Unknown;
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return FaststartStatus::Unknown;
    };
    let mut pos: u64 = 0;
    let mut saw_ftyp = false;
    let mut hdr = [0u8; 8];
    let mut ext = [0u8; 8];
    let mut steps = 0usize;

    while pos + 8 <= len && steps < 128 {
        steps += 1;
        if f.seek(SeekFrom::Start(pos)).is_err() || f.read_exact(&mut hdr).is_err() {
            return FaststartStatus::Unknown;
        }
        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let box_type = &hdr[4..8];
        if steps == 1 && box_type == b"ftyp" {
            saw_ftyp = true;
        }
        if box_type == b"ftyp" {
            saw_ftyp = true;
        } else if box_type == b"moov" {
            return if saw_ftyp {
                FaststartStatus::Faststart
            } else {
                FaststartStatus::Unknown
            };
        } else if box_type == b"mdat" {
            return if saw_ftyp {
                FaststartStatus::MoovAtEnd
            } else {
                FaststartStatus::NotMp4
            };
        }

        let box_size: u64 = if size32 == 1 {
            if pos + 16 > len || f.read_exact(&mut ext).is_err() {
                return FaststartStatus::Unknown;
            }
            u64::from_be_bytes(ext)
        } else if size32 == 0 {
            len.saturating_sub(pos)
        } else {
            size32 as u64
        };
        if box_size < 8 || pos.checked_add(box_size).is_none() {
            return if saw_ftyp {
                FaststartStatus::Unknown
            } else {
                FaststartStatus::NotMp4
            };
        }
        pos += box_size;
    }

    if saw_ftyp {
        FaststartStatus::Unknown
    } else {
        FaststartStatus::NotMp4
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn make_box(tag: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let len = (8 + payload.len()) as u32;
        let mut v = Vec::with_capacity(len as usize);
        v.extend_from_slice(&len.to_be_bytes());
        v.extend_from_slice(tag);
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn detects_mp4_faststart_and_moov_at_end() {
        let mut fast = NamedTempFile::new().unwrap();
        fast.write_all(&make_box(b"ftyp", b"isom\0\0\0\0")).unwrap();
        fast.write_all(&make_box(b"moov", b"meta")).unwrap();
        fast.write_all(&make_box(b"mdat", b"video")).unwrap();
        assert_eq!(inspect_mp4_faststart(fast.path()), FaststartStatus::Faststart);

        let mut slow = NamedTempFile::new().unwrap();
        slow.write_all(&make_box(b"ftyp", b"isom\0\0\0\0")).unwrap();
        slow.write_all(&make_box(b"mdat", b"video")).unwrap();
        slow.write_all(&make_box(b"moov", b"meta")).unwrap();
        assert_eq!(inspect_mp4_faststart(slow.path()), FaststartStatus::MoovAtEnd);

        let mut txt = NamedTempFile::new().unwrap();
        txt.write_all(b"hello world not an mp4").unwrap();
        assert_eq!(inspect_mp4_faststart(txt.path()), FaststartStatus::NotMp4);
    }

    #[test]
    fn detects_sqlite_and_secret_content() {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(b"-----BEGIN PRIVATE KEY-----\nabc").unwrap();
        let re = BytesRegex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap();
        let mut rf = File::open(f.path()).unwrap();
        let out = hash_reader_full(&mut rf, 65536, true, Some(&re), 4096).unwrap();
        assert!(out.has_secret);
        assert!(!out.is_sqlite);
        assert_eq!(out.sha256.len(), 64);
        assert_eq!(out.blake3.unwrap().len(), 64);

        let mut sq = NamedTempFile::new().unwrap();
        sq.write_all(SQLITE_MAGIC).unwrap();
        sq.write_all(b"extra").unwrap();
        assert!(is_sqlite_header(sq.path()));

        // DefaultLazy detects text secrets and SQLite while skipping binary media headers.
        let mut txt_secret = NamedTempFile::new().unwrap();
        txt_secret
            .write_all(b"export GITHUB_TOKEN=ghp_1234567890abcdefghijklmnop\n")
            .unwrap();
        let mut rtxt = File::open(txt_secret.path()).unwrap();
        let out_txt = hash_reader_full_fast(
            &mut rtxt,
            65536,
            false,
            SecretContentScan::DefaultLazy,
            1 << 20,
        )
        .unwrap();
        assert!(out_txt.has_secret);
        assert!(!out_txt.is_sqlite);

        let mut rsq = File::open(sq.path()).unwrap();
        let out_sq = hash_reader_full_fast(
            &mut rsq,
            65536,
            false,
            SecretContentScan::DefaultLazy,
            1 << 20,
        )
        .unwrap();
        assert!(out_sq.is_sqlite);

        let mut bin = vec![0u8; 4096];
        bin[..8].copy_from_slice(b"\x00\x00\x00\x18ftyp");
        assert!(is_likely_binary_header(&bin));
        assert!(!is_likely_binary_header(b"hello world UTF-8 text \xE2\x9C\x93\n"));
    }
}
