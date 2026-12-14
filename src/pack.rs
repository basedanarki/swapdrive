use crate::apfs::{finalize_fd_mtime_mode, open_nofollow_readonly};
use crate::config::PackCompression;
use crate::error::SwapError;
use anyhow::{Context, Result};
use bytes::Bytes;
use flate2::read::GzDecoder;
use flate2::Compression;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

thread_local! {
    static EXTRACT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[derive(Clone, Debug)]
pub struct PackMemberInput {
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub member_name: String,
    pub expected_bytes: u64,
    pub expected_sha256: String,
}

#[derive(Clone, Debug)]
pub struct BuiltPack {
    pub archive_path: PathBuf,
    pub archive_mem: Option<Bytes>,
    pub archive_bytes: u64,
    pub archive_sha256: String,
    pub included: Vec<PackMemberInput>,
    pub changed: Vec<PackMemberInput>,
    pub member_offsets: HashMap<String, (u64, u64)>,
    pub pack_codec: &'static str,
    pub content_type: &'static str,
}

struct HashingReader<R: Read> {
    inner: R,
    hasher: Sha256,
    read_bytes: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            read_bytes: 0,
        }
    }
    fn finish(self) -> (String, u64, R) {
        (hex::encode(self.hasher.finalize()), self.read_bytes, self.inner)
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        self.read_bytes += n as u64;
        Ok(n)
    }
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }
    fn finish_with_inner(self) -> (String, u64, W) {
        (hex::encode(self.hasher.finalize()), self.written, self.inner)
    }
    fn finish(self) -> (String, u64) {
        (hex::encode(self.hasher.finalize()), self.written)
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Build a deterministic PAX tar archive (`.tar`, `.tar.gz`, or `.tar.zst`) while hashing
/// EVERY member as its bytes stream into the archive. If any member mutates mid-pack,
/// it is excluded and the pack is cleanly rebuilt so a pack NEVER contains unverified bytes.
pub fn build_verified_pack(
    dest_path: &Path,
    mut members: Vec<PackMemberInput>,
    compression: PackCompression,
    level: i32,
) -> Result<BuiltPack> {
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    members.sort_by(|a, b| a.member_name.cmp(&b.member_name));
    let mut dropped: Vec<PackMemberInput> = Vec::new();
    let (content_type, pack_codec) = match compression {
        PackCompression::None => ("application/x-tar", "none"),
        PackCompression::Gzip => ("application/gzip", "gzip"),
        PackCompression::Zstd => ("application/zstd", "zstd"),
    };

    for _ in 0..=members.len() {
        if members.is_empty() {
            let _ = fs::remove_file(dest_path);
            return Ok(BuiltPack {
                archive_path: dest_path.to_path_buf(),
                archive_mem: None,
                archive_bytes: 0,
                archive_sha256: String::new(),
                included: Vec::new(),
                changed: dropped,
                member_offsets: HashMap::new(),
                pack_codec,
                content_type,
            });
        }
        let attempt = write_pack_once(dest_path, &members, compression, level)?;
        match attempt {
            Ok((sha, nbytes, member_offsets)) => {
                return Ok(BuiltPack {
                    archive_path: dest_path.to_path_buf(),
                    archive_mem: None,
                    archive_bytes: nbytes,
                    archive_sha256: sha,
                    included: members,
                    changed: dropped,
                    member_offsets,
                    pack_codec,
                    content_type,
                });
            }
            Err(bad_idx) => {
                let bad = members.remove(bad_idx);
                dropped.push(bad);
            }
        }
    }
    unreachable!()
}

/// Build an uncompressed deterministic tar archive directly in RAM while reading and
/// SHA-256-verifying all members in parallel (avoiding disk staging write + read-back + unlink).
/// Produces byte-for-byte identical archives and `member_offsets` to `build_verified_pack`.
pub fn build_verified_pack_in_memory(mut members: Vec<PackMemberInput>) -> Result<BuiltPack> {
    members.sort_by(|a, b| a.member_name.cmp(&b.member_name));
    if members.is_empty() {
        return Ok(BuiltPack {
            archive_path: PathBuf::new(),
            archive_mem: None,
            archive_bytes: 0,
            archive_sha256: String::new(),
            included: Vec::new(),
            changed: Vec::new(),
            member_offsets: HashMap::new(),
            pack_codec: "none",
            content_type: "application/x-tar",
        });
    }

    let verify_read = |m: PackMemberInput| -> (PackMemberInput, Option<Vec<u8>>) {
        let Ok(mut f) = open_nofollow_readonly(&m.abs_path) else {
            return (m, None);
        };
        let want = m.expected_bytes as usize;
        let mut buf = Vec::with_capacity(want);
        let mut limited = (&mut f).take(m.expected_bytes.saturating_add(1));
        if limited.read_to_end(&mut buf).is_err() {
            return (m, None);
        }
        if buf.len() != want {
            return (m, None);
        }
        let got_sha = hex::encode(Sha256::digest(&buf));
        if got_sha != m.expected_sha256 {
            return (m, None);
        }
        (m, Some(buf))
    };

    let read_results: Vec<(PackMemberInput, Option<Vec<u8>>)> = if members.len() >= 8 {
        let threads = if cfg!(target_os = "macos") {
            num_cpus::get().clamp(2, 6)
        } else {
            num_cpus::get().clamp(2, 8)
        };
        match rayon::ThreadPoolBuilder::new().num_threads(threads).build() {
            Ok(pool) => pool.install(|| members.into_par_iter().map(verify_read).collect()),
            Err(_) => members.into_iter().map(verify_read).collect(),
        }
    } else {
        members.into_iter().map(verify_read).collect()
    };

    let mut included_with_data: Vec<(PackMemberInput, Vec<u8>)> =
        Vec::with_capacity(read_results.len());
    let mut dropped: Vec<PackMemberInput> = Vec::new();
    let mut est_bytes: usize = 2048;
    for (m, data_opt) in read_results {
        match data_opt {
            Some(data) => {
                let padded = (data.len() + 511) & !511;
                est_bytes = est_bytes.saturating_add(padded + 1024);
                included_with_data.push((m, data));
            }
            None => dropped.push(m),
        }
    }

    if included_with_data.is_empty() {
        return Ok(BuiltPack {
            archive_path: PathBuf::new(),
            archive_mem: None,
            archive_bytes: 0,
            archive_sha256: String::new(),
            included: Vec::new(),
            changed: dropped,
            member_offsets: HashMap::new(),
            pack_codec: "none",
            content_type: "application/x-tar",
        });
    }

    let out_vec = Vec::with_capacity(est_bytes);
    let hw = HashingWriter::new(out_vec);
    let mut builder = tar::Builder::new(hw);
    let mut offsets = HashMap::with_capacity(included_with_data.len());
    let mut included = Vec::with_capacity(included_with_data.len());
    for (m, data) in included_with_data {
        let mut header = tar::Header::new_gnu();
        header.set_size(m.expected_bytes);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(tar::EntryType::Regular);
        builder.append_data(&mut header, &m.member_name, data.as_slice())?;
        let after = builder.get_ref().written;
        let padded = (m.expected_bytes + 511) & !511;
        let payload_offset = after.saturating_sub(padded);
        offsets.insert(m.member_name.clone(), (payload_offset, m.expected_bytes));
        included.push(m);
    }
    builder.finish()?;
    let mut hw = builder.into_inner()?;
    hw.flush()?;
    let (sha, nbytes, raw_vec) = hw.finish_with_inner();
    Ok(BuiltPack {
        archive_path: PathBuf::new(),
        archive_mem: Some(Bytes::from(raw_vec)),
        archive_bytes: nbytes,
        archive_sha256: sha,
        included,
        changed: dropped,
        member_offsets: offsets,
        pack_codec: "none",
        content_type: "application/x-tar",
    })
}

type PackBuildSuccess = (String, u64, HashMap<String, (u64, u64)>);

fn write_pack_once(
    dest_path: &Path,
    members: &[PackMemberInput],
    compression: PackCompression,
    level: i32,
) -> Result<std::result::Result<PackBuildSuccess, usize>> {
    let raw = File::create(dest_path)
        .with_context(|| format!("failed creating pack {}", dest_path.display()))?;
    let buffered = BufWriter::with_capacity(1 << 20, raw);
    let hw = HashingWriter::new(buffered);
    match compression {
        PackCompression::None => {
            let mut builder = tar::Builder::new(hw);
            let mut offsets = HashMap::with_capacity(members.len());
            if let Some(bad) = append_members_tracked(&mut builder, members, &mut offsets)? {
                return Ok(Err(bad));
            }
            let mut hw = builder.into_inner()?;
            hw.flush()?;
            let (sha, nbytes) = hw.finish();
            Ok(Ok((sha, nbytes, offsets)))
        }
        PackCompression::Gzip => {
            let lvl = Compression::new(level.clamp(0, 9) as u32);
            let gz = flate2::GzBuilder::new().mtime(0).write(hw, lvl);
            let mut builder = tar::Builder::new(gz);
            if let Some(bad) = append_members(&mut builder, members)? {
                return Ok(Err(bad));
            }
            let gz = builder.into_inner()?;
            let mut hw = gz.finish()?;
            hw.flush()?;
            let (sha, nbytes) = hw.finish();
            Ok(Ok((sha, nbytes, HashMap::new())))
        }
        PackCompression::Zstd => {
            let z = zstd::stream::write::Encoder::new(hw, level.clamp(1, 22))?;
            let mut builder = tar::Builder::new(z);
            if let Some(bad) = append_members(&mut builder, members)? {
                return Ok(Err(bad));
            }
            let z = builder.into_inner()?;
            let mut hw = z.finish()?;
            hw.flush()?;
            let (sha, nbytes) = hw.finish();
            Ok(Ok((sha, nbytes, HashMap::new())))
        }
    }
}

fn append_members_tracked<W: Write>(
    builder: &mut tar::Builder<HashingWriter<W>>,
    members: &[PackMemberInput],
    offsets: &mut HashMap<String, (u64, u64)>,
) -> Result<Option<usize>> {
    for (idx, m) in members.iter().enumerate() {
        let Ok(file) = open_nofollow_readonly(&m.abs_path) else {
            return Ok(Some(idx));
        };
        let mut header = tar::Header::new_gnu();
        header.set_size(m.expected_bytes);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(tar::EntryType::Regular);

        let mut reader = HashingReader::new(file.take(m.expected_bytes));
        if builder
            .append_data(&mut header, &m.member_name, &mut reader)
            .is_err()
        {
            return Ok(Some(idx));
        }
        let after = builder.get_ref().written;
        let padded = (m.expected_bytes + 511) & !511;
        let payload_offset = after.saturating_sub(padded);
        let (got_sha, got_len, take_reader) = reader.finish();
        let mut orig = take_reader.into_inner();
        let mut extra = [0u8; 1];
        let grew = orig.read(&mut extra).unwrap_or(1) > 0;
        if grew || got_len != m.expected_bytes || got_sha != m.expected_sha256 {
            return Ok(Some(idx));
        }
        offsets.insert(m.member_name.clone(), (payload_offset, m.expected_bytes));
    }
    builder.finish()?;
    Ok(None)
}

fn append_members<W: Write>(
    builder: &mut tar::Builder<W>,
    members: &[PackMemberInput],
) -> Result<Option<usize>> {
    for (idx, m) in members.iter().enumerate() {
        let Ok(file) = open_nofollow_readonly(&m.abs_path) else {
            return Ok(Some(idx));
        };
        let mut header = tar::Header::new_gnu();
        header.set_size(m.expected_bytes);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(tar::EntryType::Regular);

        let mut reader = HashingReader::new(file.take(m.expected_bytes));
        if builder
            .append_data(&mut header, &m.member_name, &mut reader)
            .is_err()
        {
            return Ok(Some(idx));
        }
        let (got_sha, got_len, take_reader) = reader.finish();
        let mut orig = take_reader.into_inner();
        let mut extra = [0u8; 1];
        let grew = orig.read(&mut extra).unwrap_or(1) > 0;
        if grew || got_len != m.expected_bytes || got_sha != m.expected_sha256 {
            return Ok(Some(idx));
        }
    }
    builder.finish()?;
    Ok(None)
}

/// Extract one uncompressed tar member via `pread` from an already-open pack descriptor,
/// verifying exact SHA-256 without scanning the archive from byte 0.
pub fn extract_range_verified_file(
    file: &File,
    offset: u64,
    length: u64,
    dest_part: &Path,
    expected_sha256: &str,
) -> Result<u64> {
    extract_range_verified_and_finalize(
        file,
        offset,
        length,
        dest_part,
        expected_sha256,
        None,
        None,
    )?;
    Ok(length)
}

/// Extract one uncompressed tar member via `pread` using a thread-local buffer, verify exact
/// SHA-256, and apply `futimens`/`fchmod`/`fstat` directly on the open file descriptor.
pub fn extract_range_verified_and_finalize(
    file: &File,
    offset: u64,
    length: u64,
    dest_part: &Path,
    expected_sha256: &str,
    mtime_ns: Option<i64>,
    mode: Option<u32>,
) -> Result<Option<fs::Metadata>> {
    let res = (|| -> Result<Option<fs::Metadata>> {
        let mut out = File::create(dest_part)?;
        let mut sha = Sha256::new();
        let mut rem = length;
        let mut pos = offset;
        let chunk_cap = (length as usize).clamp(1, 1 << 20);
        EXTRACT_BUF.with(|cell| -> Result<()> {
            let mut buf = cell.borrow_mut();
            if buf.len() < chunk_cap {
                buf.resize(chunk_cap, 0);
            }
            while rem > 0 {
                let n = (rem as usize).min(chunk_cap);
                file.read_exact_at(&mut buf[..n], pos)?;
                out.write_all(&buf[..n])?;
                sha.update(&buf[..n]);
                pos += n as u64;
                rem -= n as u64;
            }
            Ok(())
        })?;
        out.flush()?;
        let got = hex::encode(sha.finalize());
        if got != expected_sha256 {
            return Err(SwapError::remote(format!(
                "pack range @{offset}+{length} sha256 mismatch: expected {}, got {}",
                &expected_sha256[..12.min(expected_sha256.len())],
                &got[..12]
            )));
        }
        Ok(finalize_fd_mtime_mode(&out, mtime_ns, mode))
    })();
    if res.is_err() {
        let _ = fs::remove_file(dest_part);
    }
    res
}

/// Extract one uncompressed tar member directly from an in-memory pack byte slice, verify exact
/// SHA-256 before touching disk, write once, and apply `futimens`/`fchmod`/`fstat` on the open fd.
pub fn extract_slice_verified_and_finalize(
    pack_bytes: &[u8],
    offset: u64,
    length: u64,
    dest_part: &Path,
    expected_sha256: &str,
    mtime_ns: Option<i64>,
    mode: Option<u32>,
) -> Result<Option<fs::Metadata>> {
    let start = offset as usize;
    let end = start
        .checked_add(length as usize)
        .ok_or_else(|| SwapError::remote("pack slice offset overflow"))?;
    let slice = pack_bytes.get(start..end).ok_or_else(|| {
        SwapError::remote(format!(
            "pack slice @{offset}+{length} exceeds archive size {}",
            pack_bytes.len()
        ))
    })?;
    let got = hex::encode(Sha256::digest(slice));
    if got != expected_sha256 {
        return Err(SwapError::remote(format!(
            "pack range @{offset}+{length} sha256 mismatch: expected {}, got {}",
            &expected_sha256[..12.min(expected_sha256.len())],
            &got[..12]
        )));
    }
    let res = (|| -> Result<Option<fs::Metadata>> {
        let mut out = File::create(dest_part)?;
        out.write_all(slice)?;
        Ok(finalize_fd_mtime_mode(&out, mtime_ns, mode))
    })();
    if res.is_err() {
        let _ = fs::remove_file(dest_part);
    }
    res
}

/// Extract one named member from a `.tar`, `.tar.gz`, or `.tar.zst` archive into `dest_part`,
/// returning its verified SHA-256 hex digest and byte length.
pub fn extract_member_verified(
    archive_path: &Path,
    archive_key_hint: &str,
    member_name: &str,
    dest_part: &Path,
    expected_sha256: &str,
) -> Result<u64> {
    let file = File::open(archive_path)
        .with_context(|| format!("failed opening cached pack {}", archive_path.display()))?;
    let low = archive_key_hint.to_ascii_lowercase();
    let res = if low.ends_with(".tar.gz") || low.ends_with(".tgz") {
        extract_from_reader(GzDecoder::new(file), member_name, dest_part, expected_sha256)
    } else if low.ends_with(".tar.zst") || low.ends_with(".tzst") {
        extract_from_reader(
            zstd::stream::read::Decoder::new(file)?,
            member_name,
            dest_part,
            expected_sha256,
        )
    } else {
        extract_from_reader(file, member_name, dest_part, expected_sha256)
    };
    if res.is_err() {
        let _ = fs::remove_file(dest_part);
    }
    res
}

fn extract_from_reader<R: Read>(
    reader: R,
    member_name: &str,
    dest_part: &Path,
    expected_sha256: &str,
) -> Result<u64> {
    let want = member_name.trim_start_matches("./");
    let mut ar = tar::Archive::new(reader);
    for entry in ar.entries()? {
        let mut entry = entry?;
        let path_str = entry.path()?.to_string_lossy().replace('\\', "/");
        let norm = path_str.trim_start_matches("./");
        if norm != want {
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err(SwapError::remote(format!(
                "pack member {want:?} is not a regular file"
            )));
        }
        let mut out = File::create(dest_part)?;
        let mut sha = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut total = 0u64;
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            sha.update(&buf[..n]);
            total += n as u64;
        }
        out.flush()?;
        let got = hex::encode(sha.finalize());
        if got != expected_sha256 {
            return Err(SwapError::remote(format!(
                "pack member {want:?} sha256 mismatch: expected {}, got {}",
                &expected_sha256[..12.min(expected_sha256.len())],
                &got[..12]
            )));
        }
        return Ok(total);
    }
    Err(SwapError::missing(format!(
        "member {want:?} not found inside pack archive"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256_path;
    use tempfile::TempDir;

    #[test]
    fn roundtrips_tar_gzip_and_zstd_packs() {
        let dir = TempDir::new().unwrap();
        let f1 = dir.path().join("one.bin");
        let f2 = dir.path().join("two.bin");
        fs::write(&f1, b"hello-pack-one-12345").unwrap();
        fs::write(&f2, vec![42u8; 4096]).unwrap();
        let s1 = sha256_path(&f1, 65536).unwrap();
        let s2 = sha256_path(&f2, 65536).unwrap();

        for (comp, ext) in [
            (PackCompression::None, "tar"),
            (PackCompression::Gzip, "tar.gz"),
            (PackCompression::Zstd, "tar.zst"),
        ] {
            let pack_p = dir.path().join(format!("p.{ext}"));
            let inputs = vec![
                PackMemberInput {
                    rel_path: "dir/one.bin".into(),
                    abs_path: f1.clone(),
                    member_name: s1.clone(),
                    expected_bytes: 20,
                    expected_sha256: s1.clone(),
                },
                PackMemberInput {
                    rel_path: "dir/two.bin".into(),
                    abs_path: f2.clone(),
                    member_name: s2.clone(),
                    expected_bytes: 4096,
                    expected_sha256: s2.clone(),
                },
            ];
            let built = build_verified_pack(&pack_p, inputs, comp, 3).unwrap();
            assert_eq!(built.included.len(), 2);
            assert!(built.changed.is_empty());
            assert!(built.archive_bytes > 0);

            let out = dir.path().join(format!("restored.{ext}.bin"));
            let n = extract_member_verified(&pack_p, &format!("x.{ext}"), &s2, &out, &s2).unwrap();
            assert_eq!(n, 4096);
            assert_eq!(fs::read(&out).unwrap(), vec![42u8; 4096]);
        }
    }

    #[test]
    fn in_memory_pack_matches_disk_pack_byte_for_byte() {
        let dir = TempDir::new().unwrap();
        let mut inputs = Vec::new();
        for i in 0..12usize {
            let p = dir.path().join(format!("f_{i:02}.bin"));
            let payload: Vec<u8> = (0..(1000 + i * 317)).map(|b| ((b + i) & 0xFF) as u8).collect();
            fs::write(&p, &payload).unwrap();
            let sha = sha256_path(&p, 65536).unwrap();
            inputs.push(PackMemberInput {
                rel_path: format!("sub/f_{i:02}.bin"),
                abs_path: p,
                member_name: sha.clone(),
                expected_bytes: payload.len() as u64,
                expected_sha256: sha,
            });
        }
        // Add one mutated member to verify both drop it identically.
        let bad_p = dir.path().join("bad.bin");
        fs::write(&bad_p, b"mutated-now").unwrap();
        inputs.push(PackMemberInput {
            rel_path: "sub/bad.bin".into(),
            abs_path: bad_p,
            member_name: "0000_bad".into(),
            expected_bytes: 11,
            expected_sha256: "0".repeat(64),
        });

        let disk_path = dir.path().join("disk.tar");
        let disk = build_verified_pack(&disk_path, inputs.clone(), PackCompression::None, 0).unwrap();
        let mem = build_verified_pack_in_memory(inputs).unwrap();

        assert_eq!(mem.archive_sha256, disk.archive_sha256);
        assert_eq!(mem.archive_bytes, disk.archive_bytes);
        assert_eq!(mem.member_offsets, disk.member_offsets);
        assert_eq!(mem.included.len(), 12);
        assert_eq!(mem.changed.len(), 1);
        assert_eq!(mem.archive_mem.as_ref().unwrap().as_ref(), fs::read(&disk_path).unwrap().as_slice());
    }
}
