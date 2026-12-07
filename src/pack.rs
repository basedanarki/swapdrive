use crate::apfs::open_nofollow_readonly;
use crate::config::PackCompression;
use crate::error::SwapError;
use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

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
    let res = (|| -> Result<u64> {
        let mut out = File::create(dest_part)?;
        let mut sha = Sha256::new();
        let mut rem = length;
        let mut pos = offset;
        let chunk_cap = (length as usize).clamp(1, 1 << 20);
        let mut buf = vec![0u8; chunk_cap];
        while rem > 0 {
            let n = (rem as usize).min(buf.len());
            file.read_exact_at(&mut buf[..n], pos)?;
            out.write_all(&buf[..n])?;
            sha.update(&buf[..n]);
            pos += n as u64;
            rem -= n as u64;
        }
        out.flush()?;
        let got = hex::encode(sha.finalize());
        if got != expected_sha256 {
            return Err(SwapError::remote(format!(
                "pack range @{offset}+{length} sha256 mismatch: expected {}, got {}",
                &expected_sha256[..12.min(expected_sha256.len())],
                &got[..12]
            )));
        }
        Ok(length)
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
}
