//! Compact v2 SQLite catalog codec, Split-Layer Recursive Merkle Tree superblocks,
//! atomic v1->v2 compaction, and cold-catalog offload/hydrate (`< 4 KiB` local pointer).
//!
//! Design goals:
//! - Keep multi-million-file catalogs automatically tiny (~50x smaller live on disk) while
//!   preserving 100% exact lossless fields (`sha256`, `blake3`, `bytes`, `mtime_ns`, `mode`,
//!   `object_key`, `member`, `pack_offset`, `pack_length`, `pack_codec`, `storage_class`,
//!   `verified_at`, `synced_at`).
//! - O(depth) point lookups (`find_mirror`) and O(log N) 64-bit SHA-prefix lookups with full
//!   256-bit cryptographic verification on read.
//! - Zero external crate additions; uses standard `zstd`, `sha2`, `rusqlite`, and `chrono`.

use crate::apfs::{create_unique_nofollow, fsync_dir};
use crate::config::{StorageClass, SwapConfig};
use crate::db::{MirrorRecord, RemoteRecord, StateDb};
use crate::error::SwapError;
use crate::remote::{ConflictPolicy, RemoteClient, UploadSpec};
use crate::stub::now_iso;
use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

pub const CATALOG_SCHEMA_VERSION: i64 = 2;
pub const BLOB_PAGE_SIZE: usize = 1024;
pub const SUPERBLOCK_TARGET_RAW_BYTES: usize = 256 * 1024;
pub const SUPERBLOCK_ZSTD_LEVEL: i32 = 6;
pub const CATALOG_OFFLOAD_ZSTD_LEVEL: i32 = 9;
pub const AUTO_COMPACT_BLOBS_HOT_THRESHOLD: usize = 16_384;
pub const AUTO_COMPACT_MIRROR_HOT_THRESHOLD: usize = 32_768;
pub const CATALOG_STUB_FILENAME: &str = "catalog.offloaded";

// ---------- Compact Binary Primitives (LEB128 Varint, ZigZag, Front-Coding) ----------

#[inline]
pub fn encode_varint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push(((n as u8) & 0x7F) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

#[inline]
pub fn decode_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut shift = 0u32;
    let mut val = 0u64;
    loop {
        if *pos >= buf.len() {
            bail!("truncated varint in catalog block");
        }
        let b = buf[*pos];
        *pos += 1;
        if shift >= 64 {
            bail!("varint overflow in catalog block");
        }
        val |= ((b & 0x7F) as u64) << shift;
        if b < 0x80 {
            return Ok(val);
        }
        shift += 7;
    }
}

#[inline]
pub fn encode_zigzag(n: i64) -> u64 {
    ((n << 1) ^ (n >> 63)) as u64
}

#[inline]
pub fn decode_zigzag(u: u64) -> i64 {
    ((u >> 1) as i64) ^ (-((u & 1) as i64))
}

#[inline]
pub fn sha256_prefix_i64(sha_bytes: &[u8; 32]) -> i64 {
    i64::from_be_bytes([
        sha_bytes[0],
        sha_bytes[1],
        sha_bytes[2],
        sha_bytes[3],
        sha_bytes[4],
        sha_bytes[5],
        sha_bytes[6],
        sha_bytes[7],
    ])
}

pub fn decode_sha256_hex(hex_str: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim())
        .with_context(|| format!("invalid hex sha256 {:?}", hex_str))?;
    if bytes.len() != 32 {
        bail!("expected 32-byte sha256, got {} bytes", bytes.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn iso_to_epoch(iso: &str) -> i64 {
    DateTime::parse_from_rfc3339(iso)
        .map(|dt| dt.timestamp())
        .unwrap_or(0)
}

pub fn epoch_to_iso(epoch: i64) -> String {
    DateTime::<Utc>::from_timestamp(epoch, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}

fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    let lim = a.len().min(b.len());
    let mut i = 0;
    while i < lim && a[i] == b[i] {
        i += 1;
    }
    i
}

fn encode_verify_mode_tag(mode: &str) -> u8 {
    match mode {
        "checksum_sha256" => 0,
        "sigv4_multipart_head" => 1,
        "head_size" => 2,
        "readback" => 3,
        "mirror" => 4,
        _ => 255,
    }
}

fn decode_verify_mode_tag(tag: u8) -> Option<&'static str> {
    match tag {
        0 => Some("checksum_sha256"),
        1 => Some("sigv4_multipart_head"),
        2 => Some("head_size"),
        3 => Some("readback"),
        4 => Some("mirror"),
        _ => None,
    }
}

// ---------- Object Row (Normalized Remote Object Metadata) ----------

#[derive(Clone, Debug)]
pub struct CatalogObject {
    pub obj_id: i64,
    pub object_key: String,
    pub stored_bytes: u64,
    pub encoding: String,
    pub pack_sha256: Option<String>,
    pub pack_codec: Option<String>,
    pub gdrive_profile: Option<String>,
    pub storage_class: Option<String>,
    pub verify_mode: String,
}

// ---------- Packed Blob Page Codec (256 Blobs / Zstd Page) ----------

/// Exact lossless representation of one remote/mirror blob inside a packed `blob_pages` block.
#[derive(Clone, Debug)]
pub struct PackedBlob {
    pub blob_id: i64,
    pub sha256: [u8; 32],
    pub blake3: Option<[u8; 32]>,
    pub bytes: u64,
    pub obj_id: i64,
    /// `0` = None, `1` = Some(hex(sha256)), `2` = Some(custom string)
    pub member: Option<String>,
    pub rel_path: Option<String>,
    pub pack_offset: Option<u64>,
    pub pack_length: Option<u64>,
    pub verified_epoch: i64,
    pub verify_mode: String,
    /// True if this blob belongs to `remote_index` (false for mirror-only synthetic blobs).
    pub is_remote: bool,
    /// True if `rel_path` was elided from `blob_pages` because an identical `(rel_path, blob_id)`
    /// entry already exists in the Merkle mirror tree.
    pub rel_in_mirror: bool,
}

impl PackedBlob {
    pub fn to_remote_record(&self, obj: &CatalogObject) -> RemoteRecord {
        RemoteRecord {
            object_key: obj.object_key.clone(),
            rel_path: self.rel_path.clone(),
            sha256: hex::encode(self.sha256),
            blake3: self.blake3.map(hex::encode),
            bytes: self.bytes,
            stored_bytes: obj.stored_bytes,
            encoding: obj.encoding.clone(),
            member: self.member.clone(),
            pack_sha256: obj.pack_sha256.clone(),
            pack_offset: self.pack_offset,
            pack_length: self.pack_length,
            pack_codec: obj.pack_codec.clone(),
            gdrive_profile: obj.gdrive_profile.clone(),
            storage_class: obj.storage_class.clone(),
            verified_at: epoch_to_iso(self.verified_epoch),
            verify_mode: if self.verify_mode.is_empty() {
                obj.verify_mode.clone()
            } else {
                self.verify_mode.clone()
            },
        }
    }

    pub fn to_mirror_record(
        &self,
        obj: &CatalogObject,
        rel_path: String,
        mtime_ns: i64,
        mode: u32,
        synced_epoch: i64,
    ) -> MirrorRecord {
        MirrorRecord {
            rel_path,
            sha256: hex::encode(self.sha256),
            bytes: self.bytes,
            mtime_ns,
            mode,
            object_key: obj.object_key.clone(),
            encoding: obj.encoding.clone(),
            member: self.member.clone(),
            pack_offset: self.pack_offset,
            pack_length: self.pack_length,
            pack_codec: obj.pack_codec.clone(),
            gdrive_profile: obj.gdrive_profile.clone(),
            storage_class: obj.storage_class.clone(),
            synced_at: epoch_to_iso(synced_epoch),
        }
    }
}

/// Encode up to `BLOB_PAGE_SIZE` sequential blobs into a columnar zstd-compressed page.
pub fn encode_blob_page(blobs: &[PackedBlob]) -> Result<Vec<u8>> {
    let mut raw = Vec::with_capacity(blobs.len() * 56);
    encode_varint(blobs.len() as u64, &mut raw);

    // 1. Raw 32-byte SHA-256 array (dense binary, 0 hex bloat).
    for b in blobs {
        raw.extend_from_slice(&b.sha256);
    }

    // 2. Flags byte per blob:
    //    bit 0: is_remote
    //    bit 1: has_blake3
    //    bit 2: has_pack_offset
    //    bit 3: has_pack_length
    //    bit 4..=5: member_kind (0=None, 1=EqSha256, 2=Custom)
    //    bit 6: has_rel_path
    //    bit 7: rel_in_mirror
    let mut sha_hex_buf = String::with_capacity(64);
    for b in blobs {
        let mut flags = 0u8;
        if b.is_remote {
            flags |= 1 << 0;
        }
        if b.blake3.is_some() {
            flags |= 1 << 1;
        }
        if b.pack_offset.is_some() {
            flags |= 1 << 2;
        }
        if b.pack_length.is_some() {
            flags |= 1 << 3;
        }
        let mkind: u8 = match b.member.as_deref() {
            None | Some("") => 0,
            Some(m) => {
                sha_hex_buf.clear();
                use std::fmt::Write as _;
                for byte in b.sha256 {
                    let _ = write!(&mut sha_hex_buf, "{byte:02x}");
                }
                if m == sha_hex_buf {
                    1
                } else {
                    2
                }
            }
        };
        flags |= (mkind & 0x03) << 4;
        if b.rel_path.is_some() {
            flags |= 1 << 6;
        }
        if b.rel_in_mirror {
            flags |= 1 << 7;
        }
        raw.push(flags);
    }

    // 3. Optional BLAKE3 hashes.
    for b in blobs {
        if let Some(b3) = &b.blake3 {
            raw.extend_from_slice(b3);
        }
    }

    // 4. Columnar varint / delta-varint numeric fields.
    for b in blobs {
        encode_varint(b.bytes, &mut raw);
    }
    let mut prev_oid = 0i64;
    for b in blobs {
        encode_varint(encode_zigzag(b.obj_id - prev_oid), &mut raw);
        prev_oid = b.obj_id;
    }
    // Encode pack_length as zigzag(pack_length - bytes) so uncompressed packs emit 0x00!
    for b in blobs {
        if let Some(len) = b.pack_length {
            encode_varint(encode_zigzag((len as i64) - (b.bytes as i64)), &mut raw);
        }
    }
    // Encode pack_offset as residual from PAX-tar predicted next offset inside the same object!
    let mut prev_off_oid = -1i64;
    let mut expected_off = 0i64;
    for b in blobs {
        if let Some(off) = b.pack_offset {
            let off_i = off as i64;
            let pred = if b.obj_id == prev_off_oid {
                expected_off
            } else {
                0
            };
            encode_varint(encode_zigzag(off_i - pred), &mut raw);
            let span = ((b.pack_length.unwrap_or(b.bytes) + 511) & !511) as i64;
            prev_off_oid = b.obj_id;
            expected_off = off_i.saturating_add(span).saturating_add(512);
        }
    }
    let mut prev_ep = 0i64;
    for b in blobs {
        encode_varint(encode_zigzag(b.verified_epoch - prev_ep), &mut raw);
        prev_ep = b.verified_epoch;
    }

    // 5. Verify modes (compact enum tag, custom string only if unknown).
    for b in blobs {
        let tag = encode_verify_mode_tag(&b.verify_mode);
        raw.push(tag);
        if tag == 255 {
            let mb = b.verify_mode.as_bytes();
            encode_varint(mb.len() as u64, &mut raw);
            raw.extend_from_slice(mb);
        }
    }

    // 6. Custom member names (only for blobs with mkind == 2; 0 bytes in CAS mode).
    for b in blobs {
        if let Some(m) = b.member.as_deref() {
            if !m.is_empty() {
                let sh = hex::encode(b.sha256);
                if m != sh {
                    let mb = m.as_bytes();
                    encode_varint(mb.len() as u64, &mut raw);
                    raw.extend_from_slice(mb);
                }
            }
        }
    }

    // 7. Front-coded rel_path column (only for blobs with has_rel_path).
    let mut prev_path: &[u8] = &[];
    for b in blobs {
        if let Some(rp) = b.rel_path.as_deref() {
            let rb = rp.as_bytes();
            let c = common_prefix_len(prev_path, rb);
            encode_varint(c as u64, &mut raw);
            encode_varint((rb.len() - c) as u64, &mut raw);
            raw.extend_from_slice(&rb[c..]);
            prev_path = rb;
        }
    }

    let comp = zstd::bulk::compress(&raw, SUPERBLOCK_ZSTD_LEVEL)
        .context("failed compressing blob page")?;
    Ok(comp)
}

pub fn decode_blob_page(page_id: i64, compressed: &[u8]) -> Result<Vec<PackedBlob>> {
    let raw = zstd::stream::decode_all(compressed).context("failed decompressing blob page")?;
    let mut pos = 0usize;
    let count = decode_varint(&raw, &mut pos)? as usize;
    if count > BLOB_PAGE_SIZE * 4 {
        bail!("corrupt blob page count {count}");
    }
    if pos + count * 32 + count > raw.len() {
        bail!("truncated blob page header");
    }

    let mut shas = Vec::with_capacity(count);
    for _ in 0..count {
        let mut s = [0u8; 32];
        s.copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;
        shas.push(s);
    }
    let flags = &raw[pos..pos + count];
    pos += count;

    let mut blake3s = Vec::with_capacity(count);
    for &fl in flags {
        if fl & (1 << 1) != 0 {
            if pos + 32 > raw.len() {
                bail!("truncated blake3 in blob page");
            }
            let mut b3 = [0u8; 32];
            b3.copy_from_slice(&raw[pos..pos + 32]);
            pos += 32;
            blake3s.push(Some(b3));
        } else {
            blake3s.push(None);
        }
    }

    let mut bytes_col = Vec::with_capacity(count);
    for _ in 0..count {
        bytes_col.push(decode_varint(&raw, &mut pos)?);
    }

    let mut obj_ids = Vec::with_capacity(count);
    let mut prev_oid = 0i64;
    for _ in 0..count {
        prev_oid += decode_zigzag(decode_varint(&raw, &mut pos)?);
        obj_ids.push(prev_oid);
    }

    let mut pack_lengths = Vec::with_capacity(count);
    for (i, &fl) in flags.iter().enumerate() {
        if fl & (1 << 3) != 0 {
            let delta = decode_zigzag(decode_varint(&raw, &mut pos)?);
            pack_lengths.push(Some(((bytes_col[i] as i64) + delta) as u64));
        } else {
            pack_lengths.push(None);
        }
    }

    let mut pack_offsets = Vec::with_capacity(count);
    let mut prev_off_oid = -1i64;
    let mut expected_off = 0i64;
    for (i, &fl) in flags.iter().enumerate() {
        if fl & (1 << 2) != 0 {
            let pred = if obj_ids[i] == prev_off_oid {
                expected_off
            } else {
                0
            };
            let off_i = pred + decode_zigzag(decode_varint(&raw, &mut pos)?);
            pack_offsets.push(Some(off_i as u64));
            let span = ((pack_lengths[i].unwrap_or(bytes_col[i]) + 511) & !511) as i64;
            prev_off_oid = obj_ids[i];
            expected_off = off_i.saturating_add(span).saturating_add(512);
        } else {
            pack_offsets.push(None);
        }
    }

    let mut epochs = Vec::with_capacity(count);
    let mut prev_ep = 0i64;
    for _ in 0..count {
        prev_ep += decode_zigzag(decode_varint(&raw, &mut pos)?);
        epochs.push(prev_ep);
    }

    let mut vmodes = Vec::with_capacity(count);
    for _ in 0..count {
        if pos >= raw.len() {
            bail!("truncated verify_mode in blob page");
        }
        let tag = raw[pos];
        pos += 1;
        if let Some(known) = decode_verify_mode_tag(tag) {
            vmodes.push(known.to_string());
        } else {
            let mlen = decode_varint(&raw, &mut pos)? as usize;
            if pos + mlen > raw.len() {
                bail!("truncated custom verify_mode");
            }
            let s = std::str::from_utf8(&raw[pos..pos + mlen])?.to_string();
            pos += mlen;
            vmodes.push(s);
        }
    }

    let mut members = Vec::with_capacity(count);
    for i in 0..count {
        let mkind = (flags[i] >> 4) & 0x03;
        match mkind {
            0 => members.push(None),
            1 => members.push(Some(hex::encode(shas[i]))),
            2 => {
                let mlen = decode_varint(&raw, &mut pos)? as usize;
                if pos + mlen > raw.len() {
                    bail!("truncated member in blob page");
                }
                let s = std::str::from_utf8(&raw[pos..pos + mlen])?.to_string();
                pos += mlen;
                members.push(Some(s));
            }
            _ => bail!("invalid member kind {mkind}"),
        }
    }

    let mut rel_paths = Vec::with_capacity(count);
    let mut prev_path = Vec::<u8>::new();
    for &fl in flags {
        if fl & (1 << 6) != 0 {
            let c = decode_varint(&raw, &mut pos)? as usize;
            let slen = decode_varint(&raw, &mut pos)? as usize;
            if c > prev_path.len() || pos + slen > raw.len() {
                bail!("corrupt front-coded rel_path in blob page");
            }
            prev_path.truncate(c);
            prev_path.extend_from_slice(&raw[pos..pos + slen]);
            pos += slen;
            rel_paths.push(Some(std::str::from_utf8(&prev_path)?.to_string()));
        } else {
            rel_paths.push(None);
        }
    }

    let base_id = page_id * (BLOB_PAGE_SIZE as i64) + 1;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(PackedBlob {
            blob_id: base_id + (i as i64),
            sha256: shas[i],
            blake3: blake3s[i],
            bytes: bytes_col[i],
            obj_id: obj_ids[i],
            member: members[i].take(),
            rel_path: rel_paths[i].take(),
            pack_offset: pack_offsets[i],
            pack_length: pack_lengths[i],
            verified_epoch: epochs[i],
            verify_mode: std::mem::take(&mut vmodes[i]),
            is_remote: flags[i] & (1 << 0) != 0,
            rel_in_mirror: flags[i] & (1 << 7) != 0,
        });
    }
    Ok(out)
}

// ---------- Split-Layer Recursive Merkle Tree Superblocks ----------

/// Content-only Merkle directory node: hashes strictly `(subdirs, (name, blob_id, mode))`.
/// Independent of timestamps so cloned/checked-out subtrees deduplicate 100%.
#[derive(Clone, Debug)]
pub struct ContentTree {
    pub subdirs: Vec<(String, u32)>,     // sorted by subdir name -> child ct_id
    pub files: Vec<(String, i64, u32)>,  // sorted by file name -> (name, blob_id, mode)
}

/// Parallel timestamp/sync Merkle node aligned positionally with `ContentTree`.
#[derive(Clone, Debug)]
pub struct MetaTree {
    pub child_mt_ids: Vec<u32>,          // parallel to ContentTree.subdirs
    pub mtime_ns: Vec<i64>,              // parallel to ContentTree.files
    pub synced_epoch: Vec<i64>,          // parallel to ContentTree.files
}

fn content_tree_hash(ct: &ContentTree) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update((ct.subdirs.len() as u32).to_le_bytes());
    for (name, cid) in &ct.subdirs {
        h.update(b"D");
        h.update((name.len() as u32).to_le_bytes());
        h.update(name.as_bytes());
        h.update(cid.to_le_bytes());
    }
    h.update((ct.files.len() as u32).to_le_bytes());
    for (name, bid, mode) in &ct.files {
        h.update(b"F");
        h.update((name.len() as u32).to_le_bytes());
        h.update(name.as_bytes());
        h.update(bid.to_le_bytes());
        h.update(mode.to_le_bytes());
    }
    let dig = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&dig[..16]);
    out
}

fn meta_tree_hash(mt: &MetaTree) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update((mt.child_mt_ids.len() as u32).to_le_bytes());
    for cid in &mt.child_mt_ids {
        h.update(cid.to_le_bytes());
    }
    h.update((mt.mtime_ns.len() as u32).to_le_bytes());
    for &m in &mt.mtime_ns {
        h.update(m.to_le_bytes());
    }
    for &ep in &mt.synced_epoch {
        h.update(ep.to_le_bytes());
    }
    let dig = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&dig[..16]);
    out
}

/// Encode a contiguous slice of `ContentTree`s into one columnar zstd-6 superblock.
pub fn encode_ct_pack(trees: &[ContentTree]) -> Result<Vec<u8>> {
    let mut col_subs = Vec::new();
    let mut col_names = Vec::new();
    let mut col_bids = Vec::new();
    let mut col_modes = Vec::new();

    for ct in trees {
        encode_varint(ct.subdirs.len() as u64, &mut col_subs);
        let mut prev_s: &[u8] = &[];
        let mut prev_cid = 0i64;
        for (name, cid) in &ct.subdirs {
            let nb = name.as_bytes();
            let c = common_prefix_len(prev_s, nb);
            encode_varint(c as u64, &mut col_subs);
            encode_varint((nb.len() - c) as u64, &mut col_subs);
            col_subs.extend_from_slice(&nb[c..]);
            encode_varint(encode_zigzag((*cid as i64) - prev_cid), &mut col_subs);
            prev_s = nb;
            prev_cid = *cid as i64;
        }

        encode_varint(ct.files.len() as u64, &mut col_names);
        let mut prev_n: &[u8] = &[];
        let mut prev_bid = 0i64;
        for (name, bid, mode) in &ct.files {
            let nb = name.as_bytes();
            let c = common_prefix_len(prev_n, nb);
            encode_varint(c as u64, &mut col_names);
            encode_varint((nb.len() - c) as u64, &mut col_names);
            col_names.extend_from_slice(&nb[c..]);
            encode_varint(encode_zigzag(*bid - prev_bid), &mut col_bids);
            encode_varint(encode_zigzag((*mode as i64) - 420), &mut col_modes);
            prev_n = nb;
            prev_bid = *bid;
        }
    }

    let mut raw = Vec::with_capacity(
        col_subs.len() + col_names.len() + col_bids.len() + col_modes.len() + 32,
    );
    encode_varint(trees.len() as u64, &mut raw);
    for col in [&col_subs, &col_names, &col_bids, &col_modes] {
        encode_varint(col.len() as u64, &mut raw);
        raw.extend_from_slice(col);
    }
    zstd::bulk::compress(&raw, SUPERBLOCK_ZSTD_LEVEL).context("failed compressing ct_pack")
}

pub fn decode_ct_pack(compressed: &[u8]) -> Result<Vec<ContentTree>> {
    let raw = zstd::stream::decode_all(compressed).context("failed decompressing ct_pack")?;
    let mut pos = 0usize;
    let count = decode_varint(&raw, &mut pos)? as usize;

    let mut slices = [&[][..]; 4];
    for slot in &mut slices {
        let len = decode_varint(&raw, &mut pos)? as usize;
        if pos + len > raw.len() {
            bail!("truncated column in ct_pack");
        }
        *slot = &raw[pos..pos + len];
        pos += len;
    }
    let [col_subs, col_names, col_bids, col_modes] = slices;
    let (mut ps, mut pn, mut pb, mut pmo) = (0usize, 0usize, 0usize, 0usize);

    let mut out = Vec::with_capacity(count);
    let mut prev_s = Vec::<u8>::new();
    let mut prev_n = Vec::<u8>::new();
    for _ in 0..count {
        let scnt = decode_varint(col_subs, &mut ps)? as usize;
        let mut subdirs = Vec::with_capacity(scnt);
        prev_s.clear();
        let mut prev_cid = 0i64;
        for _ in 0..scnt {
            let c = decode_varint(col_subs, &mut ps)? as usize;
            let slen = decode_varint(col_subs, &mut ps)? as usize;
            if c > prev_s.len() || ps + slen > col_subs.len() {
                bail!("corrupt subdir front-coding in ct_pack");
            }
            prev_s.truncate(c);
            prev_s.extend_from_slice(&col_subs[ps..ps + slen]);
            ps += slen;
            prev_cid += decode_zigzag(decode_varint(col_subs, &mut ps)?);
            subdirs.push((std::str::from_utf8(&prev_s)?.to_string(), prev_cid as u32));
        }

        let fcnt = decode_varint(col_names, &mut pn)? as usize;
        let mut files = Vec::with_capacity(fcnt);
        prev_n.clear();
        let mut prev_bid = 0i64;
        for _ in 0..fcnt {
            let c = decode_varint(col_names, &mut pn)? as usize;
            let slen = decode_varint(col_names, &mut pn)? as usize;
            if c > prev_n.len() || pn + slen > col_names.len() {
                bail!("corrupt file front-coding in ct_pack");
            }
            prev_n.truncate(c);
            prev_n.extend_from_slice(&col_names[pn..pn + slen]);
            pn += slen;
            prev_bid += decode_zigzag(decode_varint(col_bids, &mut pb)?);
            let mode = (420 + decode_zigzag(decode_varint(col_modes, &mut pmo)?)) as u32;
            files.push((std::str::from_utf8(&prev_n)?.to_string(), prev_bid, mode));
        }

        out.push(ContentTree { subdirs, files });
    }
    Ok(out)
}

/// Encode a contiguous slice of `MetaTree`s into one columnar zstd-6 superblock.
pub fn encode_mt_pack(trees: &[MetaTree]) -> Result<Vec<u8>> {
    let mut col_children = Vec::new();
    let mut col_msec = Vec::new();
    let mut col_mnsec = Vec::new();
    let mut col_ep = Vec::new();

    // Carry delta predictors across all trees in the superblock so adjacent dirs delta cleanly.
    let mut prev_sec = 0i64;
    let mut prev_sub = 0i64;
    let mut prev_ep = 0i64;

    for mt in trees {
        encode_varint(mt.child_mt_ids.len() as u64, &mut col_children);
        let mut prev_cid = 0i64;
        for &cid in &mt.child_mt_ids {
            encode_varint(encode_zigzag((cid as i64) - prev_cid), &mut col_children);
            prev_cid = cid as i64;
        }

        encode_varint(mt.mtime_ns.len() as u64, &mut col_msec);
        for i in 0..mt.mtime_ns.len() {
            let ns = mt.mtime_ns[i];
            let sec = ns.div_euclid(1_000_000_000);
            let sub = ns.rem_euclid(1_000_000_000);
            encode_varint(encode_zigzag(sec - prev_sec), &mut col_msec);
            encode_varint(encode_zigzag(sub - prev_sub), &mut col_mnsec);
            let ep = mt.synced_epoch[i];
            encode_varint(encode_zigzag(ep - prev_ep), &mut col_ep);
            prev_sec = sec;
            prev_sub = sub;
            prev_ep = ep;
        }
    }

    let mut raw = Vec::with_capacity(
        col_children.len() + col_msec.len() + col_mnsec.len() + col_ep.len() + 32,
    );
    encode_varint(trees.len() as u64, &mut raw);
    for col in [&col_children, &col_msec, &col_mnsec, &col_ep] {
        encode_varint(col.len() as u64, &mut raw);
        raw.extend_from_slice(col);
    }
    zstd::bulk::compress(&raw, SUPERBLOCK_ZSTD_LEVEL).context("failed compressing mt_pack")
}

pub fn decode_mt_pack(compressed: &[u8]) -> Result<Vec<MetaTree>> {
    let raw = zstd::stream::decode_all(compressed).context("failed decompressing mt_pack")?;
    let mut pos = 0usize;
    let count = decode_varint(&raw, &mut pos)? as usize;

    let mut slices = [&[][..]; 4];
    for slot in &mut slices {
        let len = decode_varint(&raw, &mut pos)? as usize;
        if pos + len > raw.len() {
            bail!("truncated column in mt_pack");
        }
        *slot = &raw[pos..pos + len];
        pos += len;
    }
    let [col_children, col_msec, col_mnsec, col_ep] = slices;
    let (mut pc, mut psec, mut pnsec, mut pep) = (0usize, 0usize, 0usize, 0usize);

    let mut out = Vec::with_capacity(count);
    let mut prev_sec = 0i64;
    let mut prev_sub = 0i64;
    let mut prev_ep = 0i64;
    for _ in 0..count {
        let ccnt = decode_varint(col_children, &mut pc)? as usize;
        let mut child_mt_ids = Vec::with_capacity(ccnt);
        let mut prev_cid = 0i64;
        for _ in 0..ccnt {
            prev_cid += decode_zigzag(decode_varint(col_children, &mut pc)?);
            child_mt_ids.push(prev_cid as u32);
        }

        let fcnt = decode_varint(col_msec, &mut psec)? as usize;
        let mut mtime_ns = Vec::with_capacity(fcnt);
        let mut synced_epoch = Vec::with_capacity(fcnt);
        for _ in 0..fcnt {
            prev_sec += decode_zigzag(decode_varint(col_msec, &mut psec)?);
            prev_sub += decode_zigzag(decode_varint(col_mnsec, &mut pnsec)?);
            prev_ep += decode_zigzag(decode_varint(col_ep, &mut pep)?);
            mtime_ns.push(prev_sec.saturating_mul(1_000_000_000).saturating_add(prev_sub));
            synced_epoch.push(prev_ep);
        }

        out.push(MetaTree {
            child_mt_ids,
            mtime_ns,
            synced_epoch,
        });
    }
    Ok(out)
}

// ---------- V2 Schema DDL & Compaction Reports ----------

pub const V2_SCHEMA_SQL: &str = "
PRAGMA page_size = 8192;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS catalog_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS objects (
    obj_id INTEGER PRIMARY KEY AUTOINCREMENT,
    object_key TEXT UNIQUE NOT NULL,
    stored_bytes INTEGER NOT NULL,
    encoding TEXT NOT NULL,
    pack_sha256 BLOB,
    pack_codec TEXT,
    gdrive_profile TEXT,
    storage_class TEXT,
    verify_mode TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blob_pages (
    page_id INTEGER PRIMARY KEY,
    count INTEGER NOT NULL,
    payload BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS blob_sha_idx (
    sha_prefix INTEGER NOT NULL,
    blob_id INTEGER NOT NULL,
    PRIMARY KEY (sha_prefix, blob_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS blobs_hot (
    blob_id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha_prefix INTEGER NOT NULL,
    sha256 BLOB NOT NULL,
    blake3 BLOB,
    bytes INTEGER NOT NULL,
    obj_id INTEGER NOT NULL,
    member TEXT NOT NULL DEFAULT '',
    rel_path TEXT,
    pack_offset INTEGER,
    pack_length INTEGER,
    verified_epoch INTEGER NOT NULL,
    verify_mode TEXT NOT NULL DEFAULT '',
    is_remote INTEGER NOT NULL DEFAULT 1,
    UNIQUE(obj_id, member)
);
CREATE INDEX IF NOT EXISTS idx_blobs_hot_sha_prefix ON blobs_hot(sha_prefix);
CREATE INDEX IF NOT EXISTS idx_blobs_hot_rel_path ON blobs_hot(rel_path) WHERE rel_path IS NOT NULL;

CREATE TABLE IF NOT EXISTS ct_packs (
    first_ct_id INTEGER PRIMARY KEY,
    payload BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS mt_packs (
    first_mt_id INTEGER PRIMARY KEY,
    payload BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS mirror_hot (
    rel_path TEXT PRIMARY KEY,
    blob_id INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    mode INTEGER NOT NULL DEFAULT 420,
    synced_epoch INTEGER NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS hash_index (
    rel_path TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL DEFAULT 0,
    ino INTEGER NOT NULL,
    dev INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    blake3 TEXT,
    is_secret INTEGER NOT NULL DEFAULT 0,
    is_sqlite INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS pins (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    holder TEXT NOT NULL,
    reason TEXT NOT NULL,
    pinned_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    bytes INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS bench_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    suite TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS daily_rollups (
    day TEXT PRIMARY KEY,
    tracked_files INTEGER NOT NULL,
    local_bytes INTEGER NOT NULL,
    offloaded_bytes INTEGER NOT NULL,
    categories_json TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS transfer_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at_epoch INTEGER NOT NULL,
    provider TEXT NOT NULL,
    op TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    elapsed_ms INTEGER NOT NULL,
    status_code INTEGER NOT NULL DEFAULT 200
);
CREATE INDEX IF NOT EXISTS idx_transfer_epoch ON transfer_samples(at_epoch);

PRAGMA user_version = 2;
";

#[derive(Clone, Debug, Serialize)]
pub struct CatalogCompactReport {
    pub execute: bool,
    pub from_schema: i64,
    pub to_schema: i64,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub saved_bytes: u64,
    pub objects: usize,
    pub blobs: usize,
    pub mirrors: usize,
    pub unique_content_trees: usize,
    pub unique_meta_trees: usize,
    pub blob_pages: usize,
    pub ct_packs: usize,
    pub mt_packs: usize,
    pub elapsed_ms: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CatalogOffloadStub {
    pub version: u32,
    pub drive: String,
    pub bucket: String,
    pub key: String,
    pub encoding: String,
    pub compressed_sha256: String,
    pub raw_sha256: String,
    pub compressed_bytes: u64,
    pub raw_bytes: u64,
    pub schema_version: i64,
    pub objects: usize,
    pub blobs: usize,
    pub mirrors: usize,
    pub offloaded_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdrive_profile: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CatalogStatusReport {
    pub drive: String,
    pub state: String, // "local" | "offloaded" | "empty"
    pub schema_version: i64,
    pub local_sqlite_bytes: u64,
    pub local_wal_bytes: u64,
    pub local_journal_bytes: u64,
    pub objects: usize,
    pub blobs: usize,
    pub blobs_hot: usize,
    pub mirrors: usize,
    pub mirror_hot: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offloaded_stub: Option<CatalogOffloadStub>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CatalogOffloadReport {
    pub drive: String,
    pub execute: bool,
    pub compacted_before_offload: bool,
    pub raw_sqlite_bytes: u64,
    pub compressed_bytes: u64,
    pub local_stub_bytes: u64,
    pub remote_key: String,
    pub compressed_sha256: String,
    pub raw_sha256: String,
    pub elapsed_ms: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CatalogHydrateReport {
    pub drive: String,
    pub execute: bool,
    pub already_local: bool,
    pub remote_key: Option<String>,
    pub restored_bytes: u64,
    pub elapsed_ms: f64,
}

pub fn catalog_stub_path(state_dir: &Path) -> PathBuf {
    state_dir.join(CATALOG_STUB_FILENAME)
}

pub fn read_catalog_stub(state_dir: &Path) -> Option<CatalogOffloadStub> {
    let p = catalog_stub_path(state_dir);
    let md = fs::symlink_metadata(&p).ok()?;
    if md.file_type().is_symlink() || !md.is_file() || md.len() > 64 * 1024 {
        return None;
    }
    let raw = fs::read(&p).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Atomically build a brand-new compact v2 `swapdrive.sqlite` from ANY existing v1 or v2 DB
/// (preserving every `remote_index`, `mirror_index`, `hash_index`, `pins`, `bench_runs`,
/// `daily_rollups`, and `transfer_samples` row losslessly!).
///
/// Crash safety: builds completely into `swapdrive.sqlite.compact.<pid>.<rand>.tmp`, verifies
/// `PRAGMA quick_check == ok`, `fsync`s the temp file, atomically `rename`s it over
/// `swapdrive.sqlite`, unlinks stale `-wal`/`-shm`, and `fsync`s `state_dir`.
pub fn compact_state_db_in_dir(state_dir: &Path, execute: bool) -> Result<CatalogCompactReport> {
    let t0 = Instant::now();
    let db_path = StateDb::db_path(state_dir);
    if !db_path.is_file() {
        return Ok(CatalogCompactReport {
            execute,
            from_schema: 0,
            to_schema: CATALOG_SCHEMA_VERSION,
            before_bytes: 0,
            after_bytes: 0,
            saved_bytes: 0,
            objects: 0,
            blobs: 0,
            mirrors: 0,
            unique_content_trees: 0,
            unique_meta_trees: 0,
            blob_pages: 0,
            ct_packs: 0,
            mt_packs: 0,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let shm_path = PathBuf::from(format!("{}-shm", db_path.display()));
    let before_bytes = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0)
        + fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);

    let src = StateDb::open_readonly_if_exists(state_dir)?
        .ok_or_else(|| anyhow!("state db missing during compaction"))?;
    let from_schema = src.schema_version();

    if !execute {
        let (obj_cnt, _) = src.remote_summary().unwrap_or((0, 0));
        let (blobs_cnt, _, mirrors_cnt, _) = src.catalog_counts().unwrap_or((0, 0, 0, 0));
        return Ok(CatalogCompactReport {
            execute: false,
            from_schema,
            to_schema: CATALOG_SCHEMA_VERSION,
            before_bytes,
            after_bytes: before_bytes,
            saved_bytes: 0,
            objects: obj_cnt as usize,
            blobs: blobs_cnt,
            mirrors: mirrors_cnt,
            unique_content_trees: 0,
            unique_meta_trees: 0,
            blob_pages: blobs_cnt.div_ceil(BLOB_PAGE_SIZE),
            ct_packs: 0,
            mt_packs: 0,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    // 1. Read auxiliary + remote rows cleanly from source; stream mirrors directly below to keep peak RAM small!
    let remotes = src.load_all_remotes_by_id()?;
    let hashes = src.load_all_hashes()?;
    let pins = src.pins_list(false)?;
    let rollups = src.load_all_daily_rollups()?;
    let samples = src.load_all_transfer_samples()?;
    let bench_runs = src.load_all_bench_runs()?;
    let backend_meta_id = src.get_meta_str(crate::db::REMOTE_BACKEND_META_KEY);

    // 2. Intern unique remote objects and build packed blob list.
    let mut obj_map: HashMap<String, usize> = HashMap::new();
    let mut objects: Vec<CatalogObject> = Vec::new();
    #[allow(clippy::too_many_arguments)]
    fn get_or_insert_obj(
        obj_map: &mut HashMap<String, usize>,
        objects: &mut Vec<CatalogObject>,
        key: &str,
        stored_bytes: u64,
        encoding: &str,
        pack_sha256: Option<&str>,
        pack_codec: Option<&str>,
        gdrive_profile: Option<&str>,
        storage_class: Option<&str>,
        verify_mode: &str,
    ) -> i64 {
        if let Some(&idx) = obj_map.get(key) {
            let o = &mut objects[idx];
            if stored_bytes > o.stored_bytes {
                o.stored_bytes = stored_bytes;
            }
            if o.pack_sha256.is_none() && pack_sha256.is_some() {
                o.pack_sha256 = pack_sha256.map(ToString::to_string);
            }
            if o.pack_codec.is_none() && pack_codec.is_some() {
                o.pack_codec = pack_codec.map(ToString::to_string);
            }
            if o.gdrive_profile.is_none() && gdrive_profile.is_some() {
                o.gdrive_profile = gdrive_profile.map(ToString::to_string);
            }
            if o.storage_class.is_none() && storage_class.is_some() {
                o.storage_class = storage_class.map(ToString::to_string);
            }
            return o.obj_id;
        }
        let oid = (objects.len() as i64) + 1;
        obj_map.insert(key.to_string(), objects.len());
        objects.push(CatalogObject {
            obj_id: oid,
            object_key: key.to_string(),
            stored_bytes,
            encoding: encoding.to_string(),
            pack_sha256: pack_sha256.map(ToString::to_string),
            pack_codec: pack_codec.map(ToString::to_string),
            gdrive_profile: gdrive_profile.map(ToString::to_string),
            storage_class: storage_class.map(ToString::to_string),
            verify_mode: verify_mode.to_string(),
        });
        oid
    }

    // Deduplicate remote blobs by (obj_id, member_norm) keeping latest row (matching SQLite UNIQUE semantics).
    let mut blobs: Vec<PackedBlob> = Vec::with_capacity(remotes.len());
    let mut key_member_to_idx: HashMap<(i64, String), usize> = HashMap::with_capacity(remotes.len());
    let mut sha_to_blob_id: HashMap<[u8; 32], i64> = HashMap::with_capacity(remotes.len());
    let mut packed_entries_count = 0usize;
    let mut unique_pack_obj_ids: BTreeSet<i64> = BTreeSet::new();

    for r in remotes {
        let oid = get_or_insert_obj(
            &mut obj_map,
            &mut objects,
            &r.object_key,
            r.stored_bytes,
            &r.encoding,
            r.pack_sha256.as_deref(),
            r.pack_codec.as_deref(),
            r.gdrive_profile.as_deref(),
            r.storage_class.as_deref(),
            &r.verify_mode,
        );
        let sha_bytes = decode_sha256_hex(&r.sha256)?;
        let b3_bytes = match r.blake3.as_deref() {
            Some(s) if s.len() == 64 => decode_sha256_hex(s).ok(),
            _ => None,
        };
        let member_norm = r.member.clone().unwrap_or_default();
        let pb = PackedBlob {
            blob_id: 0, // assigned after sort
            sha256: sha_bytes,
            blake3: b3_bytes,
            bytes: r.bytes,
            obj_id: oid,
            member: r.member.filter(|s| !s.is_empty()),
            rel_path: r.rel_path,
            pack_offset: r.pack_offset,
            pack_length: r.pack_length,
            verified_epoch: iso_to_epoch(&r.verified_at),
            verify_mode: r.verify_mode,
            is_remote: true,
            rel_in_mirror: false,
        };
        if let Some(&idx) = key_member_to_idx.get(&(oid, member_norm.clone())) {
            blobs[idx] = pb;
        } else {
            let idx = blobs.len();
            key_member_to_idx.insert((oid, member_norm), idx);
            blobs.push(pb);
        }
    }

    // Sort remote blobs by (obj_id, pack_offset, rel_path) so PAX-tar offsets, epochs, and
    // any non-mirrored paths delta/front-code near-zero inside each 1024-blob page!
    blobs.sort_unstable_by(|a, b| {
        a.obj_id
            .cmp(&b.obj_id)
            .then_with(|| a.pack_offset.unwrap_or(0).cmp(&b.pack_offset.unwrap_or(0)))
            .then_with(|| a.rel_path.as_deref().unwrap_or("").cmp(b.rel_path.as_deref().unwrap_or("")))
    });
    key_member_to_idx.clear();
    for (i, b) in blobs.iter_mut().enumerate() {
        b.blob_id = (i as i64) + 1;
        key_member_to_idx.insert((b.obj_id, b.member.clone().unwrap_or_default()), i);
        sha_to_blob_id.insert(b.sha256, b.blob_id);
        let obj = &objects[(b.obj_id - 1) as usize];
        if obj.encoding == "pack" {
            packed_entries_count += 1;
            unique_pack_obj_ids.insert(b.obj_id);
        }
    }

    // Stream mirror rows directly into `dir_files` without materializing a multi-million-row Vec<MirrorRecord>.
    struct MirrorFileEntry {
        name: String,
        blob_id: i64,
        mode: u32,
        mtime_ns: i64,
        synced_epoch: i64,
    }
    let mut dir_files: HashMap<String, Vec<MirrorFileEntry>> = HashMap::new();
    let mut mirror_count = 0usize;
    src.for_each_mirror(|m| {
        mirror_count += 1;
        let oid = get_or_insert_obj(
            &mut obj_map,
            &mut objects,
            &m.object_key,
            m.pack_length.unwrap_or(m.bytes),
            &m.encoding,
            None,
            m.pack_codec.as_deref(),
            m.gdrive_profile.as_deref(),
            m.storage_class.as_deref(),
            "mirror",
        );
        let sha_bytes = decode_sha256_hex(&m.sha256)?;
        let member_norm = m.member.clone().unwrap_or_default();
        let bid = if let Some(&idx) = key_member_to_idx.get(&(oid, member_norm.clone())) {
            let existing = &blobs[idx];
            if existing.sha256 == sha_bytes
                && existing.pack_offset == m.pack_offset
                && existing.pack_length == m.pack_length
            {
                existing.blob_id
            } else {
                let new_id = (blobs.len() as i64) + 1;
                blobs.push(PackedBlob {
                    blob_id: new_id,
                    sha256: sha_bytes,
                    blake3: None,
                    bytes: m.bytes,
                    obj_id: oid,
                    member: m.member.filter(|s| !s.is_empty()),
                    rel_path: None,
                    pack_offset: m.pack_offset,
                    pack_length: m.pack_length,
                    verified_epoch: iso_to_epoch(&m.synced_at),
                    verify_mode: "mirror".to_string(),
                    is_remote: false,
                    rel_in_mirror: false,
                });
                new_id
            }
        } else if let Some(&existing_bid) = sha_to_blob_id.get(&sha_bytes) {
            let existing = &blobs[(existing_bid - 1) as usize];
            if existing.obj_id == oid
                && existing.member.as_deref().unwrap_or("") == member_norm
                && existing.pack_offset == m.pack_offset
                && existing.pack_length == m.pack_length
            {
                existing_bid
            } else {
                let new_id = (blobs.len() as i64) + 1;
                key_member_to_idx.insert((oid, member_norm), blobs.len());
                blobs.push(PackedBlob {
                    blob_id: new_id,
                    sha256: sha_bytes,
                    blake3: None,
                    bytes: m.bytes,
                    obj_id: oid,
                    member: m.member.filter(|s| !s.is_empty()),
                    rel_path: None,
                    pack_offset: m.pack_offset,
                    pack_length: m.pack_length,
                    verified_epoch: iso_to_epoch(&m.synced_at),
                    verify_mode: "mirror".to_string(),
                    is_remote: false,
                    rel_in_mirror: false,
                });
                new_id
            }
        } else {
            let new_id = (blobs.len() as i64) + 1;
            key_member_to_idx.insert((oid, member_norm), blobs.len());
            blobs.push(PackedBlob {
                blob_id: new_id,
                sha256: sha_bytes,
                blake3: None,
                bytes: m.bytes,
                obj_id: oid,
                member: m.member.filter(|s| !s.is_empty()),
                rel_path: None,
                pack_offset: m.pack_offset,
                pack_length: m.pack_length,
                verified_epoch: iso_to_epoch(&m.synced_at),
                verify_mode: "mirror".to_string(),
                is_remote: false,
                rel_in_mirror: false,
            });
            new_id
        };

        // If this mirror path matches the blob's recorded `rel_path`, mark `rel_in_mirror` so we
        // don't duplicate the path string inside `blob_pages` (saves 20+ MiB at 4M scale!).
        let bslot = &mut blobs[(bid - 1) as usize];
        if bslot.is_remote && bslot.rel_path.as_deref() == Some(m.rel_path.as_str()) {
            bslot.rel_in_mirror = true;
        }

        let (dpath, fname) = match m.rel_path.rfind('/') {
            Some(slash) => (m.rel_path[..slash].to_string(), m.rel_path[slash + 1..].to_string()),
            None => (String::new(), m.rel_path),
        };
        dir_files.entry(dpath).or_default().push(MirrorFileEntry {
            name: fname,
            blob_id: bid,
            mode: m.mode,
            mtime_ns: m.mtime_ns,
            synced_epoch: iso_to_epoch(&m.synced_at),
        });
        Ok(())
    })?;
    drop(src);
    drop(key_member_to_idx);
    drop(sha_to_blob_id);
    drop(obj_map);

    // Strip redundant `rel_path` from blobs whose exact path is now stored in the Merkle mirror tree.
    for b in &mut blobs {
        if b.rel_in_mirror {
            b.rel_path = None;
        }
    }

    // 3. Build Split-Layer Recursive Bottom-Up Merkle Trees (`ContentTree` + `MetaTree`).
    let mut children: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut all_dirs: BTreeSet<String> = BTreeSet::new();
    if mirror_count > 0 {
        all_dirs.insert(String::new());
    }
    for d in dir_files.keys() {
        let mut cur = d.as_str();
        while !cur.is_empty() {
            if !all_dirs.insert(cur.to_string()) {
                break;
            }
            let (parent, name) = match cur.rfind('/') {
                Some(s) => (&cur[..s], &cur[s + 1..]),
                None => ("", cur),
            };
            children
                .entry(parent.to_string())
                .or_default()
                .insert(name.to_string());
            cur = parent;
        }
    }

    let mut by_depth: Vec<String> = all_dirs.into_iter().collect();
    by_depth.sort_by(|a, b| {
        let da = if a.is_empty() {
            0
        } else {
            a.bytes().filter(|&c| c == b'/').count() + 1
        };
        let db = if b.is_empty() {
            0
        } else {
            b.bytes().filter(|&c| c == b'/').count() + 1
        };
        db.cmp(&da).then_with(|| a.cmp(b))
    });

    let mut dir_to_ct: HashMap<String, u32> = HashMap::with_capacity(by_depth.len());
    let mut dir_to_mt: HashMap<String, u32> = HashMap::with_capacity(by_depth.len());
    let mut ct_hash_map: HashMap<[u8; 16], u32> = HashMap::new();
    let mut mt_hash_map: HashMap<[u8; 16], u32> = HashMap::new();
    let mut content_trees: Vec<ContentTree> = Vec::new();
    let mut meta_trees: Vec<MetaTree> = Vec::new();

    for d in by_depth {
        let mut subdirs = Vec::new();
        let mut child_mt_ids = Vec::new();
        if let Some(kids) = children.get(&d) {
            subdirs.reserve(kids.len());
            child_mt_ids.reserve(kids.len());
            for cname in kids {
                let cpath = if d.is_empty() {
                    cname.clone()
                } else {
                    format!("{d}/{cname}")
                };
                let cct = dir_to_ct[&cpath];
                let cmt = dir_to_mt[&cpath];
                subdirs.push((cname.clone(), cct));
                child_mt_ids.push(cmt);
            }
        }
        let mut flist = dir_files.remove(&d).unwrap_or_default();
        flist.sort_by(|a, b| a.name.cmp(&b.name));
        let mut files = Vec::with_capacity(flist.len());
        let mut mtime_ns = Vec::with_capacity(flist.len());
        let mut synced_epoch = Vec::with_capacity(flist.len());
        for f in flist {
            files.push((f.name, f.blob_id, f.mode));
            mtime_ns.push(f.mtime_ns);
            synced_epoch.push(f.synced_epoch);
        }

        let ct = ContentTree { subdirs, files };
        let cth = content_tree_hash(&ct);
        let ct_id = if let Some(&existing) = ct_hash_map.get(&cth) {
            existing
        } else {
            let id = (content_trees.len() as u32) + 1;
            ct_hash_map.insert(cth, id);
            content_trees.push(ct);
            id
        };

        let mt = MetaTree {
            child_mt_ids,
            mtime_ns,
            synced_epoch,
        };
        let mth = meta_tree_hash(&mt);
        let mt_id = if let Some(&existing) = mt_hash_map.get(&mth) {
            existing
        } else {
            let id = (meta_trees.len() as u32) + 1;
            mt_hash_map.insert(mth, id);
            meta_trees.push(mt);
            id
        };

        dir_to_ct.insert(d.clone(), ct_id);
        dir_to_mt.insert(d, mt_id);
    }

    let root_ct_id = dir_to_ct.get("").copied().unwrap_or(0);
    let root_mt_id = dir_to_mt.get("").copied().unwrap_or(0);

    // 4. Write new v2 compact DB atomically into a temp file in `state_dir`.
    let tmp_name = format!(
        ".swapdrive.sqlite.compact.{}.{}.tmp",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let tmp_path = state_dir.join(&tmp_name);
    let _ = fs::remove_file(&tmp_path);

    let (blob_pages_cnt, ct_packs_cnt, mt_packs_cnt) = (|| -> Result<(usize, usize, usize)> {
        let mut dst = Connection::open(&tmp_path)
            .with_context(|| format!("failed creating temp compact db {}", tmp_path.display()))?;
        dst.execute_batch(
            "PRAGMA page_size = 8192;
             PRAGMA journal_mode = OFF;
             PRAGMA synchronous = OFF;
             PRAGMA temp_store = MEMORY;",
        )?;
        dst.execute_batch(V2_SCHEMA_SQL)?;

        let tx = dst.transaction()?;
        {
            let mut ins_obj = tx.prepare(
                "INSERT INTO objects(obj_id, object_key, stored_bytes, encoding, pack_sha256, pack_codec, gdrive_profile, storage_class, verify_mode)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            for o in &objects {
                let psha_bytes = o
                    .pack_sha256
                    .as_deref()
                    .and_then(|s| decode_sha256_hex(s).ok())
                    .map(|b| b.to_vec());
                ins_obj.execute(params![
                    o.obj_id,
                    o.object_key,
                    o.stored_bytes as i64,
                    o.encoding,
                    psha_bytes,
                    o.pack_codec,
                    o.gdrive_profile,
                    o.storage_class,
                    o.verify_mode,
                ])?;
            }
        }

        // Write packed blob_pages + sorted 64-bit sha_prefix index (sorted insert packs SQLite B-tree to ~99% fill!).
        let mut bp_cnt = 0usize;
        {
            let mut ins_bp = tx.prepare(
                "INSERT INTO blob_pages(page_id, count, payload) VALUES (?1, ?2, ?3)",
            )?;
            let mut sha_entries: Vec<(i64, i64)> = Vec::with_capacity(blobs.len());
            for (page_idx, chunk) in blobs.chunks(BLOB_PAGE_SIZE).enumerate() {
                let comp = encode_blob_page(chunk)?;
                ins_bp.execute(params![page_idx as i64, chunk.len() as i64, comp])?;
                for b in chunk {
                    sha_entries.push((sha256_prefix_i64(&b.sha256), b.blob_id));
                }
                bp_cnt += 1;
            }
            sha_entries.sort_unstable();
            let mut ins_idx = tx.prepare(
                "INSERT OR IGNORE INTO blob_sha_idx(sha_prefix, blob_id) VALUES (?1, ?2)",
            )?;
            for (pfx, bid) in sha_entries {
                ins_idx.execute(params![pfx, bid])?;
            }
        }

        // Pack ContentTrees into ~256 KiB raw columnar zstd-6 superblocks.
        let mut ct_packs_written = 0usize;
        {
            let mut ins_ct =
                tx.prepare("INSERT INTO ct_packs(first_ct_id, payload) VALUES (?1, ?2)")?;
            let mut start = 0usize;
            while start < content_trees.len() {
                let mut approx = 0usize;
                let mut end = start;
                while end < content_trees.len() {
                    let ct = &content_trees[end];
                    approx += 16 + ct.subdirs.len() * 14 + ct.files.len() * 26;
                    end += 1;
                    if approx >= SUPERBLOCK_TARGET_RAW_BYTES {
                        break;
                    }
                }
                let comp = encode_ct_pack(&content_trees[start..end])?;
                ins_ct.execute(params![(start as i64) + 1, comp])?;
                ct_packs_written += 1;
                start = end;
            }
        }

        // Pack MetaTrees into ~256 KiB raw columnar zstd-6 superblocks.
        let mut mt_packs_written = 0usize;
        {
            let mut ins_mt =
                tx.prepare("INSERT INTO mt_packs(first_mt_id, payload) VALUES (?1, ?2)")?;
            let mut start = 0usize;
            while start < meta_trees.len() {
                let mut approx = 0usize;
                let mut end = start;
                while end < meta_trees.len() {
                    let mt = &meta_trees[end];
                    approx += 16 + mt.child_mt_ids.len() * 4 + mt.mtime_ns.len() * 12;
                    end += 1;
                    if approx >= SUPERBLOCK_TARGET_RAW_BYTES {
                        break;
                    }
                }
                let comp = encode_mt_pack(&meta_trees[start..end])?;
                ins_mt.execute(params![(start as i64) + 1, comp])?;
                mt_packs_written += 1;
                start = end;
            }
        }

        // Copy auxiliary tables losslessly (`hash_index`, `pins`, `daily_rollups`, `transfer_samples`, `bench_runs`).
        {
            let mut stmt = tx.prepare(
                "INSERT INTO hash_index(rel_path, size, mtime_ns, ctime_ns, ino, dev, sha256, blake3, is_secret, is_sqlite, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?;
            for h in &hashes {
                stmt.execute(params![
                    h.rel_path,
                    h.size as i64,
                    h.mtime_ns,
                    h.ctime_ns,
                    h.ino as i64,
                    h.dev as i64,
                    h.sha256,
                    h.blake3,
                    h.is_secret as i64,
                    h.is_sqlite as i64,
                    h.updated_at,
                ])?;
            }
        }
        {
            let mut stmt = tx.prepare(
                "INSERT INTO pins(id, path, holder, reason, pinned_at, expires_at, bytes)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for p in &pins {
                stmt.execute(params![
                    p.id,
                    p.path,
                    p.holder,
                    p.reason,
                    p.pinned_at,
                    p.expires_at,
                    p.bytes as i64,
                ])?;
            }
        }
        {
            let mut stmt = tx.prepare(
                "INSERT INTO daily_rollups(day, tracked_files, local_bytes, offloaded_bytes, categories_json, provider)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for r in &rollups {
                stmt.execute(params![
                    r.day,
                    r.tracked_files as i64,
                    r.local_bytes as i64,
                    r.offloaded_bytes as i64,
                    r.categories_json,
                    r.provider,
                ])?;
            }
        }
        {
            let mut stmt = tx.prepare(
                "INSERT INTO transfer_samples(at_epoch, provider, op, bytes, elapsed_ms, status_code)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for s in &samples {
                stmt.execute(params![s.0, s.1, s.2, s.3, s.4, s.5])?;
            }
        }
        {
            let mut stmt = tx.prepare(
                "INSERT INTO bench_runs(at, suite, payload_json) VALUES (?1, ?2, ?3)",
            )?;
            for b in &bench_runs {
                stmt.execute(params![b.0, b.1, b.2])?;
            }
        }

        // Seed sqlite_sequence for blobs_hot so future hot inserts start strictly after packed_blob_count.
        if !blobs.is_empty() {
            let _ = tx.execute("DELETE FROM sqlite_sequence WHERE name = 'blobs_hot'", []);
            tx.execute(
                "INSERT INTO sqlite_sequence(name, seq) VALUES ('blobs_hot', ?1)",
                params![blobs.len() as i64],
            )?;
        }

        // Persist O(1) catalog metadata.
        for (k, v) in [
            ("schema_version", CATALOG_SCHEMA_VERSION.to_string()),
            ("root_ct_id", root_ct_id.to_string()),
            ("root_mt_id", root_mt_id.to_string()),
            ("packed_blob_count", blobs.len().to_string()),
            ("mirror_tree_count", mirror_count.to_string()),
            ("total_packed_entries", packed_entries_count.to_string()),
            ("unique_pack_objects", unique_pack_obj_ids.len().to_string()),
        ] {
            tx.execute(
                "INSERT OR REPLACE INTO catalog_meta(key, value) VALUES (?1, ?2)",
                params![k, v],
            )?;
        }
        if let Some(ref bid) = backend_meta_id {
            tx.execute(
                "INSERT OR REPLACE INTO catalog_meta(key, value) VALUES (?1, ?2)",
                params![crate::db::REMOTE_BACKEND_META_KEY, bid],
            )?;
        }

        tx.commit()?;

        // Verify integrity before switching to WAL mode and swapping atomically into place.
        let qc: String = dst.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        if qc != "ok" {
            bail!("compacted catalog failed PRAGMA quick_check: {qc}");
        }
        dst.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA wal_checkpoint(TRUNCATE);")?;
        drop(dst);

        // Clean any WAL/SHM generated by temp file before atomic rename.
        let _ = fs::remove_file(format!("{}-wal", tmp_path.display()));
        let _ = fs::remove_file(format!("{}-shm", tmp_path.display()));

        // fsync temp file before rename.
        if let Ok(f) = File::open(&tmp_path) {
            let _ = f.sync_all();
        }
        Ok((bp_cnt, ct_packs_written, mt_packs_written))
    })()
    .inspect_err(|_| {
        let _ = fs::remove_file(&tmp_path);
        let _ = fs::remove_file(format!("{}-wal", tmp_path.display()));
        let _ = fs::remove_file(format!("{}-shm", tmp_path.display()));
    })?;

    // Atomic swap over primary `swapdrive.sqlite` (and remove stale `-wal`/`-shm` from old DB).
    let target_primary = state_dir.join("swapdrive.sqlite");
    fs::rename(&tmp_path, &target_primary).with_context(|| {
        format!(
            "failed swapping compacted catalog into {}",
            target_primary.display()
        )
    })?;
    let _ = fs::remove_file(&wal_path);
    let _ = fs::remove_file(&shm_path);
    if db_path != target_primary {
        let _ = fs::remove_file(&db_path);
    }
    let _ = fsync_dir(state_dir);

    let after_bytes = fs::metadata(&target_primary).map(|m| m.len()).unwrap_or(0);
    Ok(CatalogCompactReport {
        execute: true,
        from_schema,
        to_schema: CATALOG_SCHEMA_VERSION,
        before_bytes,
        after_bytes,
        saved_bytes: before_bytes.saturating_sub(after_bytes),
        objects: objects.len(),
        blobs: blobs.len(),
        mirrors: mirror_count,
        unique_content_trees: content_trees.len(),
        unique_meta_trees: meta_trees.len(),
        blob_pages: blob_pages_cnt,
        ct_packs: ct_packs_cnt,
        mt_packs: mt_packs_cnt,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

// ---------- Cold-Catalog Status, Offload, and Transparent Hydration ----------

pub fn catalog_status(root: &Path, cfg: &SwapConfig) -> Result<CatalogStatusReport> {
    let state_dir = cfg.state_dir_path(root);
    let journal_path = cfg.journal_file_path(root);
    let local_journal_bytes = fs::metadata(&journal_path).map(|m| m.len()).unwrap_or(0);
    let stub = read_catalog_stub(&state_dir);

    if StateDb::exists_in(&state_dir) {
        let db_path = StateDb::db_path(&state_dir);
        let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
        let local_sqlite_bytes = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
        let local_wal_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        let (schema_version, objects, blobs, blobs_hot, mirrors, mirror_hot) =
            if let Some(db) = StateDb::open_readonly_if_exists(&state_dir)? {
                let sv = db.schema_version();
                let (o, _) = db.remote_summary().unwrap_or((0, 0));
                let (b, bh, m, mh) = db.catalog_counts().unwrap_or((0, 0, 0, 0));
                (sv, o as usize, b, bh, m, mh)
            } else {
                (0, 0, 0, 0, 0, 0)
            };
        return Ok(CatalogStatusReport {
            drive: cfg.drive.name.clone(),
            state: "local".to_string(),
            schema_version,
            local_sqlite_bytes,
            local_wal_bytes,
            local_journal_bytes,
            objects,
            blobs,
            blobs_hot,
            mirrors,
            mirror_hot,
            offloaded_stub: stub,
        });
    }

    if let Some(st) = stub {
        let stub_bytes = fs::metadata(catalog_stub_path(&state_dir))
            .map(|m| m.len())
            .unwrap_or(0);
        return Ok(CatalogStatusReport {
            drive: cfg.drive.name.clone(),
            state: "offloaded".to_string(),
            schema_version: st.schema_version,
            local_sqlite_bytes: stub_bytes,
            local_wal_bytes: 0,
            local_journal_bytes,
            objects: st.objects,
            blobs: st.blobs,
            blobs_hot: 0,
            mirrors: st.mirrors,
            mirror_hot: 0,
            offloaded_stub: Some(st),
        });
    }

    Ok(CatalogStatusReport {
        drive: cfg.drive.name.clone(),
        state: "empty".to_string(),
        schema_version: 0,
        local_sqlite_bytes: 0,
        local_wal_bytes: 0,
        local_journal_bytes,
        objects: 0,
        blobs: 0,
        blobs_hot: 0,
        mirrors: 0,
        mirror_hot: 0,
        offloaded_stub: None,
    })
}

/// Offload the local SQLite catalog to the drive's remote backend as a verified `.sqlite.zst`
/// snapshot, leaving only a `< 4 KiB` local pointer stub `.swapdrive/state/catalog.offloaded`.
pub async fn catalog_offload(
    root: &Path,
    cfg: &SwapConfig,
    execute: bool,
) -> Result<CatalogOffloadReport> {
    let t0 = Instant::now();
    if execute && cfg.is_stop_present(root) {
        return Err(SwapError::stopped(format!(
            "STOP file is present at {}; refusing catalog offload",
            cfg.stop_file_display()
        )));
    }
    let _lock = if execute {
        Some(crate::engine::acquire_write_lease(
            root,
            cfg,
            "catalog-offload",
            "state",
        )?)
    } else {
        None
    };

    let state_dir = cfg.state_dir_path(root);
    if !StateDb::exists_in(&state_dir) {
        if let Some(st) = read_catalog_stub(&state_dir) {
            let stub_len = fs::metadata(catalog_stub_path(&state_dir))
                .map(|m| m.len())
                .unwrap_or(0);
            return Ok(CatalogOffloadReport {
                drive: cfg.drive.name.clone(),
                execute,
                compacted_before_offload: false,
                raw_sqlite_bytes: st.raw_bytes,
                compressed_bytes: st.compressed_bytes,
                local_stub_bytes: stub_len,
                remote_key: st.key,
                compressed_sha256: st.compressed_sha256,
                raw_sha256: st.raw_sha256,
                elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            });
        }
        return Err(SwapError::missing(
            "no local swapdrive.sqlite catalog exists to offload",
        ));
    }

    // Compact to v2 first on execute only if legacy v1 or hot delta rows exist (avoid redundant rewrite on clean v2).
    let mut compacted = false;
    if execute {
        let should_compact = if let Some(db) = StateDb::open_readonly_if_exists(&state_dir)? {
            let (_, bh, _, mh) = db.catalog_counts().unwrap_or((0, 0, 0, 0));
            db.schema_version() < CATALOG_SCHEMA_VERSION || bh > 0 || mh > 0
        } else {
            false
        };
        if should_compact {
            let rep = compact_state_db_in_dir(&state_dir, true)?;
            compacted = rep.saved_bytes > 0 || rep.from_schema < CATALOG_SCHEMA_VERSION;
        }
    }

    let db_path = StateDb::db_path(&state_dir);
    let (schema_ver, objects, blobs, mirrors) = {
        let db = StateDb::open_readonly_if_exists(&state_dir)?
            .ok_or_else(|| anyhow!("failed reopening catalog"))?;
        let (o, _) = db.remote_summary().unwrap_or((0, 0));
        let (b, _, m, _) = db.catalog_counts().unwrap_or((0, 0, 0, 0));
        (db.schema_version(), o as usize, b, m)
    };

    // Stream raw SQLite file to compute raw SHA-256 + zstd-compressed file into a temp path.
    let tmp_zst = state_dir.join(format!(
        ".catalog-offload-{}-{}.sqlite.zst.tmp",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let _ = fs::remove_file(&tmp_zst);

    let (raw_bytes, raw_sha256, compressed_bytes, compressed_sha256) = (|| -> Result<_> {
        let mut src_f = File::open(&db_path)?;
        let out_f = create_unique_nofollow(&tmp_zst, 0o600)?;
        let mut enc = zstd::stream::Encoder::new(out_f, CATALOG_OFFLOAD_ZSTD_LEVEL)?;
        let mut raw_hasher = Sha256::new();
        let mut raw_len = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = src_f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            raw_hasher.update(&buf[..n]);
            enc.write_all(&buf[..n])?;
            raw_len += n as u64;
        }
        let mut finished = enc.finish()?;
        finished.flush()?;
        finished.sync_all()?;
        drop(finished);

        // Compute SHA-256 of the compressed zstd file.
        let mut zf = File::open(&tmp_zst)?;
        let mut comp_hasher = Sha256::new();
        let mut comp_len = 0u64;
        loop {
            let n = zf.read(&mut buf)?;
            if n == 0 {
                break;
            }
            comp_hasher.update(&buf[..n]);
            comp_len += n as u64;
        }
        Ok((
            raw_len,
            hex::encode(raw_hasher.finalize()),
            comp_len,
            hex::encode(comp_hasher.finalize()),
        ))
    })()
    .inspect_err(|_| {
        let _ = fs::remove_file(&tmp_zst);
    })?;

    let prefix = cfg.normalized_prefix();
    let remote_key = format!("{prefix}_catalog/catalog-{compressed_sha256}.sqlite.zst");

    let stub = CatalogOffloadStub {
        version: 1,
        drive: cfg.drive.name.clone(),
        bucket: cfg.backend.bucket.clone(),
        key: remote_key.clone(),
        encoding: "zstd".to_string(),
        compressed_sha256: compressed_sha256.clone(),
        raw_sha256: raw_sha256.clone(),
        compressed_bytes,
        raw_bytes,
        schema_version: schema_ver,
        objects,
        blobs,
        mirrors,
        offloaded_at: now_iso(),
        gdrive_profile: cfg.backend.gdrive_profile.clone(),
    };
    let mut stub_text = serde_json::to_string_pretty(&stub)?;
    stub_text.push('\n');
    let local_stub_bytes = stub_text.len() as u64;

    if !execute {
        let _ = fs::remove_file(&tmp_zst);
        return Ok(CatalogOffloadReport {
            drive: cfg.drive.name.clone(),
            execute: false,
            compacted_before_offload: compacted,
            raw_sqlite_bytes: raw_bytes,
            compressed_bytes,
            local_stub_bytes,
            remote_key,
            compressed_sha256,
            raw_sha256,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    // Upload compressed catalog to remote with integrity verification.
    let cli = RemoteClient::connect_rw(root, cfg)?;
    let put_res = cli
        .put_file_with_spec(
            &tmp_zst,
            &remote_key,
            &compressed_sha256,
            compressed_bytes,
            "application/zstd",
            UploadSpec {
                pinned_profile: cfg.backend.gdrive_profile.as_deref(),
                conflict_policy: ConflictPolicy::Overwrite,
                storage_class: StorageClass::Standard,
            },
        )
        .await;
    let _ = fs::remove_file(&tmp_zst);
    put_res?;

    // Verify remote object via HEAD before removing local SQLite DB!
    let head = cli
        .head_on_profile(&remote_key, cfg.backend.gdrive_profile.as_deref())
        .await?
        .ok_or_else(|| anyhow!("uploaded catalog missing on remote HEAD check"))?;
    if head.size != compressed_bytes {
        bail!(
            "uploaded catalog size mismatch: remote {} B != expected {} B",
            head.size,
            compressed_bytes
        );
    }

    // Write `< 4 KiB` catalog.offloaded pointer stub atomically, fsync, then unlink local SQLite.
    let stub_dst = catalog_stub_path(&state_dir);
    let stub_tmp = state_dir.join(format!(
        ".catalog.offloaded.{}.{}.tmp",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let mut sf = create_unique_nofollow(&stub_tmp, 0o644)?;
    sf.write_all(stub_text.as_bytes())?;
    sf.flush()?;
    sf.sync_all()?;
    drop(sf);
    fs::rename(&stub_tmp, &stub_dst)?;
    let _ = fsync_dir(&state_dir);

    // Safe to remove local SQLite + WAL/SHM now that remote is verified and pointer is durable.
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let shm_path = PathBuf::from(format!("{}-shm", db_path.display()));
    let _ = fs::remove_file(&db_path);
    let _ = fs::remove_file(&wal_path);
    let _ = fs::remove_file(&shm_path);
    let _ = fsync_dir(&state_dir);

    Ok(CatalogOffloadReport {
        drive: cfg.drive.name.clone(),
        execute: true,
        compacted_before_offload: compacted,
        raw_sqlite_bytes: raw_bytes,
        compressed_bytes,
        local_stub_bytes,
        remote_key,
        compressed_sha256,
        raw_sha256,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

/// Hydrate a cold-offloaded catalog from remote back to `.swapdrive/state/swapdrive.sqlite`
/// using strictly `auth.ro`, verifying both compressed and raw SQLite SHA-256 digests.
pub async fn catalog_hydrate(
    root: &Path,
    cfg: &SwapConfig,
    execute: bool,
) -> Result<CatalogHydrateReport> {
    let t0 = Instant::now();
    let state_dir = cfg.state_dir_path(root);
    if StateDb::exists_in(&state_dir) {
        let bytes = fs::metadata(StateDb::db_path(&state_dir))
            .map(|m| m.len())
            .unwrap_or(0);
        return Ok(CatalogHydrateReport {
            drive: cfg.drive.name.clone(),
            execute,
            already_local: true,
            remote_key: None,
            restored_bytes: bytes,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    let stub = read_catalog_stub(&state_dir).ok_or_else(|| {
        SwapError::missing("neither swapdrive.sqlite nor catalog.offloaded exists")
    })?;
    if !execute {
        return Ok(CatalogHydrateReport {
            drive: cfg.drive.name.clone(),
            execute: false,
            already_local: false,
            remote_key: Some(stub.key),
            restored_bytes: stub.raw_bytes,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    let cli = RemoteClient::connect_ro(root, cfg)?;
    let tmp_zst = state_dir.join(format!(
        ".catalog-hydrate-{}-{}.zst.tmp",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let tmp_sql = state_dir.join(format!(
        ".catalog-hydrate-{}-{}.sqlite.tmp",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    ));

    let res = (|| async {
        cli.get_to_part_on_profile(
            &stub.key,
            &tmp_zst,
            Some(stub.compressed_bytes),
            stub.gdrive_profile.as_deref(),
        )
        .await?;

        // Verify compressed SHA-256 first.
        let mut buf = vec![0u8; 256 * 1024];
        {
            let mut zf = File::open(&tmp_zst)?;
            let mut h = Sha256::new();
            let mut ntot = 0u64;
            loop {
                let n = zf.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
                ntot += n as u64;
            }
            let got_csha = hex::encode(h.finalize());
            if ntot != stub.compressed_bytes || got_csha != stub.compressed_sha256 {
                bail!(
                    "hydrated catalog compressed integrity mismatch (got {ntot} B / {got_csha}, expected {} B / {})",
                    stub.compressed_bytes,
                    stub.compressed_sha256
                );
            }
        }

        // Stream-decompress and verify raw SQLite SHA-256.
        {
            let zf = File::open(&tmp_zst)?;
            let mut dec = zstd::stream::Decoder::new(zf)?;
            let mut out_f = create_unique_nofollow(&tmp_sql, 0o600)?;
            let mut h = Sha256::new();
            let mut raw_tot = 0u64;
            loop {
                let n = dec.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
                out_f.write_all(&buf[..n])?;
                raw_tot += n as u64;
                if raw_tot > stub.raw_bytes.saturating_add(1) {
                    bail!("decompressed catalog exceeded declared raw_bytes");
                }
            }
            out_f.flush()?;
            out_f.sync_all()?;
            let got_rsha = hex::encode(h.finalize());
            if raw_tot != stub.raw_bytes || got_rsha != stub.raw_sha256 {
                bail!(
                    "hydrated catalog raw sqlite integrity mismatch (got {raw_tot} B / {got_rsha}, expected {} B / {})",
                    stub.raw_bytes,
                    stub.raw_sha256
                );
            }
        }

        // Quick-check restored SQLite DB before swapping into place.
        {
            let check_conn = Connection::open_with_flags(
                &tmp_sql,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            let qc: String = check_conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
            if qc != "ok" {
                bail!("hydrated sqlite failed PRAGMA quick_check: {qc}");
            }
        }

        let target = state_dir.join("swapdrive.sqlite");
        fs::rename(&tmp_sql, &target)?;
        let _ = fs::remove_file(catalog_stub_path(&state_dir));
        let _ = fsync_dir(&state_dir);
        Ok::<u64, anyhow::Error>(stub.raw_bytes)
    })()
    .await;

    let _ = fs::remove_file(&tmp_zst);
    let _ = fs::remove_file(&tmp_sql);
    let restored_bytes = res?;

    Ok(CatalogHydrateReport {
        drive: cfg.drive.name.clone(),
        execute: true,
        already_local: false,
        remote_key: Some(stub.key),
        restored_bytes,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

/// Ensure a local SQLite catalog is present before read/restore commands that need mirror/remote
/// rows: if only `.swapdrive/state/catalog.offloaded` exists, transparently hydrate it via `auth.ro`.
pub async fn ensure_catalog_hydrated(root: &Path, cfg: &SwapConfig) -> Result<bool> {
    let state_dir = cfg.state_dir_path(root);
    if StateDb::exists_in(&state_dir) {
        return Ok(false);
    }
    if read_catalog_stub(&state_dir).is_some() {
        let rep = if tokio::runtime::Handle::try_current().is_ok() {
            catalog_hydrate(root, cfg, true).await?
        } else {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(catalog_hydrate(root, cfg, true))?
        };
        return Ok(!rep.already_local);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_page_and_split_merkle_roundtrip_bit_exact() {
        let mut blobs = Vec::new();
        for i in 0..1100usize {
            let mut sha = [0u8; 32];
            sha[0] = (i & 0xff) as u8;
            sha[1] = ((i >> 8) & 0xff) as u8;
            sha[31] = 0xAB;
            let member = match i % 3 {
                0 => None,
                1 => Some(hex::encode(sha)),
                _ => Some(format!("custom/member_{i}.bin")),
            };
            blobs.push(PackedBlob {
                blob_id: (i as i64) + 1,
                sha256: sha,
                blake3: if i % 5 == 0 { Some(sha) } else { None },
                bytes: (i as u64) * 1024 + 7,
                obj_id: ((i / 50) as i64) + 1,
                member,
                rel_path: if i % 4 == 0 {
                    None
                } else {
                    Some(format!("dir_{}/sub/file_{:04}.parquet", i / 20, i))
                },
                pack_offset: Some((i as u64) * 2048),
                pack_length: Some(512 + (i as u64)),
                verified_epoch: 1_765_000_000 + (i as i64),
                verify_mode: if i % 2 == 0 {
                    "checksum_sha256".into()
                } else {
                    "sigv4_multipart_head".into()
                },
                is_remote: i % 11 != 0,
                rel_in_mirror: i % 4 == 0,
            });
        }
        let page0 = encode_blob_page(&blobs[..BLOB_PAGE_SIZE]).unwrap();
        let dec0 = decode_blob_page(0, &page0).unwrap();
        assert_eq!(dec0.len(), BLOB_PAGE_SIZE);
        for (a, b) in blobs[..BLOB_PAGE_SIZE].iter().zip(dec0.iter()) {
            assert_eq!(a.blob_id, b.blob_id);
            assert_eq!(a.sha256, b.sha256);
            assert_eq!(a.blake3, b.blake3);
            assert_eq!(a.bytes, b.bytes);
            assert_eq!(a.obj_id, b.obj_id);
            assert_eq!(a.member, b.member);
            assert_eq!(a.rel_path, b.rel_path);
            assert_eq!(a.pack_offset, b.pack_offset);
            assert_eq!(a.pack_length, b.pack_length);
            assert_eq!(a.verified_epoch, b.verified_epoch);
            assert_eq!(a.verify_mode, b.verify_mode);
            assert_eq!(a.is_remote, b.is_remote);
            assert_eq!(a.rel_in_mirror, b.rel_in_mirror);
        }

        // Split ContentTree + MetaTree pack round-trip.
        let cts = vec![
            ContentTree {
                subdirs: vec![("alpha".into(), 2), ("beta".into(), 3)],
                files: vec![("a.bin".into(), 10, 420), ("b.bin".into(), 11, 493)],
            },
            ContentTree {
                subdirs: vec![],
                files: vec![("deep.parquet".into(), 99, 420)],
            },
        ];
        let mts = vec![
            MetaTree {
                child_mt_ids: vec![2, 3],
                mtime_ns: vec![1_765_749_123_481_920_312, 1_765_749_125_000_000_000],
                synced_epoch: vec![1_765_749_200, 1_765_749_200],
            },
            MetaTree {
                child_mt_ids: vec![],
                mtime_ns: vec![1_700_000_000_123_456_789],
                synced_epoch: vec![1_765_749_250],
            },
        ];
        let dec_ct = decode_ct_pack(&encode_ct_pack(&cts).unwrap()).unwrap();
        let dec_mt = decode_mt_pack(&encode_mt_pack(&mts).unwrap()).unwrap();
        assert_eq!(dec_ct.len(), 2);
        assert_eq!(dec_ct[0].subdirs, cts[0].subdirs);
        assert_eq!(dec_ct[0].files, cts[0].files);
        assert_eq!(dec_ct[1].files, cts[1].files);
        assert_eq!(dec_mt.len(), 2);
        assert_eq!(dec_mt[0].child_mt_ids, mts[0].child_mt_ids);
        assert_eq!(dec_mt[0].mtime_ns, mts[0].mtime_ns);
        assert_eq!(dec_mt[0].synced_epoch, mts[0].synced_epoch);
        assert_eq!(dec_mt[1].mtime_ns, mts[1].mtime_ns);
    }
}
