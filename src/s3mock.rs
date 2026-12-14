use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use uuid::Uuid;

#[derive(Clone, Debug, Default, Serialize)]
pub struct WireSnapshot {
    pub requests: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub get: u64,
    pub put: u64,
    pub head: u64,
    pub post: u64,
    pub delete: u64,
}

#[derive(Default)]
pub struct WireCounters {
    requests: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    get: AtomicU64,
    put: AtomicU64,
    head: AtomicU64,
    post: AtomicU64,
    delete: AtomicU64,
}

impl WireCounters {
    pub fn reset(&self) {
        self.requests.store(0, Ordering::Relaxed);
        self.tx_bytes.store(0, Ordering::Relaxed);
        self.rx_bytes.store(0, Ordering::Relaxed);
        self.get.store(0, Ordering::Relaxed);
        self.put.store(0, Ordering::Relaxed);
        self.head.store(0, Ordering::Relaxed);
        self.post.store(0, Ordering::Relaxed);
        self.delete.store(0, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> WireSnapshot {
        WireSnapshot {
            requests: self.requests.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            get: self.get.load(Ordering::Relaxed),
            put: self.put.load(Ordering::Relaxed),
            head: self.head.load(Ordering::Relaxed),
            post: self.post.load(Ordering::Relaxed),
            delete: self.delete.load(Ordering::Relaxed),
        }
    }

    fn record(&self, method: &str, tx: u64, rx: u64) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(tx, Ordering::Relaxed);
        self.rx_bytes.fetch_add(rx, Ordering::Relaxed);
        match method {
            "GET" => self.get.fetch_add(1, Ordering::Relaxed),
            "PUT" => self.put.fetch_add(1, Ordering::Relaxed),
            "HEAD" => self.head.fetch_add(1, Ordering::Relaxed),
            "POST" => self.post.fetch_add(1, Ordering::Relaxed),
            "DELETE" => self.delete.fetch_add(1, Ordering::Relaxed),
            _ => 0,
        };
    }
}

#[derive(Clone, Debug, Default)]
struct MockObjMeta {
    etag: String,
    storage_class: Option<String>,
    meta_sha256: Option<String>,
}

type MockMetaMap = Arc<StdMutex<HashMap<String, MockObjMeta>>>;

pub struct S3MockServer {
    pub port: u16,
    pub counters: Arc<WireCounters>,
    shutdown: Option<oneshot::Sender<()>>,
}

impl S3MockServer {
    pub async fn start(store_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&store_dir)?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("bind loopback S3 mock server")?;
        let port = listener.local_addr()?.port();
        let counters = Arc::new(WireCounters::default());
        let (tx, mut rx) = oneshot::channel::<()>();

        let store_arc = Arc::new(store_dir);
        let cnt_arc = counters.clone();
        let meta_map: MockMetaMap = Arc::new(StdMutex::new(HashMap::new()));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let _ = stream.set_nodelay(true);
                        let st = store_arc.clone();
                        let cn = cnt_arc.clone();
                        let mm = meta_map.clone();
                        tokio::spawn(async move {
                            let _ = handle_conn(stream, st, cn, mm).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            port,
            counters,
            shutdown: Some(tx),
        })
    }

    pub fn endpoint(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for S3MockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(s) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(s, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(&v.replace('+', " ")));
        } else {
            map.insert(percent_decode(pair), String::new());
        }
    }
    map
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn safe_join(base: &Path, rel: &str) -> Option<PathBuf> {
    let mut out = base.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            std::path::Component::Normal(seg) => out.push(seg),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

fn parse_byte_range(hdr: &str, total: u64) -> Option<(u64, u64)> {
    let spec = hdr.trim().strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (a, b) = first.split_once('-')?;
    if total == 0 {
        return None;
    }
    if a.is_empty() {
        let suffix: u64 = b.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        return Some((start, total - 1));
    }
    let start: u64 = a.parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if b.is_empty() {
        total - 1
    } else {
        b.parse::<u64>().ok()?.min(total - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

/// Pure-Rust RFC 1321 MD5 so S3 `ETag` headers match strict clients like `rclone`.
fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((input.len() + 9).div_ceil(64) * 64);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = f
                .wrapping_add(a)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(tmp.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    hex::encode(out)
}

fn etag_for_bytes(data: &[u8]) -> String {
    format!("\"{}\"", md5_hex(data))
}

fn etag_for_meta(size: u64, mtime_ns: i64) -> String {
    format!("\"{:016x}{:016x}\"", size, mtime_ns as u64)
}

fn collect_keys(dir: &Path, base: &Path, prefix: &str, out: &mut Vec<(String, u64, i64)>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let name = ent.file_name();
        let ns = name.to_string_lossy();
        if ns.starts_with(".s3tmp.") {
            continue;
        }
        let Ok(md) = fs::symlink_metadata(&p) else {
            continue;
        };
        if md.is_dir() {
            collect_keys(&p, base, prefix, out);
        } else if md.is_file() {
            if let Ok(rel) = p.strip_prefix(base) {
                let rel_s = rel.to_string_lossy().replace('\\', "/");
                if rel_s.starts_with(prefix) {
                    let mt = md
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos() as i64)
                        .unwrap_or(0);
                    out.push((rel_s, md.len(), mt));
                }
            }
        }
    }
}

async fn read_body<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
    headers: &HashMap<String, String>,
) -> Result<Vec<u8>> {
    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let is_aws_chunked = headers
        .get("x-amz-content-sha256")
        .map(|v| v.starts_with("STREAMING-"))
        .unwrap_or(false);
    if is_chunked || is_aws_chunked {
        let mut out = Vec::new();
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let size_hex = trimmed.split(';').next().unwrap_or("0").trim();
            let sz = usize::from_str_radix(size_hex, 16)
                .with_context(|| format!("invalid chunk size {size_hex:?}"))?;
            if sz == 0 {
                // Consume trailers until empty line.
                loop {
                    line.clear();
                    let tn = reader.read_line(&mut line).await?;
                    if tn == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                break;
            }
            let old_len = out.len();
            out.resize(old_len + sz, 0);
            reader.read_exact(&mut out[old_len..]).await?;
            // Consume trailing \r\n after chunk payload.
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf).await;
        }
        return Ok(out);
    }

    let cl: usize = headers
        .get("content-length")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    if cl == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; cl];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
async fn write_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, String)],
    content_length: u64,
    body: &[u8],
    send_body: bool,
    keep_alive: bool,
) -> Result<()> {
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str(&format!("Content-Length: {content_length}\r\n"));
    head.push_str(if keep_alive {
        "Connection: keep-alive\r\n\r\n"
    } else {
        "Connection: close\r\n\r\n"
    });
    writer.write_all(head.as_bytes()).await?;
    if send_body && !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await?;
    Ok(())
}

async fn handle_conn(
    stream: TcpStream,
    store_dir: Arc<PathBuf>,
    counters: Arc<WireCounters>,
    meta_map: MockMetaMap,
) -> Result<()> {
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::with_capacity(64 << 10, read_half);
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let req_line = line.trim_end_matches(&['\r', '\n'][..]);
        if req_line.is_empty() {
            continue;
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("/").to_string();
        let _ver = parts.next().unwrap_or("HTTP/1.1");

        let mut headers: HashMap<String, String> = HashMap::new();
        loop {
            line.clear();
            let hn = reader.read_line(&mut line).await?;
            if hn == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        if headers
            .get("expect")
            .map(|v| v.eq_ignore_ascii_case("100-continue"))
            .unwrap_or(false)
        {
            writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
            writer.flush().await?;
        }

        let keep_alive = !headers
            .get("connection")
            .map(|v| v.eq_ignore_ascii_case("close"))
            .unwrap_or(false);

        let body = read_body(&mut reader, &headers).await?;
        let tx_len = body.len() as u64;

        let (raw_path, raw_query) = target.split_once('?').unwrap_or((target.as_str(), ""));
        let query = parse_query(raw_query);
        let trimmed = raw_path.trim_start_matches('/');
        let (bucket_raw, key_raw) = trimmed.split_once('/').unwrap_or((trimmed, ""));
        let bucket = percent_decode(bucket_raw);
        let key = percent_decode(key_raw);

        let (status, reason, resp_headers, content_len, resp_body, send_body) =
            dispatch(&store_dir, &meta_map, &method, &bucket, &key, &query, &headers, body).await;

        let rx_len = if send_body { resp_body.len() as u64 } else { 0 };
        counters.record(&method, tx_len, rx_len);
        write_response(
            &mut writer,
            status,
            reason,
            &resp_headers,
            content_len,
            &resp_body,
            send_body,
            keep_alive,
        )
        .await?;
        if !keep_alive {
            break;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn dispatch(
    store_dir: &Arc<PathBuf>,
    meta_map: &MockMetaMap,
    method: &str,
    bucket: &str,
    key: &str,
    query: &HashMap<String, String>,
    headers: &HashMap<String, String>,
    body: Vec<u8>,
) -> (u16, &'static str, Vec<(&'static str, String)>, u64, Vec<u8>, bool) {
    if bucket.is_empty() {
        let b = b"<ListAllMyBucketsResult/>".to_vec();
        let bl = b.len() as u64;
        return (200, "OK", Vec::new(), bl, b, method != "HEAD");
    }
    let Some(bucket_dir) = safe_join(store_dir, bucket) else {
        return (400, "Bad Request", Vec::new(), 0, Vec::new(), false);
    };

    // Bucket-level operations
    if key.is_empty() {
        match method {
            "PUT" | "HEAD" => {
                let _ = fs::create_dir_all(&bucket_dir);
                return (200, "OK", Vec::new(), 0, Vec::new(), false);
            }
            "POST" if query.contains_key("delete") => {
                let txt = String::from_utf8_lossy(&body);
                let mut rest = txt.as_ref();
                let mut deleted_xml = String::new();
                while let Some(s) = rest.find("<Key>") {
                    let after = &rest[s + 5..];
                    if let Some(e) = after.find("</Key>") {
                        let k = &after[..e];
                        if let Some(p) = safe_join(&bucket_dir, k) {
                            let _ = fs::remove_file(p);
                        }
                        if let Ok(mut g) = meta_map.lock() {
                            g.remove(&format!("{bucket}/{k}"));
                        }
                        deleted_xml.push_str(&format!(
                            "<Deleted><Key>{}</Key></Deleted>",
                            xml_escape(k)
                        ));
                        rest = &after[e + 6..];
                    } else {
                        break;
                    }
                }
                let b = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{deleted_xml}</DeleteResult>"
                )
                .into_bytes();
                let bl = b.len() as u64;
                return (
                    200,
                    "OK",
                    vec![("Content-Type", "application/xml".into())],
                    bl,
                    b,
                    true,
                );
            }
            "GET" => {
                let _ = fs::create_dir_all(&bucket_dir);
                let prefix = query.get("prefix").cloned().unwrap_or_default();
                let start_after = query
                    .get("continuation-token")
                    .or_else(|| query.get("start-after"))
                    .or_else(|| query.get("marker"))
                    .cloned()
                    .unwrap_or_default();
                let max_keys: usize = query
                    .get("max-keys")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1000)
                    .clamp(1, 10_000);
                let is_v2 = query.get("list-type").map(|v| v == "2").unwrap_or(false);
                let bdir_c = bucket_dir.clone();
                let pfx_c = prefix.clone();
                let mut items = tokio::task::spawn_blocking(move || {
                    let mut v = Vec::new();
                    collect_keys(&bdir_c, &bdir_c, &pfx_c, &mut v);
                    v.sort_by(|a, b| a.0.cmp(&b.0));
                    v
                })
                .await
                .unwrap_or_default();

                if !start_after.is_empty() {
                    items.retain(|(k, _, _)| k.as_str() > start_after.as_str());
                }
                let truncated = items.len() > max_keys;
                let page: Vec<(String, u64, i64)> = items.into_iter().take(max_keys).collect();
                let next_tok = page.last().map(|(k, _, _)| k.clone()).unwrap_or_default();

                let mut xml = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{}</Name><Prefix>{}</Prefix><MaxKeys>{}</MaxKeys><IsTruncated>{}</IsTruncated>",
                    xml_escape(bucket),
                    xml_escape(&prefix),
                    max_keys,
                    if truncated { "true" } else { "false" }
                );
                if is_v2 {
                    xml.push_str(&format!("<KeyCount>{}</KeyCount>", page.len()));
                    if truncated {
                        xml.push_str(&format!(
                            "<NextContinuationToken>{}</NextContinuationToken>",
                            xml_escape(&next_tok)
                        ));
                    }
                } else if truncated {
                    xml.push_str(&format!("<NextMarker>{}</NextMarker>", xml_escape(&next_tok)));
                }
                for (k, sz, mt) in page {
                    let cache_k = format!("{bucket}/{k}");
                    let (et, sc) = meta_map
                        .lock()
                        .ok()
                        .and_then(|g| {
                            g.get(&cache_k).map(|m| {
                                (
                                    m.etag.clone(),
                                    m.storage_class.clone().unwrap_or_else(|| "STANDARD".into()),
                                )
                            })
                        })
                        .unwrap_or_else(|| (etag_for_meta(sz, mt), "STANDARD".into()));
                    xml.push_str(&format!(
                        "<Contents><Key>{}</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>{}</StorageClass></Contents>",
                        xml_escape(&k),
                        xml_escape(&et),
                        sz,
                        xml_escape(&sc)
                    ));
                }
                xml.push_str("</ListBucketResult>");
                let b = xml.into_bytes();
                let bl = b.len() as u64;
                return (
                    200,
                    "OK",
                    vec![("Content-Type", "application/xml".into())],
                    bl,
                    b,
                    true,
                );
            }
            _ => return (405, "Method Not Allowed", Vec::new(), 0, Vec::new(), false),
        }
    }

    // Object-level operations
    let Some(obj_path) = safe_join(&bucket_dir, key) else {
        return (400, "Bad Request", Vec::new(), 0, Vec::new(), false);
    };

    match method {
        "POST" if query.contains_key("uploads") => {
            let uid = Uuid::new_v4().simple().to_string();
            let udir = store_dir.join(".uploads").join(&uid);
            let _ = fs::create_dir_all(&udir);
            if let Ok(mut g) = meta_map.lock() {
                g.insert(
                    format!("__upload__/{uid}"),
                    MockObjMeta {
                        etag: String::new(),
                        storage_class: headers.get("x-amz-storage-class").cloned(),
                        meta_sha256: headers.get("x-amz-meta-sha256").cloned(),
                    },
                );
            }
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId></InitiateMultipartUploadResult>",
                xml_escape(bucket),
                xml_escape(key),
                uid
            );
            let b = xml.into_bytes();
            let bl = b.len() as u64;
            (
                200,
                "OK",
                vec![("Content-Type", "application/xml".into())],
                bl,
                b,
                true,
            )
        }
        "PUT" if query.contains_key("uploadId") && query.contains_key("partNumber") => {
            let uid = query.get("uploadId").cloned().unwrap_or_default();
            let pnum: u32 = query
                .get("partNumber")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let udir = store_dir.join(".uploads").join(&uid);
            let et = etag_for_bytes(&body);
            let part_path = udir.join(format!("{pnum:06}.part"));
            let ok = tokio::task::spawn_blocking(move || -> Result<()> {
                fs::create_dir_all(&udir)?;
                fs::write(&part_path, &body)?;
                Ok(())
            })
            .await;
            if matches!(ok, Ok(Ok(()))) {
                (200, "OK", vec![("ETag", et)], 0, Vec::new(), false)
            } else {
                (500, "Internal Server Error", Vec::new(), 0, Vec::new(), false)
            }
        }
        "POST" if query.contains_key("uploadId") => {
            let uid = query.get("uploadId").cloned().unwrap_or_default();
            let udir = store_dir.join(".uploads").join(&uid);
            let if_none_match = headers
                .get("if-none-match")
                .map(|v| v.trim() == "*")
                .unwrap_or(false);
            let op = obj_path.clone();
            let res = tokio::task::spawn_blocking(move || -> std::result::Result<String, std::io::Error> {
                if let Some(parent) = op.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut parts: Vec<PathBuf> = fs::read_dir(&udir)?
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("part"))
                    .collect();
                parts.sort();
                let tmp = op.with_file_name(format!(".s3tmp.{}", Uuid::new_v4().simple()));
                let mut out = File::create(&tmp)?;
                let mut hasher = blake3::Hasher::new();
                for pp in &parts {
                    let data = fs::read(pp)?;
                    hasher.update(&data);
                    out.write_all(&data)?;
                }
                out.flush()?;
                if if_none_match {
                    match fs::hard_link(&tmp, &op) {
                        Ok(()) => {
                            let _ = fs::remove_file(&tmp);
                        }
                        Err(e) => {
                            let _ = fs::remove_file(&tmp);
                            return Err(e);
                        }
                    }
                } else {
                    fs::rename(&tmp, &op)?;
                }
                let _ = fs::remove_dir_all(&udir);
                Ok(format!("\"{}-{}\"", &hasher.finalize().to_hex()[..32], parts.len()))
            })
            .await;
            match res {
                Ok(Ok(et)) => {
                    if let Ok(mut g) = meta_map.lock() {
                        let up_meta = g.remove(&format!("__upload__/{uid}")).unwrap_or_default();
                        g.insert(
                            format!("{bucket}/{key}"),
                            MockObjMeta {
                                etag: et.clone(),
                                storage_class: up_meta.storage_class,
                                meta_sha256: up_meta.meta_sha256,
                            },
                        );
                    }
                    let xml = format!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CompleteMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>{}</Bucket><Key>{}</Key><ETag>{}</ETag></CompleteMultipartUploadResult>",
                        xml_escape(bucket),
                        xml_escape(key),
                        xml_escape(&et)
                    );
                    let b = xml.into_bytes();
                    let bl = b.len() as u64;
                    (
                        200,
                        "OK",
                        vec![("Content-Type", "application/xml".into()), ("ETag", et)],
                        bl,
                        b,
                        true,
                    )
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let b = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>PreconditionFailed</Code><Message>At least one of the pre-conditions you specified did not hold</Message></Error>".to_vec();
                    let bl = b.len() as u64;
                    (
                        412,
                        "Precondition Failed",
                        vec![("Content-Type", "application/xml".into())],
                        bl,
                        b,
                        true,
                    )
                }
                _ => (500, "Internal Server Error", Vec::new(), 0, Vec::new(), false),
            }
        }
        "PUT" if key.ends_with('/') => {
            let op = obj_path.clone();
            let res = tokio::task::spawn_blocking(move || fs::create_dir_all(&op)).await;
            if matches!(res, Ok(Ok(()))) {
                (
                    200,
                    "OK",
                    vec![("ETag", "\"d41d8cd98f00b204e9800998ecf8427e\"".into())],
                    0,
                    Vec::new(),
                    false,
                )
            } else {
                (500, "Internal Server Error", Vec::new(), 0, Vec::new(), false)
            }
        }
        "PUT" => {
            let et = etag_for_bytes(&body);
            let mut rh = vec![("ETag", et.clone())];
            if let Some(cs) = headers.get("x-amz-checksum-sha256") {
                rh.push(("x-amz-checksum-sha256", cs.clone()));
            }
            let if_none_match = headers
                .get("if-none-match")
                .map(|v| v.trim() == "*")
                .unwrap_or(false);
            let op = obj_path.clone();
            let res = tokio::task::spawn_blocking(move || -> std::result::Result<(), std::io::Error> {
                if let Some(parent) = op.parent() {
                    fs::create_dir_all(parent)?;
                }
                let tmp = op.with_file_name(format!(".s3tmp.{}", Uuid::new_v4().simple()));
                fs::write(&tmp, &body)?;
                if if_none_match {
                    match fs::hard_link(&tmp, &op) {
                        Ok(()) => {
                            let _ = fs::remove_file(&tmp);
                        }
                        Err(e) => {
                            let _ = fs::remove_file(&tmp);
                            return Err(e);
                        }
                    }
                } else {
                    fs::rename(&tmp, &op)?;
                }
                Ok(())
            })
            .await;
            match res {
                Ok(Ok(())) => {
                    if let Ok(mut g) = meta_map.lock() {
                        g.insert(
                            format!("{bucket}/{key}"),
                            MockObjMeta {
                                etag: et,
                                storage_class: headers.get("x-amz-storage-class").cloned(),
                                meta_sha256: headers.get("x-amz-meta-sha256").cloned(),
                            },
                        );
                    }
                    (200, "OK", rh, 0, Vec::new(), false)
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let b = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>PreconditionFailed</Code><Message>At least one of the pre-conditions you specified did not hold</Message></Error>".to_vec();
                    let bl = b.len() as u64;
                    (
                        412,
                        "Precondition Failed",
                        vec![("Content-Type", "application/xml".into())],
                        bl,
                        b,
                        true,
                    )
                }
                _ => (500, "Internal Server Error", Vec::new(), 0, Vec::new(), false),
            }
        }
        "HEAD" => match fs::symlink_metadata(&obj_path) {
            Ok(md) if md.is_dir() && key.ends_with('/') => {
                let rh = vec![
                    ("ETag", "\"d41d8cd98f00b204e9800998ecf8427e\"".into()),
                    ("Last-Modified", "Thu, 01 Jan 2026 00:00:00 GMT".into()),
                    ("Content-Type", "application/x-directory".into()),
                ];
                (200, "OK", rh, 0, Vec::new(), false)
            }
            Ok(md) if md.is_file() => {
                let sz = md.len();
                let mt = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as i64)
                    .unwrap_or(0);
                let cached = meta_map
                    .lock()
                    .ok()
                    .and_then(|g| g.get(&format!("{bucket}/{key}")).cloned());
                let et = cached
                    .as_ref()
                    .map(|m| m.etag.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| etag_for_meta(sz, mt));
                let mut rh = vec![
                    ("ETag", et),
                    ("Accept-Ranges", "bytes".into()),
                    ("Last-Modified", "Thu, 01 Jan 2026 00:00:00 GMT".into()),
                    ("Content-Type", "application/octet-stream".into()),
                ];
                if let Some(sc) = cached.as_ref().and_then(|m| m.storage_class.clone()) {
                    rh.push(("x-amz-storage-class", sc));
                }
                if let Some(sha) = cached.as_ref().and_then(|m| m.meta_sha256.clone()) {
                    rh.push(("x-amz-meta-sha256", sha));
                }
                (200, "OK", rh, sz, Vec::new(), false)
            }
            _ => (
                404,
                "Not Found",
                vec![("Content-Type", "application/xml".into())],
                0,
                Vec::new(),
                false,
            ),
        },
        "GET" => {
            let range_hdr = headers.get("range").cloned();
            let op = obj_path.clone();
            type GetObjectResult = Option<(u64, i64, Option<(u64, u64)>, Vec<u8>)>;
            let res = tokio::task::spawn_blocking(move || -> Result<GetObjectResult> {
                let Ok(md) = fs::symlink_metadata(&op) else {
                    return Ok(None);
                };
                if !md.is_file() {
                    return Ok(None);
                }
                let total = md.len();
                let mt = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as i64)
                    .unwrap_or(0);
                if let Some(ref rh) = range_hdr {
                    if let Some((start, end)) = parse_byte_range(rh, total) {
                        let len = (end - start + 1) as usize;
                        let f = File::open(&op)?;
                        let mut buf = vec![0u8; len];
                        f.read_exact_at(&mut buf, start)?;
                        return Ok(Some((total, mt, Some((start, end)), buf)));
                    }
                }
                let data = fs::read(&op)?;
                Ok(Some((total, mt, None, data)))
            })
            .await;
            match res {
                Ok(Ok(Some((total, mt, Some((start, end)), data)))) => {
                    let dl = data.len() as u64;
                    let cached = meta_map
                        .lock()
                        .ok()
                        .and_then(|g| g.get(&format!("{bucket}/{key}")).cloned());
                    let et = cached
                        .as_ref()
                        .map(|m| m.etag.clone())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| etag_for_meta(total, mt));
                    let mut rh = vec![
                        ("ETag", et),
                        ("Accept-Ranges", "bytes".into()),
                        ("Content-Range", format!("bytes {start}-{end}/{total}")),
                        ("Last-Modified", "Thu, 01 Jan 2026 00:00:00 GMT".into()),
                        ("Content-Type", "application/octet-stream".into()),
                    ];
                    if let Some(sc) = cached.as_ref().and_then(|m| m.storage_class.clone()) {
                        rh.push(("x-amz-storage-class", sc));
                    }
                    (206, "Partial Content", rh, dl, data, true)
                }
                Ok(Ok(Some((total, mt, None, data)))) => {
                    let dl = data.len() as u64;
                    let cached = meta_map
                        .lock()
                        .ok()
                        .and_then(|g| g.get(&format!("{bucket}/{key}")).cloned());
                    let et = cached
                        .as_ref()
                        .map(|m| m.etag.clone())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| etag_for_meta(total, mt));
                    let mut rh = vec![
                        ("ETag", et),
                        ("Accept-Ranges", "bytes".into()),
                        ("Last-Modified", "Thu, 01 Jan 2026 00:00:00 GMT".into()),
                        ("Content-Type", "application/octet-stream".into()),
                    ];
                    if let Some(sc) = cached.as_ref().and_then(|m| m.storage_class.clone()) {
                        rh.push(("x-amz-storage-class", sc));
                    }
                    if let Some(sha) = cached.as_ref().and_then(|m| m.meta_sha256.clone()) {
                        rh.push(("x-amz-meta-sha256", sha));
                    }
                    (200, "OK", rh, dl, data, true)
                }
                _ => {
                    let b = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>NoSuchKey</Code></Error>".to_vec();
                    let bl = b.len() as u64;
                    (
                        404,
                        "Not Found",
                        vec![("Content-Type", "application/xml".into())],
                        bl,
                        b,
                        true,
                    )
                }
            }
        }
        "DELETE" => {
            if let Some(uid) = query.get("uploadId") {
                let _ = fs::remove_dir_all(store_dir.join(".uploads").join(uid));
                if let Ok(mut g) = meta_map.lock() {
                    g.remove(&format!("__upload__/{uid}"));
                }
            } else {
                let _ = fs::remove_file(&obj_path);
                if let Ok(mut g) = meta_map.lock() {
                    g.remove(&format!("{bucket}/{key}"));
                }
            }
            (204, "No Content", Vec::new(), 0, Vec::new(), false)
        }
        _ => (405, "Method Not Allowed", Vec::new(), 0, Vec::new(), false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use object_store::aws::AmazonS3Builder;
    use object_store::path::Path as ObjPath;
    use object_store::{ClientOptions, ObjectStoreExt, PutPayload};
    use tempfile::TempDir;

    #[test]
    fn md5_matches_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[tokio::test]
    async fn s3mock_put_head_range_multipart_list_delete() {
        let dir = TempDir::new().unwrap();
        let srv = S3MockServer::start(dir.path().to_path_buf()).await.unwrap();
        let store = AmazonS3Builder::new()
            .with_bucket_name("bench")
            .with_region("us-east-1")
            .with_endpoint(srv.endpoint())
            .with_access_key_id("test")
            .with_secret_access_key("testsecret")
            .with_virtual_hosted_style_request(false)
            .with_client_options(ClientOptions::new().with_allow_http(true))
            .build()
            .unwrap();

        let p = ObjPath::from("dir/hello.bin");
        let payload = bytes::Bytes::from(vec![0x5Au8; 16_384]);
        srv.counters.reset();
        store.put(&p, PutPayload::from_bytes(payload.clone())).await.unwrap();
        let snap_put = srv.counters.snapshot();
        assert_eq!(snap_put.put, 1);
        assert_eq!(snap_put.tx_bytes, 16_384);

        let meta = store.head(&p).await.unwrap();
        assert_eq!(meta.size, 16_384);

        srv.counters.reset();
        let slice = store.get_range(&p, 100..228).await.unwrap();
        assert_eq!(slice.len(), 128);
        assert!(slice.iter().all(|&b| b == 0x5A));
        let snap_rng = srv.counters.snapshot();
        assert_eq!(snap_rng.get, 1);
        assert_eq!(snap_rng.rx_bytes, 128);

        // Multipart upload
        let mp = ObjPath::from("dir/big.bin");
        let mut up = store.put_multipart(&mp).await.unwrap();
        up.put_part(PutPayload::from_bytes(bytes::Bytes::from(vec![1u8; 4096]))).await.unwrap();
        up.put_part(PutPayload::from_bytes(bytes::Bytes::from(vec![2u8; 4096]))).await.unwrap();
        up.complete().await.unwrap();
        let mp_meta = store.head(&mp).await.unwrap();
        assert_eq!(mp_meta.size, 8192);

        store.delete(&p).await.unwrap();
        assert!(store.head(&p).await.is_err());
        srv.stop();
    }
}
