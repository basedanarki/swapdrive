use crate::apfs::open_nofollow_readonly;
use crate::auth::{resolve_credentials, S3Credentials};
use crate::config::{BackendKind, SwapConfig, TransferEngine, VerifyAfterPut};
use crate::error::SwapError;
use anyhow::{Context, Result};
use bytes::Bytes;
use futures::stream::FuturesUnordered;
use futures::TryStreamExt;
use object_store::aws::{AmazonS3, AmazonS3Builder, Checksum};
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjPath;
use object_store::signer::Signer;
use object_store::{
    Attribute, Attributes, ClientOptions, ObjectStore, ObjectStoreExt, PutMultipartOptions,
    PutOptions, PutPayload, RetryConfig,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore};

#[derive(Clone, Debug, Serialize)]
pub struct ListedObject {
    pub key: String,
    pub size: u64,
    pub e_tag: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PutReceipt {
    pub key: String,
    pub bytes: u64,
    pub verified_mode: String,
    pub e_tag: Option<String>,
}

/// Optional async token-bucket rate limiter shared across concurrent uploads/downloads.
struct RateLimiter {
    bytes_per_sec: f64,
    state: Mutex<(f64, Instant)>,
}

impl RateLimiter {
    fn new(bps: u64) -> Option<Arc<Self>> {
        if bps == 0 {
            return None;
        }
        Some(Arc::new(Self {
            bytes_per_sec: bps as f64,
            state: Mutex::new((bps as f64, Instant::now())),
        }))
    }

    async fn acquire(&self, n: usize) {
        let need = n as f64;
        loop {
            let wait = {
                let mut g = self.state.lock().await;
                let now = Instant::now();
                let dt = now.duration_since(g.1).as_secs_f64();
                g.1 = now;
                g.0 = (g.0 + dt * self.bytes_per_sec).min(self.bytes_per_sec * 2.0);
                if g.0 >= need {
                    g.0 -= need;
                    None
                } else {
                    let deficit = need - g.0;
                    g.0 = 0.0;
                    Some(Duration::from_secs_f64((deficit / self.bytes_per_sec).min(5.0)))
                }
            };
            match wait {
                None => return,
                Some(d) => tokio::time::sleep(d).await,
            }
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum BackendImpl {
    ObjectStore(Arc<dyn ObjectStore>),
    Rclone {
        bin: String,
        bucket: String,
        creds: S3Credentials,
        chunk_bytes: u64,
        upload_concurrency: usize,
        checkers: usize,
        no_traverse: bool,
    },
}

#[derive(Clone)]
pub struct RemoteClient {
    inner: Arc<BackendImpl>,
    multipart_store: Option<Arc<dyn ObjectStore>>,
    cfg: Arc<SwapConfig>,
    limiter: Option<Arc<RateLimiter>>,
}

impl RemoteClient {
    pub fn connect_ro(root: &Path, cfg: &SwapConfig) -> Result<Self> {
        Self::connect(root, cfg, false)
    }

    pub fn connect_rw(root: &Path, cfg: &SwapConfig) -> Result<Self> {
        Self::connect(root, cfg, true)
    }

    fn connect(root: &Path, cfg: &SwapConfig, write: bool) -> Result<Self> {
        let limiter = RateLimiter::new(cfg.transfer.bandwidth_limit_bps.as_u64());
        if cfg.backend.kind == BackendKind::Local {
            let raw = cfg
                .backend
                .local_path
                .as_deref()
                .ok_or_else(|| SwapError::refused("backend.local_path is missing"))?;
            let dir: PathBuf = cfg.resolve_under_root(root, raw);
            fs::create_dir_all(&dir)
                .with_context(|| format!("failed creating local remote dir {}", dir.display()))?;
            let store = LocalFileSystem::new_with_prefix(&dir)
                .with_context(|| format!("LocalFileSystem init failed for {}", dir.display()))?;
            return Ok(Self {
                inner: Arc::new(BackendImpl::ObjectStore(Arc::new(store))),
                multipart_store: None,
                cfg: Arc::new(cfg.clone()),
                limiter,
            });
        }

        let spec = if write { &cfg.auth.rw } else { &cfg.auth.ro };
        let creds = resolve_credentials(spec, cfg.backend.endpoint.as_deref())?;
        let bucket = creds
            .bucket_override
            .clone()
            .unwrap_or_else(|| cfg.backend.bucket.clone());

        if cfg.transfer.engine == TransferEngine::Rclone {
            return Ok(Self {
                inner: Arc::new(BackendImpl::Rclone {
                    bin: cfg.transfer.rclone_bin.clone(),
                    bucket,
                    creds,
                    chunk_bytes: cfg.transfer.multipart_chunk_bytes.as_u64(),
                    upload_concurrency: cfg.transfer.multipart_part_concurrency.max(1),
                    checkers: cfg.transfer.rclone_checkers.max(1),
                    no_traverse: cfg.transfer.no_traverse,
                }),
                multipart_store: None,
                cfg: Arc::new(cfg.clone()),
                limiter,
            });
        }

        let region = creds
            .region_override
            .clone()
            .unwrap_or_else(|| cfg.backend.region.clone());

        let allow_http = crate::auth::is_loopback_http_endpoint(&creds.endpoint);
        let floor_bps = cfg.transfer.min_bytes_per_sec.max(10_000);
        let max_req_bytes = cfg
            .transfer
            .multipart_chunk_bytes
            .as_u64()
            .max(cfg.transfer.multipart_threshold_bytes.as_u64());
        let req_timeout_secs = cfg
            .transfer
            .request_timeout_base_secs
            .saturating_add(max_req_bytes / floor_bps)
            .clamp(60, 7_200);
        let mut client_opts = ClientOptions::new()
            .with_allow_http(allow_http)
            .with_connect_timeout(Duration::from_secs(cfg.transfer.connect_timeout_secs))
            .with_timeout(Duration::from_secs(req_timeout_secs))
            .with_pool_max_idle_per_host(cfg.transfer.pool_max_idle_per_host);
        if cfg.transfer.http2_only {
            client_opts = client_opts.with_http2_only();
        }

        let retry = RetryConfig {
            max_retries: cfg.transfer.max_retries,
            backoff: object_store::BackoffConfig {
                init_backoff: Duration::from_millis(cfg.transfer.retry_backoff_ms.max(50)),
                max_backoff: Duration::from_secs(15),
                base: 2.0,
            },
            retry_timeout: Duration::from_secs(req_timeout_secs.saturating_mul(2).clamp(120, 14_400)),
        };

        let make_builder = |with_checksum: bool| {
            let mut b = AmazonS3Builder::new()
                .with_bucket_name(&bucket)
                .with_region(&region)
                .with_endpoint(&creds.endpoint)
                .with_access_key_id(creds.access_key_id.expose())
                .with_secret_access_key(creds.secret_access_key.expose())
                .with_virtual_hosted_style_request(cfg.backend.virtual_hosted_style)
                .with_unsigned_payload(false)
                .with_client_options(client_opts.clone())
                .with_retry(retry.clone());
            if with_checksum {
                b = b.with_checksum_algorithm(Checksum::SHA256);
            }
            b
        };
        let want_checksum = cfg.transfer.verify_after_put == VerifyAfterPut::Checksum;
        let store = make_builder(want_checksum)
            .build()
            .map_err(|e| SwapError::remote(format!("S3/R2 client init failed: {e}")))?;

        // Cloudflare R2 supports `x-amz-checksum-sha256` on single-shot PutObject,
        // but returns `501 Not Implemented` on multipart UploadPart. Use a sibling client
        // without the trailer/header checksum algorithm for R2 multipart uploads; every part
        // still carries full SigV4 `x-amz-content-sha256` body signing (`unsigned_payload=false`).
        let multipart_store: Option<Arc<dyn ObjectStore>> =
            if want_checksum && cfg.backend.kind == BackendKind::R2 {
                let mp = make_builder(false)
                    .build()
                    .map_err(|e| SwapError::remote(format!("R2 multipart client init failed: {e}")))?;
                Some(Arc::new(mp))
            } else {
                None
            };

        Ok(Self {
            inner: Arc::new(BackendImpl::ObjectStore(Arc::new(store))),
            multipart_store,
            cfg: Arc::new(cfg.clone()),
            limiter,
        })
    }

    fn deadline_for(&self, nbytes: u64) -> Duration {
        let base = self.cfg.transfer.request_timeout_base_secs.max(30);
        let floor = self.cfg.transfer.min_bytes_per_sec.max(10_000);
        let extra = nbytes / floor;
        Duration::from_secs(base.saturating_add(extra).min(86_400))
    }

    pub async fn head(&self, key: &str) -> Result<Option<ListedObject>> {
        match self.inner.as_ref() {
            BackendImpl::ObjectStore(store) => {
                let path = ObjPath::from(key);
                match store.head(&path).await {
                    Ok(meta) => Ok(Some(ListedObject {
                        key: key.to_string(),
                        size: meta.size,
                        e_tag: meta.e_tag,
                    })),
                    Err(object_store::Error::NotFound { .. }) => Ok(None),
                    Err(e) => Err(SwapError::remote(format!("head {key}: {e}"))),
                }
            }
            BackendImpl::Rclone {
                bin, bucket, creds, ..
            } => {
                let remote_target = format!("swapr2:{bucket}/{key}");
                let out = run_rclone(bin, creds, &["lsjson", "--stat", &remote_target], Duration::from_secs(60)).await?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if stderr.contains("not found") || stderr.contains("doesn't exist") {
                        return Ok(None);
                    }
                    return Err(SwapError::remote(format!("rclone lsjson {key}: {}", stderr.trim())));
                }
                let v: serde_json::Value = serde_json::from_slice(&out.stdout)?;
                let sz = v.get("Size").and_then(|x| x.as_u64()).unwrap_or(0);
                Ok(Some(ListedObject {
                    key: key.to_string(),
                    size: sz,
                    e_tag: v.get("Hashes").and_then(|h| h.get("md5")).and_then(|x| x.as_str()).map(String::from),
                }))
            }
        }
    }

    pub async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListedObject>> {
        match self.inner.as_ref() {
            BackendImpl::ObjectStore(store) => {
                let pfx = if prefix.is_empty() {
                    None
                } else {
                    Some(ObjPath::from(prefix))
                };
                let mut stream = store.list(pfx.as_ref());
                let mut out = Vec::new();
                while let Some(meta) = stream
                    .try_next()
                    .await
                    .map_err(|e| SwapError::remote(format!("list {prefix}: {e}")))?
                {
                    out.push(ListedObject {
                        key: meta.location.to_string(),
                        size: meta.size,
                        e_tag: meta.e_tag,
                    });
                }
                out.sort_by(|a, b| a.key.cmp(&b.key));
                Ok(out)
            }
            BackendImpl::Rclone {
                bin, bucket, creds, ..
            } => {
                let target = if prefix.is_empty() {
                    format!("swapr2:{bucket}")
                } else {
                    format!("swapr2:{bucket}/{}", prefix.trim_end_matches('/'))
                };
                let out = run_rclone(
                    bin,
                    creds,
                    &["lsjson", "-R", "--files-only", "--no-mimetype", "--no-modtime", &target],
                    Duration::from_secs(300),
                )
                .await?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if stderr.contains("directory not found") {
                        return Ok(Vec::new());
                    }
                    return Err(SwapError::remote(format!("rclone list {prefix}: {}", stderr.trim())));
                }
                let arr: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout)?;
                let base = prefix.trim_end_matches('/');
                let mut out_vec = Vec::with_capacity(arr.len());
                for item in arr {
                    let rel = item.get("Path").and_then(|x| x.as_str()).unwrap_or("");
                    let full = if base.is_empty() {
                        rel.to_string()
                    } else {
                        format!("{base}/{rel}")
                    };
                    let size = item.get("Size").and_then(|x| x.as_u64()).unwrap_or(0);
                    out_vec.push(ListedObject {
                        key: full,
                        size,
                        e_tag: None,
                    });
                }
                out_vec.sort_by(|a, b| a.key.cmp(&b.key));
                Ok(out_vec)
            }
        }
    }

    /// Upload a local file with streaming multipart concurrency when above `multipart_threshold_bytes`,
    /// then verify according to `cfg.transfer.verify_after_put`.
    pub async fn put_file(
        &self,
        local_path: &Path,
        key: &str,
        expected_sha256: &str,
        expected_bytes: u64,
        content_type: &str,
    ) -> Result<PutReceipt> {
        let deadline = self.deadline_for(expected_bytes);
        let fut = self.put_file_inner(local_path, key, expected_sha256, expected_bytes, content_type);
        tokio::time::timeout(deadline, fut)
            .await
            .map_err(|_| SwapError::remote(format!("put {key}: timed out after {}s", deadline.as_secs())))?
    }

    async fn put_file_inner(
        &self,
        local_path: &Path,
        key: &str,
        expected_sha256: &str,
        expected_bytes: u64,
        content_type: &str,
    ) -> Result<PutReceipt> {
        let mut used_sigv4_multipart = false;
        let e_tag = match self.inner.as_ref() {
            BackendImpl::ObjectStore(store) => {
                let obj_path = ObjPath::from(key);
                let mut attrs = Attributes::new();
                if self.cfg.backend.kind != BackendKind::Local {
                    attrs.insert(Attribute::ContentType, content_type.to_string().into());
                    attrs.insert(
                        Attribute::Metadata("sha256".into()),
                        expected_sha256.to_string().into(),
                    );
                }

                let thresh = self.cfg.transfer.multipart_threshold_bytes.as_u64();
                if expected_bytes < thresh || expected_bytes == 0 {
                    let p = local_path.to_path_buf();
                    let data = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                        let mut f = open_nofollow_readonly(&p)?;
                        let mut buf = Vec::with_capacity(expected_bytes as usize);
                        f.read_to_end(&mut buf)?;
                        Ok(buf)
                    })
                    .await??;
                    if data.len() as u64 != expected_bytes {
                        return Err(SwapError::remote(format!(
                            "put {key}: file size changed before upload ({} != {expected_bytes})",
                            data.len()
                        )));
                    }
                    if let Some(ref lim) = self.limiter {
                        lim.acquire(data.len()).await;
                    }
                    let opts = PutOptions {
                        attributes: attrs,
                        ..PutOptions::default()
                    };
                    let res = store
                        .put_opts(&obj_path, PutPayload::from_bytes(Bytes::from(data)), opts)
                        .await
                        .map_err(|e| SwapError::remote(format!("put {key}: {e}")))?;
                    res.e_tag
                } else {
                    let min_chunk = if self.cfg.backend.kind == BackendKind::Local {
                        64 << 10
                    } else {
                        5 << 20
                    };
                    let chunk = self
                        .cfg
                        .transfer
                        .multipart_chunk_bytes
                        .as_u64()
                        .max(min_chunk);
                    let part_conc = self.cfg.transfer.multipart_part_concurrency.clamp(1, 32);
                    let mp_opts = PutMultipartOptions {
                        attributes: attrs,
                        ..PutMultipartOptions::default()
                    };
                    let mp_store = match &self.multipart_store {
                        Some(s) => {
                            used_sigv4_multipart = true;
                            s
                        }
                        None => store,
                    };
                    let mut upload = mp_store
                        .put_multipart_opts(&obj_path, mp_opts)
                        .await
                        .map_err(|e| SwapError::remote(format!("put_multipart init {key}: {e}")))?;

                    let src_file = Arc::new(open_nofollow_readonly(local_path)?);
                    let st_before = src_file.metadata()?;
                    let spawn_read = |sf: Arc<File>, off: u64, len: usize| {
                        tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                            let mut b = vec![0u8; len];
                            sf.read_exact_at(&mut b, off)?;
                            Ok(b)
                        })
                    };
                    let mut offset = 0u64;
                    let mut next_read = if expected_bytes > 0 {
                        let first_len = expected_bytes.min(chunk) as usize;
                        offset = first_len as u64;
                        Some(spawn_read(src_file.clone(), 0, first_len))
                    } else {
                        None
                    };
                    let mut in_flight: FuturesUnordered<
                        tokio::task::JoinHandle<std::result::Result<(), object_store::Error>>,
                    > = FuturesUnordered::new();
                    let mut upload_err: Option<anyhow::Error> = None;

                    while let Some(read_handle) = next_read.take() {
                        if offset < expected_bytes {
                            let len = (expected_bytes - offset).min(chunk) as usize;
                            let off = offset;
                            offset += len as u64;
                            next_read = Some(spawn_read(src_file.clone(), off, len));
                        }
                        while in_flight.len() >= part_conc {
                            match in_flight.try_next().await {
                                Ok(Some(Ok(()))) => {}
                                Ok(Some(Err(e))) => {
                                    upload_err = Some(SwapError::remote(format!("put_part {key}: {e}")));
                                    break;
                                }
                                Ok(None) => break,
                                Err(je) => {
                                    upload_err = Some(SwapError::remote(format!("put_part join {key}: {je}")));
                                    break;
                                }
                            }
                        }
                        if upload_err.is_some() {
                            break;
                        }
                        let buf = match read_handle.await {
                            Ok(Ok(b)) => b,
                            Ok(Err(e)) => {
                                upload_err = Some(e);
                                break;
                            }
                            Err(je) => {
                                upload_err = Some(SwapError::remote(format!("read_part join {key}: {je}")));
                                break;
                            }
                        };
                        if let Some(ref lim) = self.limiter {
                            lim.acquire(buf.len()).await;
                        }
                        // Spawn each part onto Tokio's multi-thread pool so SigV4 SHA-256
                        // payload signing runs concurrently across cores.
                        let fut = upload.put_part(PutPayload::from_bytes(Bytes::from(buf)));
                        in_flight.push(tokio::spawn(fut));
                    }

                    if upload_err.is_none() {
                        while let Some(res) = in_flight.try_next().await.transpose() {
                            match res {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => {
                                    upload_err = Some(SwapError::remote(format!("put_part {key}: {e}")));
                                    break;
                                }
                                Err(je) => {
                                    upload_err = Some(SwapError::remote(format!("put_part join {key}: {je}")));
                                    break;
                                }
                            }
                        }
                    }

                    if upload_err.is_none() {
                        let st_after = src_file.metadata()?;
                        if crate::apfs::stat_identity(&st_after)
                            != crate::apfs::stat_identity(&st_before)
                        {
                            upload_err = Some(SwapError::remote(format!(
                                "put {key}: local file mutated during multipart upload"
                            )));
                        }
                    }

                    if let Some(err) = upload_err {
                        let _ = upload.abort().await;
                        return Err(err);
                    }

                    let res = upload
                        .complete()
                        .await
                        .map_err(|e| SwapError::remote(format!("put_multipart complete {key}: {e}")))?;
                    res.e_tag
                }
            }
            BackendImpl::Rclone {
                bin,
                bucket,
                creds,
                chunk_bytes,
                upload_concurrency,
                checkers,
                no_traverse,
            } => {
                let dest = format!("swapr2:{bucket}/{key}");
                let chunk_mb = format!("{}M", (chunk_bytes / (1 << 20)).max(5));
                let conc_s = upload_concurrency.to_string();
                let chk_s = checkers.to_string();
                let ctype_hdr = format!("Content-Type: {content_type}");
                let src_s = local_path.to_string_lossy().into_owned();
                let mut args = vec![
                    "copyto",
                    &src_s,
                    &dest,
                    "--checkers",
                    &chk_s,
                    "--s3-upload-concurrency",
                    &conc_s,
                    "--s3-chunk-size",
                    &chunk_mb,
                    "--header-upload",
                    &ctype_hdr,
                ];
                if *no_traverse {
                    args.push("--no-traverse");
                }
                let out = run_rclone(bin, creds, &args, self.deadline_for(expected_bytes)).await?;
                if !out.status.success() {
                    return Err(SwapError::remote(format!(
                        "rclone copyto {key}: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
                None
            }
        };

        // Post-PUT verification per drive policy.
        let mode_label = match self.cfg.transfer.verify_after_put {
            VerifyAfterPut::HeadSize => {
                let meta = self
                    .head(key)
                    .await?
                    .ok_or_else(|| SwapError::remote(format!("verify {key}: missing after put")))?;
                if meta.size != expected_bytes {
                    return Err(SwapError::remote(format!(
                        "verify {key}: remote size {} != expected {expected_bytes}",
                        meta.size
                    )));
                }
                "head_size"
            }
            VerifyAfterPut::Checksum => {
                let meta = self
                    .head(key)
                    .await?
                    .ok_or_else(|| SwapError::remote(format!("verify {key}: missing after put")))?;
                if meta.size != expected_bytes {
                    return Err(SwapError::remote(format!(
                        "verify {key}: remote size {} != expected {expected_bytes}",
                        meta.size
                    )));
                }
                if used_sigv4_multipart {
                    "sigv4_multipart_head"
                } else {
                    "checksum_sha256"
                }
            }
            VerifyAfterPut::ReadbackSha => {
                let (got_sha, got_len) = self.readback_sha256(key, Some(expected_bytes)).await?;
                if got_len != expected_bytes || got_sha != expected_sha256 {
                    return Err(SwapError::remote(format!(
                        "readback verify {key}: got {got_len}B {} != expected {expected_bytes}B {}",
                        &got_sha[..12],
                        &expected_sha256[..12.min(expected_sha256.len())]
                    )));
                }
                "readback_sha"
            }
        };

        Ok(PutReceipt {
            key: key.to_string(),
            bytes: expected_bytes,
            verified_mode: mode_label.to_string(),
            e_tag,
        })
    }

    pub fn supports_range_read(&self) -> bool {
        matches!(self.inner.as_ref(), BackendImpl::ObjectStore(_))
    }

    /// Fetch an exact byte range `[start, start + length)` into memory using HTTP Range (or local pread).
    pub async fn get_exact_range(&self, key: &str, start: u64, length: u64) -> Result<Bytes> {
        if length == 0 {
            return Ok(Bytes::new());
        }
        let end = start.saturating_add(length);
        let deadline = self.deadline_for(length);
        let fut = async {
            match self.inner.as_ref() {
                BackendImpl::ObjectStore(store) => {
                    let path = ObjPath::from(key);
                    let data = store
                        .get_range(&path, start..end)
                        .await
                        .map_err(|e| match e {
                            object_store::Error::NotFound { .. } => SwapError::missing(key),
                            other => SwapError::remote(format!("get_range {key} {start}..{end}: {other}")),
                        })?;
                    if let Some(ref lim) = self.limiter {
                        lim.acquire(data.len()).await;
                    }
                    if data.len() as u64 != length {
                        return Err(SwapError::remote(format!(
                            "short range read {key} {start}..{end}: got {} != {length}",
                            data.len()
                        )));
                    }
                    Ok(data)
                }
                BackendImpl::Rclone { .. } => Err(SwapError::remote(
                    "direct range byte read is not supported on rclone backend",
                )),
            }
        };
        tokio::time::timeout(deadline, fut)
            .await
            .map_err(|_| SwapError::remote(format!("get_range {key} timed out after {}s", deadline.as_secs())))?
    }

    /// Stream an object back from remote and compute its exact SHA-256 and byte length without keeping it on disk.
    pub async fn readback_sha256(&self, key: &str, hint_bytes: Option<u64>) -> Result<(String, u64)> {
        let deadline = self.deadline_for(hint_bytes.unwrap_or(100 << 20));
        let fut = async {
            match self.inner.as_ref() {
                BackendImpl::ObjectStore(store) => {
                    let path = ObjPath::from(key);
                    let res = store.get(&path).await.map_err(|e| match e {
                        object_store::Error::NotFound { .. } => SwapError::missing(key),
                        other => SwapError::remote(format!("get {key}: {other}")),
                    })?;
                    let mut stream = res.into_stream();
                    let mut hasher = Sha256::new();
                    let mut total = 0u64;
                    while let Some(chunk) = stream
                        .try_next()
                        .await
                        .map_err(|e| SwapError::remote(format!("stream {key}: {e}")))?
                    {
                        if let Some(ref lim) = self.limiter {
                            lim.acquire(chunk.len()).await;
                        }
                        hasher.update(&chunk);
                        total += chunk.len() as u64;
                    }
                    Ok((hex::encode(hasher.finalize()), total))
                }
                BackendImpl::Rclone {
                    bin, bucket, creds, ..
                } => {
                    let tmp = std::env::temp_dir().join(format!("swapdrive-rb-{}.tmp", uuid::Uuid::new_v4().simple()));
                    let src = format!("swapr2:{bucket}/{key}");
                    let tmp_s = tmp.to_string_lossy().into_owned();
                    let out = run_rclone(bin, creds, &["copyto", &src, &tmp_s], deadline).await?;
                    if !out.status.success() {
                        let _ = fs::remove_file(&tmp);
                        return Err(SwapError::remote(format!(
                            "rclone readback {key}: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        )));
                    }
                    let res = tokio::task::spawn_blocking(move || -> Result<(String, u64)> {
                        let mut f = File::open(&tmp)?;
                        let len = f.metadata()?.len();
                        let sha = crate::hash::sha256_file_fast(&mut f, 4 << 20)?;
                        let _ = fs::remove_file(&tmp);
                        Ok((sha, len))
                    })
                    .await??;
                    Ok(res)
                }
            }
        };
        tokio::time::timeout(deadline, fut)
            .await
            .map_err(|_| SwapError::remote(format!("readback {key}: timed out")))?
    }

    /// Download `key` to `dest_part` using parallel HTTP `Range` GETs for large files,
    /// fsyncing, and returning `(sha256, bytes)`.
    pub async fn get_to_part(
        &self,
        key: &str,
        dest_part: &Path,
        hint_bytes: Option<u64>,
    ) -> Result<(String, u64)> {
        if let Some(parent) = dest_part.parent() {
            fs::create_dir_all(parent)?;
        }
        let deadline = self.deadline_for(hint_bytes.unwrap_or(100 << 20));
        let fut = self.get_to_part_inner(key, dest_part, hint_bytes);
        let res = tokio::time::timeout(deadline, fut)
            .await
            .map_err(|_| SwapError::remote(format!("get {key}: timed out")))?;
        if res.is_err() {
            let _ = fs::remove_file(dest_part);
        }
        res
    }

    async fn get_to_part_inner(
        &self,
        key: &str,
        dest_part: &Path,
        hint_bytes: Option<u64>,
    ) -> Result<(String, u64)> {
        match self.inner.as_ref() {
            BackendImpl::ObjectStore(store) => {
                let path = ObjPath::from(key);
                let total_size = match hint_bytes {
                    Some(n) => n,
                    None => store
                        .head(&path)
                        .await
                        .map_err(|e| match e {
                            object_store::Error::NotFound { .. } => SwapError::missing(key),
                            other => SwapError::remote(format!("head {key}: {other}")),
                        })?
                        .size,
                };
                let thresh = self.cfg.transfer.range_download_threshold_bytes.as_u64();
                let r_conc = self.cfg.transfer.range_download_concurrency.clamp(1, 32);

                if total_size >= thresh && r_conc > 1 {
                    let min_rchunk = if self.cfg.backend.kind == BackendKind::Local {
                        64 << 10
                    } else {
                        1 << 20
                    };
                    let chunk = self
                        .cfg
                        .transfer
                        .range_download_chunk_bytes
                        .as_u64()
                        .max(min_rchunk);
                    let f = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(dest_part)?;
                    f.set_len(total_size)?;
                    let file_arc = Arc::new(f);
                    let sem = Arc::new(Semaphore::new(r_conc));
                    let mut tasks = FuturesUnordered::new();

                    let mut off = 0u64;
                    while off < total_size {
                        let end = (off + chunk).min(total_size);
                        let permit = sem.clone().acquire_owned().await?;
                        let st = store.clone();
                        let p = path.clone();
                        let fa = file_arc.clone();
                        let lim = self.limiter.clone();
                        let key_s = key.to_string();
                        tasks.push(tokio::spawn(async move {
                            let _permit = permit;
                            let bytes = st
                                .get_range(&p, off..end)
                                .await
                                .map_err(|e| SwapError::remote(format!("get_range {key_s} {off}..{end}: {e}")))?;
                            if let Some(ref l) = lim {
                                l.acquire(bytes.len()).await;
                            }
                            if bytes.len() as u64 != (end - off) {
                                return Err(SwapError::remote(format!(
                                    "short range read {key_s}: got {} != {}",
                                    bytes.len(),
                                    end - off
                                )));
                            }
                            let to_write = bytes.clone();
                            tokio::task::spawn_blocking(move || -> Result<()> {
                                fa.write_all_at(&to_write, off)?;
                                Ok(())
                            })
                            .await??;
                            Ok::<(u64, Bytes), anyhow::Error>((off, bytes))
                        }));
                        off = end;
                    }
                    // Stream-hash ordered chunks in RAM as parallel range writes complete (zero disk read-back!).
                    let mut sha = Sha256::new();
                    let mut next_hash_off = 0u64;
                    let mut pending: std::collections::BTreeMap<u64, Bytes> =
                        std::collections::BTreeMap::new();
                    while let Some(res) = tasks.try_next().await? {
                        let (chunk_off, chunk_bytes) = res?;
                        pending.insert(chunk_off, chunk_bytes);
                        while let Some(b) = pending.remove(&next_hash_off) {
                            let blen = b.len() as u64;
                            sha = tokio::task::spawn_blocking(move || {
                                let mut s = sha;
                                s.update(&b);
                                s
                            })
                            .await?;
                            next_hash_off += blen;
                        }
                    }
                    drop(file_arc);
                    if next_hash_off != total_size {
                        return Err(SwapError::remote(format!(
                            "incomplete range hash for {key}: hashed {next_hash_off} != {total_size}"
                        )));
                    }
                    Ok((hex::encode(sha.finalize()), total_size))
                } else {
                    let res = store.get(&path).await.map_err(|e| match e {
                        object_store::Error::NotFound { .. } => SwapError::missing(key),
                        other => SwapError::remote(format!("get {key}: {other}")),
                    })?;
                    let mut stream = res.into_stream();
                    let mut out = File::create(dest_part)?;
                    let mut sha = Sha256::new();
                    let mut total = 0u64;
                    while let Some(chunk) = stream
                        .try_next()
                        .await
                        .map_err(|e| SwapError::remote(format!("stream {key}: {e}")))?
                    {
                        if let Some(ref lim) = self.limiter {
                            lim.acquire(chunk.len()).await;
                        }
                        out.write_all(&chunk)?;
                        sha.update(&chunk);
                        total += chunk.len() as u64;
                    }
                    out.flush()?;
                    Ok((hex::encode(sha.finalize()), total))
                }
            }
            BackendImpl::Rclone {
                bin, bucket, creds, ..
            } => {
                let src = format!("swapr2:{bucket}/{key}");
                let dst = dest_part.to_string_lossy().into_owned();
                let out = run_rclone(
                    bin,
                    creds,
                    &["copyto", &src, &dst],
                    self.deadline_for(hint_bytes.unwrap_or(100 << 20)),
                )
                .await?;
                if !out.status.success() {
                    return Err(SwapError::remote(format!(
                        "rclone copyto {key}: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
                let dp = dest_part.to_path_buf();
                let buf_b = self.cfg.hash.buffer_bytes.as_usize();
                tokio::task::spawn_blocking(move || -> Result<(String, u64)> {
                    let mut f = File::open(&dp)?;
                    f.sync_all()?;
                    let len = f.metadata()?.len();
                    let sha = crate::hash::sha256_file_fast(&mut f, buf_b)?;
                    Ok((sha, len))
                })
                .await?
            }
        }
    }

    /// Read a small byte range (for fast passive remote range benchmarks).
    pub async fn get_range_bytes(&self, key: &str, start: u64, end: u64) -> Result<usize> {
        match self.inner.as_ref() {
            BackendImpl::ObjectStore(store) => {
                let path = ObjPath::from(key);
                let b = store
                    .get_range(&path, start..end)
                    .await
                    .map_err(|e| SwapError::remote(format!("get_range {key}: {e}")))?;
                Ok(b.len())
            }
            BackendImpl::Rclone { .. } => {
                Err(SwapError::refused("get_range_bytes requires transfer.engine = \"native\""))
            }
        }
    }

    /// Generate a short-lived read-only SigV4 presigned GET URL directly via `AmazonS3`
    /// (for direct browser HTTP `Range` video scrubbing against private R2 buckets).
    pub async fn presign_get(cfg: &SwapConfig, key: &str, ttl_secs: u64) -> Result<String> {
        if cfg.backend.kind == BackendKind::Local {
            return Err(SwapError::refused(
                "presigned URLs are only available for R2/S3 backends",
            ));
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
        let s3: AmazonS3 = AmazonS3Builder::new()
            .with_bucket_name(&bucket)
            .with_region(&region)
            .with_endpoint(&creds.endpoint)
            .with_access_key_id(creds.access_key_id.expose())
            .with_secret_access_key(creds.secret_access_key.expose())
            .with_virtual_hosted_style_request(cfg.backend.virtual_hosted_style)
            .build()
            .map_err(|e| SwapError::remote(format!("S3/R2 signer init failed: {e}")))?;
        let url = s3
            .signed_url(
                http::Method::GET,
                &ObjPath::from(key),
                Duration::from_secs(ttl_secs.clamp(1, 604_800)),
            )
            .await
            .map_err(|e| SwapError::remote(format!("presign {key}: {e}")))?;
        Ok(url.to_string())
    }
}

async fn run_rclone(
    bin: &str,
    creds: &S3Credentials,
    args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output> {
    let bin_s = bin.to_string();
    let args_owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let ak = creds.access_key_id.expose().to_string();
    let sk = creds.secret_access_key.expose().to_string();
    let ep = creds.endpoint.clone();
    let region = creds
        .region_override
        .clone()
        .unwrap_or_else(|| "auto".to_string());

    let fut = tokio::task::spawn_blocking(move || {
        Command::new(&bin_s)
            .arg("--config")
            .arg("/dev/null")
            .args(&args_owned)
            .env_remove("RCLONE_CONFIG_COLDR2_ACCESS_KEY_ID")
            .env_remove("RCLONE_CONFIG_COLDR2_SECRET_ACCESS_KEY")
            .env_remove("RCLONE_CONFIG_COLDR2_ENDPOINT")
            .env("RCLONE_CONFIG_COLDR2_TYPE", "s3")
            .env("RCLONE_CONFIG_COLDR2_PROVIDER", "Cloudflare")
            .env("RCLONE_CONFIG_COLDR2_REGION", region)
            .env("RCLONE_CONFIG_COLDR2_NO_CHECK_BUCKET", "true")
            .env("RCLONE_CONFIG_COLDR2_ENDPOINT", ep)
            .env("RCLONE_CONFIG_COLDR2_ACCESS_KEY_ID", ak)
            .env("RCLONE_CONFIG_COLDR2_SECRET_ACCESS_KEY", sk)
            .output()
            .with_context(|| format!("failed spawning rclone at {bin_s}"))
    });
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| SwapError::remote("rclone command timed out"))??
}

pub fn content_type_for(cfg: &SwapConfig, rel_path: &str) -> String {
    let low = rel_path.to_ascii_lowercase();
    for (ext, ctype) in &cfg.layout.content_type_map {
        if low.ends_with(&ext.to_ascii_lowercase()) {
            return ctype.clone();
        }
    }
    if low.ends_with(".parquet") {
        return "application/vnd.apache.parquet".to_string();
    }
    if low.ends_with(".mp4") || low.ends_with(".m4v") {
        return "video/mp4".to_string();
    }
    if low.ends_with(".wav") {
        return "audio/wav".to_string();
    }
    mime_guess::from_path(rel_path)
        .first_raw()
        .unwrap_or("application/octet-stream")
        .to_string()
}

#[cfg(test)]
mod loopback_tests {
    use crate::auth::{is_loopback_http_endpoint, validate_https_endpoint};

    #[test]
    fn allows_http_only_on_loopback() {
        assert!(is_loopback_http_endpoint("http://127.0.0.1:9000"));
        assert!(is_loopback_http_endpoint("http://localhost:8080"));
        assert!(is_loopback_http_endpoint("http://[::1]:9000"));
        assert!(validate_https_endpoint("http://127.0.0.1:9000").is_ok());
        assert!(!is_loopback_http_endpoint("http://example.com:9000"));
        assert!(validate_https_endpoint("http://example.com:9000").is_err());
        assert!(!is_loopback_http_endpoint("http://127.0.0.1.evil.com"));
        assert!(!is_loopback_http_endpoint("https://127.0.0.1:9000"));
        assert!(validate_https_endpoint("https://example.com").is_ok());
    }
}
