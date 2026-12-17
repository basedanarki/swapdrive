use crate::apfs::{open_file_nofollow_walk, open_nofollow_readonly};
use crate::auth::{resolve_credentials, S3Credentials};
use crate::config::{
    BackendKind, EffectiveTransferTuning, StorageClass, SwapConfig, TransferEngine, VerifyAfterPut,
};
use crate::error::SwapError;
use anyhow::{Context, Result};
use bytes::Bytes;
use futures::stream::FuturesUnordered;
use futures::TryStreamExt;
use object_store::aws::{AmazonS3, AmazonS3Builder, Checksum};
use object_store::local::LocalFileSystem;
use object_store::multipart::{MultipartStore, PartId};
use object_store::path::Path as ObjPath;
use object_store::signer::{SignedUrlOptions, Signer};
use object_store::{
    Attribute, Attributes, ClientOptions, ObjectStore, ObjectStoreExt, PutMode,
    PutMultipartOptions, PutOptions, PutPayload, RetryConfig,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock, Semaphore};

/// Hard cap on total concurrent HTTP Range sockets per `RemoteClient` across all parallel file pulls.
/// Prevents socket storms (`download_concurrency * range_download_concurrency`) on low-RAM VMs and routers.
const GLOBAL_RANGE_SOCKET_CAP: usize = 24;

#[derive(Clone, Debug, Serialize)]
pub struct ListedObject {
    pub key: String,
    pub size: u64,
    pub e_tag: Option<String>,
    pub last_modified: Option<String>,
    pub version_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdrive_profile: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ConflictPolicy {
    #[default]
    Overwrite,
    /// Conditional-create (`If-None-Match: *`) for content-addressed keys: on 412/AlreadyExists,
    /// verify remote size (and `x-amz-meta-sha256` / readback) matches before treating as idempotent.
    VerifyCasIdempotent,
    /// Conditional-create (`If-None-Match: *`) for immutable logical/manifest keys: fail closed on 412.
    FailConflict,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct UploadSpec<'a> {
    pub pinned_profile: Option<&'a str>,
    pub conflict_policy: ConflictPolicy,
    pub storage_class: StorageClass,
}

#[derive(Clone, Debug, Serialize)]
pub struct PutReceipt {
    pub key: String,
    pub bytes: u64,
    pub verified_mode: String,
    pub e_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    #[serde(default)]
    pub already_existed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdrive_profile: Option<String>,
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

struct GdriveRouter {
    primary_profile: String,
    accounts: RwLock<BTreeMap<String, Arc<crate::gdrive::GdriveClient>>>,
    root_folder: String,
    bucket: String,
    api_base: Option<String>,
    cache_dir: PathBuf,
    tuning: EffectiveTransferTuning,
    connect_timeout_secs: u64,
    max_retries: usize,
    retry_backoff_ms: u64,
}

impl GdriveRouter {
    fn connect(root: &Path, cfg: &SwapConfig, tuning: EffectiveTransferTuning) -> Result<Self> {
        let primary_profile = cfg.primary_gdrive_profile();
        let all_profiles = cfg.all_gdrive_profiles();
        let root_folder = cfg
            .backend
            .gdrive_root_folder
            .as_deref()
            .unwrap_or(crate::gdrive::DEFAULT_GDRIVE_ROOT_FOLDER)
            .to_string();
        let cache_dir = cfg.state_dir_path(root);
        let mut accounts = BTreeMap::new();
        for prof in &all_profiles {
            let cli = Self::build_client(
                prof,
                &root_folder,
                &cfg.backend.bucket,
                cfg.backend.gdrive_api_base.as_deref(),
                &cache_dir,
                &tuning,
                cfg.transfer.connect_timeout_secs,
                cfg.transfer.max_retries,
                cfg.transfer.retry_backoff_ms,
            )?;
            accounts.insert(prof.clone(), cli);
        }
        Ok(Self {
            primary_profile,
            accounts: RwLock::new(accounts),
            root_folder,
            bucket: cfg.backend.bucket.clone(),
            api_base: cfg.backend.gdrive_api_base.clone(),
            cache_dir,
            tuning,
            connect_timeout_secs: cfg.transfer.connect_timeout_secs,
            max_retries: cfg.transfer.max_retries,
            retry_backoff_ms: cfg.transfer.retry_backoff_ms,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_client(
        profile: &str,
        root_folder: &str,
        bucket: &str,
        api_base: Option<&str>,
        cache_dir: &Path,
        tuning: &EffectiveTransferTuning,
        connect_timeout_secs: u64,
        max_retries: usize,
        retry_backoff_ms: u64,
    ) -> Result<Arc<crate::gdrive::GdriveClient>> {
        let tok = crate::gdrive::load_gdrive_token(profile)?;
        // Separate per-profile ID cache files eliminate cross-account read-modify-write races.
        let cache_path = cache_dir.join(format!("gdrive-ids-{}.json", tok.profile));
        let cli = crate::gdrive::GdriveClient::connect(
            profile,
            root_folder,
            bucket,
            api_base,
            Some(cache_path),
            tuning.http2_only,
            tuning.pool_max_idle_per_host,
            connect_timeout_secs,
            max_retries,
            retry_backoff_ms,
            tuning.multipart_chunk_bytes,
            tuning.range_download_threshold_bytes,
            tuning.range_download_chunk_bytes,
            tuning.range_download_concurrency,
        )?;
        Ok(Arc::new(cli))
    }

    async fn client_for(&self, profile: &str) -> Result<Arc<crate::gdrive::GdriveClient>> {
        let clean = crate::gdrive::sanitize_profile_name(profile)?;
        let existing = self.accounts.read().await.get(&clean).cloned();
        if let Some(cli) = existing {
            return Ok(cli);
        }
        let mut w = self.accounts.write().await;
        if let Some(cli) = w.get(&clean) {
            return Ok(cli.clone());
        }
        let cli = Self::build_client(
            &clean,
            &self.root_folder,
            &self.bucket,
            self.api_base.as_deref(),
            &self.cache_dir,
            &self.tuning,
            self.connect_timeout_secs,
            self.max_retries,
            self.retry_backoff_ms,
        )?;
        w.insert(clean, cli.clone());
        Ok(cli)
    }

    async fn select_for_upload(
        &self,
        pinned: Option<&str>,
    ) -> Result<(String, Arc<crate::gdrive::GdriveClient>)> {
        let chosen = match pinned {
            Some(p) => crate::gdrive::sanitize_profile_name(p)?,
            None => self.primary_profile.clone(),
        };
        let cli = self.client_for(&chosen).await?;
        Ok((chosen, cli))
    }

    async fn all_clients(&self) -> Vec<(String, Arc<crate::gdrive::GdriveClient>)> {
        let r = self.accounts.read().await;
        r.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }

    async fn read_candidates(
        &self,
        profile_hint: Option<&str>,
    ) -> Result<Vec<(String, Arc<crate::gdrive::GdriveClient>)>> {
        if let Some(p) = profile_hint {
            let clean = crate::gdrive::sanitize_profile_name(p)?;
            return Ok(vec![(clean.clone(), self.client_for(&clean).await?)]);
        }
        let r = self.accounts.read().await;
        let mut out = Vec::with_capacity(r.len());
        if let Some(cli) = r.get(&self.primary_profile) {
            out.push((self.primary_profile.clone(), cli.clone()));
        }
        for (k, cli) in r.iter() {
            if k != &self.primary_profile {
                out.push((k.clone(), cli.clone()));
            }
        }
        Ok(out)
    }
}

#[allow(clippy::large_enum_variant)]
enum BackendImpl {
    ObjectStore(Arc<dyn ObjectStore>),
    Gdrive(Arc<GdriveRouter>),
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

struct S3Direct {
    signer: Arc<AmazonS3>,
    multipart_signer: Option<Arc<AmazonS3>>,
    http: reqwest::Client,
}

#[derive(Clone)]
pub struct RemoteClient {
    inner: Arc<BackendImpl>,
    multipart_store: Option<Arc<dyn ObjectStore>>,
    s3_direct: Option<Arc<S3Direct>>,
    local_dir: Option<PathBuf>,
    cfg: Arc<SwapConfig>,
    journal_path: PathBuf,
    tuning: EffectiveTransferTuning,
    limiter: Option<Arc<RateLimiter>>,
    range_sem: Arc<Semaphore>,
}

/// Fast O(1) root symlink check for `backend.local_path` used on connect and `config validate`.
/// Per-object accesses additionally enforce `ensure_local_key_nofollow` on every component.
pub(crate) fn check_local_remote_root_no_symlinks(lp_dir: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(lp_dir) {
        if md.file_type().is_symlink() {
            return Err(SwapError::config(format!(
                "backend.local_path must not be a symlink: {}",
                lp_dir.display()
            )));
        }
    }
    Ok(())
}

/// Bounded deep symlink walk inside `backend.local_path` for `doctor` audits.
pub(crate) fn check_local_remote_no_symlinks(lp_dir: &Path) -> Result<()> {
    if !lp_dir.exists() {
        return Ok(());
    }
    if let Ok(md) = fs::symlink_metadata(lp_dir) {
        if md.file_type().is_symlink() {
            return Err(SwapError::config(format!(
                "backend.local_path must not be a symlink: {}",
                lp_dir.display()
            )));
        }
        if !md.is_dir() {
            return Ok(());
        }
    }
    let mut stack = vec![lp_dir.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                visited += 1;
                if visited > 50_000 {
                    break;
                }
                let p = ent.path();
                if let Ok(md) = fs::symlink_metadata(&p) {
                    if md.file_type().is_symlink() {
                        return Err(SwapError::config(format!(
                            "backend.local_path contains a symlinked entry: {}",
                            p.display()
                        )));
                    }
                    if md.is_dir() {
                        stack.push(p);
                    }
                }
            }
        }
        if visited > 50_000 {
            break;
        }
    }
    Ok(())
}

impl RemoteClient {
    pub fn connect_ro(root: &Path, cfg: &SwapConfig) -> Result<Self> {
        let tuning = cfg.effective_transfer_tuning();
        Self::connect_with_tuning(root, cfg, false, tuning)
    }

    pub fn connect_rw(root: &Path, cfg: &SwapConfig) -> Result<Self> {
        let tuning = cfg.effective_transfer_tuning();
        Self::connect_with_tuning(root, cfg, true, tuning)
    }

    pub fn connect_with_tuning(
        root: &Path,
        cfg: &SwapConfig,
        write: bool,
        tuning: EffectiveTransferTuning,
    ) -> Result<Self> {
        let limiter = RateLimiter::new(cfg.transfer.bandwidth_limit_bps.as_u64());
        let range_sem = Arc::new(Semaphore::new(GLOBAL_RANGE_SOCKET_CAP));
        let journal_path = cfg.journal_file_path(root);
        if cfg.backend.kind == BackendKind::Local {
            let raw = cfg
                .backend
                .local_path
                .as_deref()
                .ok_or_else(|| SwapError::refused("backend.local_path is missing"))?;
            let dir: PathBuf = cfg.resolve_under_root(root, raw);
            check_local_remote_root_no_symlinks(&dir)?;
            fs::create_dir_all(&dir)
                .with_context(|| format!("failed creating local remote dir {}", dir.display()))?;
            let store = LocalFileSystem::new_with_prefix(&dir)
                .with_context(|| format!("LocalFileSystem init failed for {}", dir.display()))?;
            return Ok(Self {
                inner: Arc::new(BackendImpl::ObjectStore(Arc::new(store))),
                multipart_store: None,
                s3_direct: None,
                local_dir: Some(dir),
                cfg: Arc::new(cfg.clone()),
                journal_path,
                tuning,
                limiter,
                range_sem,
            });
        }

        if cfg.backend.kind == BackendKind::Gdrive {
            let router = GdriveRouter::connect(root, cfg, tuning.clone())?;
            return Ok(Self {
                inner: Arc::new(BackendImpl::Gdrive(Arc::new(router))),
                multipart_store: None,
                s3_direct: None,
                local_dir: None,
                cfg: Arc::new(cfg.clone()),
                journal_path,
                tuning,
                limiter,
                range_sem,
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
                    chunk_bytes: tuning.multipart_chunk_bytes,
                    upload_concurrency: tuning.multipart_part_concurrency.max(1),
                    checkers: cfg.transfer.rclone_checkers.max(1),
                    no_traverse: cfg.transfer.no_traverse,
                }),
                multipart_store: None,
                s3_direct: None,
                local_dir: None,
                cfg: Arc::new(cfg.clone()),
                journal_path,
                tuning,
                limiter,
                range_sem,
            });
        }

        let region = creds
            .region_override
            .clone()
            .unwrap_or_else(|| cfg.backend.region.clone());

        let allow_http = crate::auth::is_loopback_http_endpoint(&creds.endpoint);
        let floor_bps = cfg.transfer.min_bytes_per_sec.max(10_000);
        let max_req_bytes = tuning
            .multipart_chunk_bytes
            .max(tuning.multipart_threshold_bytes);
        let req_timeout_secs = cfg
            .transfer
            .request_timeout_base_secs
            .saturating_add(max_req_bytes / floor_bps)
            .clamp(60, 7_200);
        let mut client_opts = ClientOptions::new()
            .with_allow_http(allow_http)
            .with_connect_timeout(Duration::from_secs(cfg.transfer.connect_timeout_secs))
            .with_timeout(Duration::from_secs(req_timeout_secs))
            .with_pool_idle_timeout(Duration::from_secs(90))
            .with_pool_max_idle_per_host(tuning.pool_max_idle_per_host);
        if tuning.http2_only {
            // `object_store::ClientOptions::with_http2_only()` forces `http2_prior_knowledge()`,
            // skipping TLS ALPN and failing on Cloudflare R2 / AWS S3 HTTPS edges.
            // `with_allow_http2()` negotiates standard TLS ALPN `h2`.
            client_opts = client_opts.with_allow_http2();
        } else if tuning.http1_only {
            client_opts = client_opts.with_http1_only();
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
        let store_s3 = Arc::new(
            make_builder(want_checksum)
                .build()
                .map_err(|e| SwapError::remote(format!("S3/R2 client init failed: {e}")))?,
        );

        // Cloudflare R2 supports `x-amz-checksum-sha256` on single-shot PutObject,
        // but returns `501 Not Implemented` on multipart UploadPart. Use a sibling client
        // without the trailer/header checksum algorithm for R2 multipart uploads; every part
        // still carries full SigV4 `x-amz-content-sha256` body signing (`unsigned_payload=false`).
        let multipart_s3: Option<Arc<AmazonS3>> =
            if want_checksum && cfg.backend.kind == BackendKind::R2 {
                let mp = make_builder(false)
                    .build()
                    .map_err(|e| SwapError::remote(format!("R2 multipart client init failed: {e}")))?;
                Some(Arc::new(mp))
            } else {
                None
            };
        let multipart_store: Option<Arc<dyn ObjectStore>> =
            multipart_s3.as_ref().map(|s| s.clone() as Arc<dyn ObjectStore>);

        let mut http_b = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(cfg.transfer.connect_timeout_secs))
            .timeout(Duration::from_secs(req_timeout_secs))
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(tuning.pool_max_idle_per_host.max(4))
            .tcp_keepalive(Duration::from_secs(30));
        if tuning.http1_only {
            http_b = http_b.http1_only();
        }
        let direct_http = http_b
            .build()
            .map_err(|e| SwapError::remote(format!("S3/R2 HTTP client init failed: {e}")))?;
        let s3_direct = Some(Arc::new(S3Direct {
            signer: store_s3.clone(),
            multipart_signer: multipart_s3,
            http: direct_http,
        }));

        Ok(Self {
            inner: Arc::new(BackendImpl::ObjectStore(store_s3)),
            multipart_store,
            s3_direct,
            local_dir: None,
            cfg: Arc::new(cfg.clone()),
            journal_path,
            tuning,
            limiter,
            range_sem,
        })
    }

    /// Guard local-filesystem backend writes against symlinks nested inside `backend.local_path`
    /// (e.g. `.swapdrive/local-remote/sub -> /tmp/ext_victim`) so writes can never escape outside.
    fn ensure_local_key_nofollow(&self, key: &str) -> Result<()> {
        let Some(ref base) = self.local_dir else {
            return Ok(());
        };
        let mut cur = base.clone();
        for seg in key.trim_start_matches('/').split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(SwapError::refused(format!(
                    "refusing local remote write with parent traversal in key: {key}"
                )));
            }
            cur.push(seg);
            if let Ok(md) = fs::symlink_metadata(&cur) {
                if md.file_type().is_symlink() {
                    return Err(SwapError::refused(format!(
                        "refusing local remote write through symlinked path: {}",
                        cur.display()
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn effective_tuning(&self) -> EffectiveTransferTuning {
        self.tuning.clone()
    }

    fn deadline_for(&self, nbytes: u64) -> Duration {
        let base = self.cfg.transfer.request_timeout_base_secs.max(30);
        let floor = self.cfg.transfer.min_bytes_per_sec.max(10_000);
        let extra = nbytes / floor;
        Duration::from_secs(base.saturating_add(extra).min(86_400))
    }

    /// Issue a read-only `HEAD` and also return any stored `x-amz-meta-sha256` user metadata when
    /// supported by the backend (S3 / R2 / B2 / GDrive). Falls back cleanly to `head()` on Local / rclone.
    pub async fn head_with_sha256(&self, key: &str) -> Result<Option<(ListedObject, Option<String>)>> {
        self.head_with_sha256_on_profile(key, None).await
    }

    pub async fn head_with_sha256_on_profile(
        &self,
        key: &str,
        profile_hint: Option<&str>,
    ) -> Result<Option<(ListedObject, Option<String>)>> {
        if let Some(ref direct) = self.s3_direct {
            return self.s3_head_direct(direct, key).await;
        }
        match self.inner.as_ref() {
            BackendImpl::Gdrive(pool) => {
                for (prof, gd) in pool.read_candidates(profile_hint).await? {
                    if let Some(m) = gd.head(key).await? {
                        let sha = m.sha256.clone();
                        return Ok(Some((
                            ListedObject {
                                key: m.key,
                                size: m.size,
                                e_tag: m.md5,
                                last_modified: m.modified_time,
                                version_id: Some(m.id),
                                storage_class: None,
                                gdrive_profile: Some(prof),
                            },
                            sha,
                        )));
                    }
                }
                Ok(None)
            }
            _ => Ok(self.head_on_profile(key, profile_hint).await?.map(|o| (o, None))),
        }
    }

    async fn s3_head_direct(
        &self,
        direct: &S3Direct,
        key: &str,
    ) -> Result<Option<(ListedObject, Option<String>)>> {
        let obj_path = ObjPath::from(key);
        let url = direct
            .signer
            .signed_url(http::Method::HEAD, &obj_path, Duration::from_secs(120))
            .await
            .map_err(|e| SwapError::remote(format!("sign head {key}: {e}")))?;
        let resp = self
            .send_direct_with_retry(|| direct.http.head(url.as_str()), &format!("head {key}"))
            .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(SwapError::auth(format!("head {key}: HTTP {}", status.as_u16())));
        }
        if !status.is_success() {
            return Err(SwapError::remote(format!(
                "head {key}: HTTP {}",
                status.as_u16()
            )));
        }
        let hdrs = resp.headers();
        let size = hdrs
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .ok_or_else(|| {
                SwapError::remote(format!(
                    "head {key}: missing or invalid Content-Length header"
                ))
            })?;
        let e_tag = hdrs
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let last_modified = hdrs
            .get(reqwest::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(|raw| {
                chrono::DateTime::parse_from_rfc2822(raw)
                    .map(|dt| {
                        dt.with_timezone(&chrono::Utc)
                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                    })
                    .unwrap_or_else(|_| raw.to_string())
            });
        let version_id = hdrs
            .get("x-amz-version-id")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let storage_class = hdrs
            .get("x-amz-storage-class")
            .and_then(|v| v.to_str().ok())
            .and_then(normalize_storage_class_label)
            .or_else(|| Some("STANDARD".to_string()));
        let meta_sha = hdrs
            .get("x-amz-meta-sha256")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Ok(Some((
            ListedObject {
                key: key.to_string(),
                size,
                e_tag,
                last_modified,
                version_id,
                storage_class,
                gdrive_profile: None,
            },
            meta_sha,
        )))
    }

    async fn send_direct_with_retry<F>(
        &self,
        make_req: F,
        op_label: &str,
    ) -> Result<reqwest::Response>
    where
        F: Fn() -> reqwest::RequestBuilder,
    {
        let max_attempts = self.cfg.transfer.max_retries.clamp(1, 8);
        let base_ms = self.cfg.transfer.retry_backoff_ms.max(50);
        let mut last_err = String::new();
        for attempt in 0..max_attempts {
            match make_req().send().await {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    if (code == 429 || code >= 500) && attempt + 1 < max_attempts {
                        last_err = format!("HTTP {code}");
                        let delay = Duration::from_millis(
                            base_ms.saturating_mul(1u64 << attempt.min(5)).min(15_000),
                        );
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Ok(resp);
                }
                Err(e) => {
                    last_err = e.to_string();
                    if attempt + 1 < max_attempts {
                        let delay = Duration::from_millis(
                            base_ms.saturating_mul(1u64 << attempt.min(5)).min(15_000),
                        );
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                }
            }
        }
        Err(SwapError::remote(format!("{op_label}: {last_err}")))
    }

    pub async fn head(&self, key: &str) -> Result<Option<ListedObject>> {
        self.head_on_profile(key, None).await
    }

    pub async fn head_on_profile(
        &self,
        key: &str,
        profile_hint: Option<&str>,
    ) -> Result<Option<ListedObject>> {
        if let Some(ref direct) = self.s3_direct {
            return Ok(self.s3_head_direct(direct, key).await?.map(|(o, _)| o));
        }
        match self.inner.as_ref() {
            BackendImpl::ObjectStore(store) => {
                self.ensure_local_key_nofollow(key)?;
                let path = ObjPath::from(key);
                match store.head(&path).await {
                    Ok(meta) => Ok(Some(ListedObject {
                        key: key.to_string(),
                        size: meta.size,
                        e_tag: meta.e_tag,
                        last_modified: Some(
                            meta.last_modified
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                        ),
                        version_id: meta.version,
                        storage_class: None,
                        gdrive_profile: None,
                    })),
                    Err(object_store::Error::NotFound { .. }) => Ok(None),
                    Err(e) => Err(SwapError::remote(format!("head {key}: {e}"))),
                }
            }
            BackendImpl::Gdrive(pool) => {
                for (prof, gd) in pool.read_candidates(profile_hint).await? {
                    if let Some(m) = gd.head(key).await? {
                        return Ok(Some(ListedObject {
                            key: m.key,
                            size: m.size,
                            e_tag: m.md5,
                            last_modified: m.modified_time,
                            version_id: Some(m.id),
                            storage_class: None,
                            gdrive_profile: Some(prof),
                        }));
                    }
                }
                Ok(None)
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
                let e_tag = v
                    .get("Hashes")
                    .and_then(|h| h.get("md5").or_else(|| h.get("MD5")))
                    .and_then(|x| x.as_str())
                    .map(String::from);
                let last_modified = v
                    .get("ModTime")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                Ok(Some(ListedObject {
                    key: key.to_string(),
                    size: sz,
                    e_tag,
                    last_modified,
                    version_id: None,
                    storage_class: None,
                    gdrive_profile: None,
                }))
            }
        }
    }

    pub async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListedObject>> {
        if let Some(ref direct) = self.s3_direct {
            return self.s3_list_prefix_direct(direct, prefix).await;
        }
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
                        last_modified: Some(
                            meta.last_modified
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                        ),
                        version_id: meta.version,
                        storage_class: None,
                        gdrive_profile: None,
                    });
                }
                out.sort_by(|a, b| a.key.cmp(&b.key));
                Ok(out)
            }
            BackendImpl::Gdrive(pool) => {
                let clients = pool.all_clients().await;
                let mut tasks = FuturesUnordered::new();
                for (prof, gd) in clients {
                    let pfx = prefix.to_string();
                    tasks.push(tokio::spawn(async move {
                        let rows = gd.list_prefix(&pfx).await?;
                        Ok::<(String, Vec<crate::gdrive::GdriveObjectMeta>), anyhow::Error>((
                            prof, rows,
                        ))
                    }));
                }
                let mut out = Vec::new();
                while let Some(res) = tasks.try_next().await? {
                    let (prof, rows) = res?;
                    for m in rows {
                        out.push(ListedObject {
                            key: m.key,
                            size: m.size,
                            e_tag: m.md5,
                            last_modified: m.modified_time,
                            version_id: Some(m.id),
                            storage_class: None,
                            gdrive_profile: Some(prof.clone()),
                        });
                    }
                }
                out.sort_by(|a, b| a.key.cmp(&b.key).then_with(|| a.gdrive_profile.cmp(&b.gdrive_profile)));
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
                    &["lsjson", "-R", "--files-only", "--no-mimetype", &target],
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
                    let e_tag = item
                        .get("Hashes")
                        .and_then(|h| h.get("md5").or_else(|| h.get("MD5")))
                        .and_then(|x| x.as_str())
                        .map(String::from);
                    let last_modified = item
                        .get("ModTime")
                        .and_then(|x| x.as_str())
                        .filter(|s| !s.is_empty())
                        .map(String::from);
                    out_vec.push(ListedObject {
                        key: full,
                        size,
                        e_tag,
                        last_modified,
                        version_id: None,
                        storage_class: None,
                        gdrive_profile: None,
                    });
                }
                out_vec.sort_by(|a, b| a.key.cmp(&b.key));
                Ok(out_vec)
            }
        }
    }

    async fn s3_list_prefix_direct(
        &self,
        direct: &S3Direct,
        prefix: &str,
    ) -> Result<Vec<ListedObject>> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        let root_path = ObjPath::from("");
        loop {
            let mut query: Vec<(&str, &str)> = vec![("list-type", "2")];
            if !prefix.is_empty() {
                query.push(("prefix", prefix));
            }
            if let Some(ref tok) = token {
                query.push(("continuation-token", tok.as_str()));
            }
            let opts = SignedUrlOptions::default().with_query(query);
            let url = direct
                .signer
                .signed_url_opts(http::Method::GET, &root_path, Duration::from_secs(300), &opts)
                .await
                .map_err(|e| SwapError::remote(format!("sign list {prefix}: {e}")))?;
            let resp = self
                .send_direct_with_retry(|| direct.http.get(url.as_str()), &format!("list {prefix}"))
                .await?;
            let status = resp.status();
            if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
                return Err(SwapError::auth(format!("list {prefix}: HTTP {}", status.as_u16())));
            }
            if !status.is_success() {
                return Err(SwapError::remote(format!(
                    "list {prefix}: HTTP {}",
                    status.as_u16()
                )));
            }
            let xml = resp
                .text()
                .await
                .map_err(|e| SwapError::remote(format!("list {prefix} body: {e}")))?;
            let (mut page, next_tok) = parse_list_objects_v2_xml(&xml);
            out.append(&mut page);
            match next_tok {
                Some(t) if !t.is_empty() => token = Some(t),
                _ => break,
            }
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }

    /// Whether an uncompressed pack of `est_bytes` can be built and uploaded directly from RAM
    /// without staging a temporary `.tar` file to disk.
    pub fn supports_in_memory_pack(&self, est_bytes: u64) -> bool {
        match self.inner.as_ref() {
            BackendImpl::ObjectStore(_) => {
                est_bytes < self.tuning.multipart_threshold_bytes && est_bytes <= (64 << 20)
            }
            BackendImpl::Gdrive(_) => est_bytes <= crate::gdrive::SMALL_UPLOAD_LIMIT_BYTES,
            BackendImpl::Rclone { .. } => false,
        }
    }

    /// Upload an in-memory `Bytes` payload directly (zero staging disk round-trip) and verify
    /// according to `cfg.transfer.verify_after_put`.
    pub async fn put_bytes_with_spec(
        &self,
        data: Bytes,
        key: &str,
        expected_sha256: &str,
        content_type: &str,
        spec: UploadSpec<'_>,
    ) -> Result<PutReceipt> {
        let expected_bytes = data.len() as u64;
        let deadline = self.deadline_for(expected_bytes);
        let fut = self.put_bytes_inner(data, key, expected_sha256, content_type, spec);
        tokio::time::timeout(deadline, fut)
            .await
            .map_err(|_| SwapError::remote(format!("put {key}: timed out after {}s", deadline.as_secs())))?
    }

    async fn put_bytes_inner(
        &self,
        data: Bytes,
        key: &str,
        expected_sha256: &str,
        content_type: &str,
        spec: UploadSpec<'_>,
    ) -> Result<PutReceipt> {
        let expected_bytes = data.len() as u64;
        let storage_class_label = matches!(self.cfg.backend.kind, BackendKind::R2 | BackendKind::S3)
            .then(|| spec.storage_class.as_s3_str().to_string());
        match self.inner.as_ref() {
            BackendImpl::Gdrive(router) => {
                if spec.conflict_policy != ConflictPolicy::Overwrite {
                    return Err(SwapError::refused(format!(
                        "put {key}: conditional create is not supported on Google Drive"
                    )));
                }
                let (prof, gd) = router.select_for_upload(spec.pinned_profile).await?;
                let uploaded = gd
                    .put_bytes(data, key, expected_sha256, content_type)
                    .await?;
                let gdrive_verified_sha = uploaded
                    .sha256
                    .as_deref()
                    .map(|s| s.eq_ignore_ascii_case(expected_sha256))
                    .unwrap_or(false);
                self.verify_put_receipt(
                    key,
                    expected_sha256,
                    expected_bytes,
                    uploaded.md5,
                    None,
                    false,
                    Some(prof),
                    gdrive_verified_sha,
                    false,
                    false,
                )
                .await
            }
            BackendImpl::ObjectStore(store) => {
                self.ensure_local_key_nofollow(key)?;
                let obj_path = ObjPath::from(key);
                let mut attrs = Attributes::new();
                if self.cfg.backend.kind != BackendKind::Local {
                    attrs.insert(Attribute::ContentType, content_type.to_string().into());
                    attrs.insert(
                        Attribute::Metadata("sha256".into()),
                        expected_sha256.to_string().into(),
                    );
                    if let Some(ref sc) = storage_class_label {
                        attrs.insert(Attribute::StorageClass, sc.clone().into());
                    }
                }
                if let Some(ref lim) = self.limiter {
                    lim.acquire(data.len()).await;
                }
                let mode = if spec.conflict_policy == ConflictPolicy::Overwrite {
                    PutMode::Overwrite
                } else {
                    PutMode::Create
                };
                let opts = PutOptions {
                    mode,
                    attributes: attrs,
                    ..PutOptions::default()
                };
                match store.put_opts(&obj_path, PutPayload::from_bytes(data), opts).await {
                    Ok(res) => {
                        let verified_single_part_checksum = self.cfg.backend.kind != BackendKind::Local
                            && self.cfg.transfer.verify_after_put == VerifyAfterPut::Checksum
                            && res.e_tag.is_some();
                        self.verify_put_receipt(
                            key,
                            expected_sha256,
                            expected_bytes,
                            res.e_tag,
                            storage_class_label,
                            false,
                            None,
                            false,
                            verified_single_part_checksum,
                            false,
                        )
                        .await
                    }
                    Err(ref e)
                        if spec.conflict_policy != ConflictPolicy::Overwrite
                            && is_conditional_create_conflict_err(e) =>
                    {
                        self.handle_already_exists(
                            key,
                            expected_sha256,
                            expected_bytes,
                            spec.conflict_policy,
                            storage_class_label,
                        )
                        .await
                    }
                    Err(e) => Err(SwapError::remote(format!("put {key}: {e}"))),
                }
            }
            BackendImpl::Rclone { .. } => Err(SwapError::remote(format!(
                "put_bytes {key}: backend requires file-backed upload"
            ))),
        }
    }

    /// Upload a local file with streaming multipart concurrency when above `multipart_threshold_bytes`,
    /// then verify according to `cfg.transfer.verify_after_put`.
    pub async fn put_file_with_spec(
        &self,
        local_path: &Path,
        key: &str,
        expected_sha256: &str,
        expected_bytes: u64,
        content_type: &str,
        spec: UploadSpec<'_>,
    ) -> Result<PutReceipt> {
        let deadline = self.deadline_for(expected_bytes);
        let fut = self.put_file_inner(
            local_path,
            key,
            expected_sha256,
            expected_bytes,
            content_type,
            spec,
        );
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
        spec: UploadSpec<'_>,
    ) -> Result<PutReceipt> {
        let mut used_sigv4_multipart = false;
        let mut gdrive_verified_sha = false;
        let mut chosen_gdrive_profile: Option<String> = None;
        let mut verified_single_part_checksum = false;
        let storage_class_label = matches!(self.cfg.backend.kind, BackendKind::R2 | BackendKind::S3)
            .then(|| spec.storage_class.as_s3_str().to_string());
        let e_tag = match self.inner.as_ref() {
            BackendImpl::Gdrive(router) => {
                if spec.conflict_policy != ConflictPolicy::Overwrite {
                    return Err(SwapError::refused(format!(
                        "put {key}: conditional create is not supported on Google Drive"
                    )));
                }
                let (prof, gd) = router.select_for_upload(spec.pinned_profile).await?;
                let uploaded = gd
                    .put_file(local_path, key, expected_sha256, expected_bytes, content_type)
                    .await?;
                gdrive_verified_sha = uploaded
                    .sha256
                    .as_deref()
                    .map(|s| s.eq_ignore_ascii_case(expected_sha256))
                    .unwrap_or(false);
                chosen_gdrive_profile = Some(prof);
                uploaded.md5
            }
            BackendImpl::ObjectStore(store) => {
                self.ensure_local_key_nofollow(key)?;
                let obj_path = ObjPath::from(key);
                let mut attrs = Attributes::new();
                if self.cfg.backend.kind != BackendKind::Local {
                    attrs.insert(Attribute::ContentType, content_type.to_string().into());
                    attrs.insert(
                        Attribute::Metadata("sha256".into()),
                        expected_sha256.to_string().into(),
                    );
                    if let Some(ref sc) = storage_class_label {
                        attrs.insert(Attribute::StorageClass, sc.clone().into());
                    }
                }

                let thresh = if self.cfg.backend.kind == BackendKind::Local
                    && spec.conflict_policy != ConflictPolicy::Overwrite
                {
                    (256u64 << 20).max(self.tuning.multipart_threshold_bytes)
                } else {
                    self.tuning.multipart_threshold_bytes
                };
                if expected_bytes < thresh || expected_bytes == 0 {
                    let p = local_path.to_path_buf();
                    let data = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                        let (mut f, _) = open_file_nofollow_walk(&p)?;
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
                    let upload_sha = hex::encode(Sha256::digest(&data));
                    if !upload_sha.eq_ignore_ascii_case(expected_sha256) {
                        return Err(SwapError::remote(format!(
                            "put {key}: file content changed before upload (sha256 mismatch)"
                        )));
                    }
                    if let Some(ref lim) = self.limiter {
                        lim.acquire(data.len()).await;
                    }
                    let mode = if spec.conflict_policy == ConflictPolicy::Overwrite {
                        PutMode::Overwrite
                    } else {
                        PutMode::Create
                    };
                    let opts = PutOptions {
                        mode,
                        attributes: attrs,
                        ..PutOptions::default()
                    };
                    match store
                        .put_opts(&obj_path, PutPayload::from_bytes(Bytes::from(data)), opts)
                        .await
                    {
                        Ok(res) => {
                            if self.cfg.backend.kind != BackendKind::Local
                                && self.cfg.transfer.verify_after_put == VerifyAfterPut::Checksum
                                && res.e_tag.is_some()
                            {
                                verified_single_part_checksum = true;
                            }
                            res.e_tag
                        }
                        Err(ref e)
                            if spec.conflict_policy != ConflictPolicy::Overwrite
                                && is_conditional_create_conflict_err(e) =>
                        {
                            return self
                                .handle_already_exists(
                                    key,
                                    expected_sha256,
                                    expected_bytes,
                                    spec.conflict_policy,
                                    storage_class_label,
                                )
                                .await;
                        }
                        Err(e) => return Err(SwapError::remote(format!("put {key}: {e}"))),
                    }
                } else if spec.conflict_policy != ConflictPolicy::Overwrite {
                    let Some(ref direct) = self.s3_direct else {
                        return Err(SwapError::refused(format!(
                            "put {key}: conditional create multipart upload is only supported on native S3/R2 (or files < 256MiB on local backend)"
                        )));
                    };
                    match self
                        .put_multipart_create_only_s3(
                            direct,
                            local_path,
                            key,
                            expected_sha256,
                            expected_bytes,
                            attrs,
                            &mut used_sigv4_multipart,
                        )
                        .await?
                    {
                        MultipartCreateOutcome::Created(etag) => etag,
                        MultipartCreateOutcome::AlreadyExists => {
                            return self
                                .handle_already_exists(
                                    key,
                                    expected_sha256,
                                    expected_bytes,
                                    spec.conflict_policy,
                                    storage_class_label,
                                )
                                .await;
                        }
                    }
                } else {
                    let min_chunk = if self.cfg.backend.kind == BackendKind::Local {
                        64 << 10
                    } else {
                        5 << 20
                    };
                    let chunk = self.tuning.multipart_chunk_bytes.max(min_chunk);
                    let part_conc = self.tuning.multipart_part_concurrency.clamp(1, 32);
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

                    let (src_file_raw, _) = open_file_nofollow_walk(local_path)?;
                    let src_file = Arc::new(src_file_raw);
                    let st_before = src_file.metadata()?;
                    let spawn_read = |sf: Arc<File>, off: u64, len: usize| {
                        tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                            let mut b = vec![0u8; len];
                            sf.read_exact_at(&mut b, off)?;
                            Ok(b)
                        })
                    };
                    let mut offset = 0u64;
                    let prefetch_depth = part_conc.clamp(1, 2);
                    let mut read_queue: VecDeque<tokio::task::JoinHandle<Result<Vec<u8>>>> =
                        VecDeque::with_capacity(prefetch_depth);
                    while read_queue.len() < prefetch_depth && offset < expected_bytes {
                        let len = (expected_bytes - offset).min(chunk) as usize;
                        let off = offset;
                        offset += len as u64;
                        read_queue.push_back(spawn_read(src_file.clone(), off, len));
                    }
                    let mut in_flight: FuturesUnordered<
                        tokio::task::JoinHandle<std::result::Result<(), object_store::Error>>,
                    > = FuturesUnordered::new();
                    let mut upload_err: Option<anyhow::Error> = None;
                    let mut upload_sha = Sha256::new();

                    while let Some(read_handle) = read_queue.pop_front() {
                        while read_queue.len() < prefetch_depth && offset < expected_bytes {
                            let len = (expected_bytes - offset).min(chunk) as usize;
                            let off = offset;
                            offset += len as u64;
                            read_queue.push_back(spawn_read(src_file.clone(), off, len));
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
                        upload_sha.update(&buf);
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
                        let got_sha = hex::encode(upload_sha.finalize());
                        if crate::apfs::stat_identity(&st_after)
                            != crate::apfs::stat_identity(&st_before)
                            || !got_sha.eq_ignore_ascii_case(expected_sha256)
                        {
                            upload_err = Some(SwapError::remote(format!(
                                "put {key}: local file mutated during multipart upload (sha256 mismatch)"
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
                if spec.conflict_policy != ConflictPolicy::Overwrite {
                    return Err(SwapError::refused(format!(
                        "put {key}: conditional create requires transfer.engine = \"native\""
                    )));
                }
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

        self.verify_put_receipt(
            key,
            expected_sha256,
            expected_bytes,
            e_tag,
            storage_class_label,
            false,
            chosen_gdrive_profile,
            gdrive_verified_sha,
            verified_single_part_checksum,
            used_sigv4_multipart,
        )
        .await
    }

    async fn abort_multipart_or_record(
        &self,
        mp_s3: &AmazonS3,
        obj_path: &ObjPath,
        key: &str,
        upload_id: &str,
    ) {
        let uid = upload_id.to_string();
        if let Err(abort_err) = mp_s3.abort_multipart(obj_path, &uid).await {
            let _ = crate::stub::append_journal(
                &self.journal_path,
                &serde_json::json!({
                    "at": crate::stub::now_iso(),
                    "op": "multipart-abort-failed",
                    "object_key": key,
                    "upload_id": upload_id,
                    "error": abort_err.to_string(),
                }),
            );
        }
    }

    /// Retry aborting a previously failed multipart upload during crash reconciliation.
    pub async fn abort_multipart_by_id(&self, key: &str, upload_id: &str) -> Result<()> {
        let Some(ref direct) = self.s3_direct else {
            return Ok(());
        };
        let mp_s3 = direct
            .multipart_signer
            .as_ref()
            .unwrap_or(&direct.signer);
        let obj_path = ObjPath::from(key);
        let uid = upload_id.to_string();
        match mp_s3.abort_multipart(&obj_path, &uid).await {
            Ok(()) => Ok(()),
            Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) if e.to_string().contains("NoSuchUpload") => Ok(()),
            Err(e) => Err(SwapError::remote(format!(
                "abort_multipart {key} ({upload_id}): {e}"
            ))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn put_multipart_create_only_s3(
        &self,
        direct: &S3Direct,
        local_path: &Path,
        key: &str,
        expected_sha256: &str,
        expected_bytes: u64,
        attrs: Attributes,
        used_sigv4_multipart: &mut bool,
    ) -> Result<MultipartCreateOutcome> {
        let obj_path = ObjPath::from(key);
        let chunk = self.tuning.multipart_chunk_bytes.max(5 << 20);
        let part_conc = self.tuning.multipart_part_concurrency.clamp(1, 32);
        let mp_opts = PutMultipartOptions {
            attributes: attrs,
            ..PutMultipartOptions::default()
        };
        let mp_s3 = match &direct.multipart_signer {
            Some(s) => {
                *used_sigv4_multipart = true;
                s.clone()
            }
            None => direct.signer.clone(),
        };
        let upload_id = mp_s3
            .create_multipart_opts(&obj_path, mp_opts)
            .await
            .map_err(|e| SwapError::remote(format!("put_multipart init {key}: {e}")))?;

        let (src_file_raw, _) = open_file_nofollow_walk(local_path)?;
        let src_file = Arc::new(src_file_raw);
        let st_before = src_file.metadata()?;
        let spawn_read = |sf: Arc<File>, off: u64, len: usize| {
            tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                let mut b = vec![0u8; len];
                sf.read_exact_at(&mut b, off)?;
                Ok(b)
            })
        };
        let mut offset = 0u64;
        let mut next_part_idx = 0usize;
        let prefetch_depth = part_conc.clamp(1, 2);
        let mut read_queue: VecDeque<(usize, tokio::task::JoinHandle<Result<Vec<u8>>>)> =
            VecDeque::with_capacity(prefetch_depth);
        while read_queue.len() < prefetch_depth && offset < expected_bytes {
            let len = (expected_bytes - offset).min(chunk) as usize;
            let off = offset;
            let idx = next_part_idx;
            offset += len as u64;
            next_part_idx += 1;
            read_queue.push_back((idx, spawn_read(src_file.clone(), off, len)));
        }
        let mut in_flight: FuturesUnordered<
            tokio::task::JoinHandle<(usize, std::result::Result<PartId, object_store::Error>)>,
        > = FuturesUnordered::new();
        let mut completed_parts: Vec<(usize, PartId)> = Vec::new();
        let mut upload_err: Option<anyhow::Error> = None;
        let mut upload_sha = Sha256::new();

        while let Some((part_idx, read_handle)) = read_queue.pop_front() {
            while read_queue.len() < prefetch_depth && offset < expected_bytes {
                let len = (expected_bytes - offset).min(chunk) as usize;
                let off = offset;
                let idx = next_part_idx;
                offset += len as u64;
                next_part_idx += 1;
                read_queue.push_back((idx, spawn_read(src_file.clone(), off, len)));
            }
            while in_flight.len() >= part_conc {
                match in_flight.try_next().await {
                    Ok(Some((idx, Ok(pid)))) => completed_parts.push((idx, pid)),
                    Ok(Some((_, Err(e)))) => {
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
            upload_sha.update(&buf);
            if let Some(ref lim) = self.limiter {
                lim.acquire(buf.len()).await;
            }
            let s3c = mp_s3.clone();
            let op_c = obj_path.clone();
            let uid_c = upload_id.clone();
            in_flight.push(tokio::spawn(async move {
                let r = s3c
                    .put_part(&op_c, &uid_c, part_idx, PutPayload::from_bytes(Bytes::from(buf)))
                    .await;
                (part_idx, r)
            }));
        }

        if upload_err.is_none() {
            while let Some(res) = in_flight.try_next().await.transpose() {
                match res {
                    Ok((idx, Ok(pid))) => completed_parts.push((idx, pid)),
                    Ok((_, Err(e))) => {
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
            let got_sha = hex::encode(upload_sha.finalize());
            if crate::apfs::stat_identity(&st_after) != crate::apfs::stat_identity(&st_before)
                || !got_sha.eq_ignore_ascii_case(expected_sha256)
            {
                upload_err = Some(SwapError::remote(format!(
                    "put {key}: local file mutated during multipart upload (sha256 mismatch)"
                )));
            }
        }

        if let Some(err) = upload_err {
            self.abort_multipart_or_record(&mp_s3, &obj_path, key, &upload_id)
                .await;
            return Err(err);
        }

        completed_parts.sort_by_key(|(idx, _)| *idx);
        let xml_body = build_complete_multipart_xml(&completed_parts);
        let sign_opts = SignedUrlOptions::default()
            .with_query([("uploadId", upload_id.as_str())])
            .with_signed_header(
                http::header::IF_NONE_MATCH,
                http::HeaderValue::from_static("*"),
            );
        let complete_url = mp_s3
            .signed_url_opts(
                http::Method::POST,
                &obj_path,
                Duration::from_secs(300),
                &sign_opts,
            )
            .await
            .map_err(|e| SwapError::remote(format!("sign complete_multipart {key}: {e}")))?;

        let resp = self
            .send_direct_with_retry(
                || {
                    direct
                        .http
                        .post(complete_url.as_str())
                        .header("If-None-Match", "*")
                        .header("Content-Type", "application/xml")
                        .body(xml_body.clone())
                },
                &format!("complete_multipart {key}"),
            )
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => {
                self.abort_multipart_or_record(&mp_s3, &obj_path, key, &upload_id)
                    .await;
                return Err(e);
            }
        };
        let status = resp.status();
        if status == reqwest::StatusCode::PRECONDITION_FAILED
            || status == reqwest::StatusCode::NOT_MODIFIED
            || status == reqwest::StatusCode::CONFLICT
        {
            self.abort_multipart_or_record(&mp_s3, &obj_path, key, &upload_id)
                .await;
            return Ok(MultipartCreateOutcome::AlreadyExists);
        }
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            self.abort_multipart_or_record(&mp_s3, &obj_path, key, &upload_id)
                .await;
            return Err(SwapError::remote(format!(
                "put_multipart complete {key}: HTTP {} {}",
                status.as_u16(),
                err_body.trim()
            )));
        }
        let header_etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let body_text = resp.text().await.unwrap_or_default();
        // Per S3 CompleteMultipartUpload spec, HTTP 200 OK can still carry an `<Error>` XML body.
        if body_text.contains("<Error>") {
            let code = xml_tag_text(&body_text, "Code").unwrap_or_default();
            self.abort_multipart_or_record(&mp_s3, &obj_path, key, &upload_id)
                .await;
            if code == "PreconditionFailed" || code == "ConditionalRequestConflict" {
                return Ok(MultipartCreateOutcome::AlreadyExists);
            }
            return Err(SwapError::remote(format!(
                "put_multipart complete {key}: HTTP 200 S3 error {code}: {}",
                body_text.trim()
            )));
        }
        let etag = xml_tag_text(&body_text, "ETag").or(header_etag);
        Ok(MultipartCreateOutcome::Created(etag))
    }

    async fn handle_already_exists(
        &self,
        key: &str,
        expected_sha256: &str,
        expected_bytes: u64,
        policy: ConflictPolicy,
        fallback_storage_class: Option<String>,
    ) -> Result<PutReceipt> {
        if policy == ConflictPolicy::FailConflict {
            return Err(SwapError::conflict(format!(
                "immutable object already exists at {key} (If-None-Match: * returned 412)"
            )));
        }
        // Content-addressed key: verify existing remote object size, metadata, AND actual
        // cryptographic body SHA-256 via streaming readback so mutable metadata headers can
        // never mask corrupt same-size bytes.
        let (meta, meta_sha) = self
            .head_with_sha256(key)
            .await?
            .ok_or_else(|| SwapError::conflict(format!("put {key}: 412 AlreadyExists but HEAD returned missing")))?;
        if meta.size != expected_bytes {
            return Err(SwapError::conflict(format!(
                "CAS integrity conflict on {key}: remote size {} != expected {expected_bytes}",
                meta.size
            )));
        }
        if let Some(ref remote_sha) = meta_sha {
            if !remote_sha.eq_ignore_ascii_case(expected_sha256) {
                return Err(SwapError::conflict(format!(
                    "CAS integrity conflict on {key}: remote x-amz-meta-sha256 {} != expected {}",
                    &remote_sha[..12.min(remote_sha.len())],
                    &expected_sha256[..12.min(expected_sha256.len())]
                )));
            }
        }
        let (got_sha, got_len) = self
            .readback_sha256_on_profile(key, Some(expected_bytes), None)
            .await?;
        if got_len != expected_bytes || !got_sha.eq_ignore_ascii_case(expected_sha256) {
            return Err(SwapError::conflict(format!(
                "CAS integrity conflict on {key}: readback {got_len}B {} != expected {expected_bytes}B {}",
                &got_sha[..12.min(got_sha.len())],
                &expected_sha256[..12.min(expected_sha256.len())]
            )));
        }
        Ok(PutReceipt {
            key: key.to_string(),
            bytes: expected_bytes,
            verified_mode: "existing_readback_sha".to_string(),
            e_tag: meta.e_tag,
            storage_class: meta.storage_class.or(fallback_storage_class),
            already_existed: true,
            gdrive_profile: meta.gdrive_profile,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_put_receipt(
        &self,
        key: &str,
        expected_sha256: &str,
        expected_bytes: u64,
        e_tag: Option<String>,
        storage_class: Option<String>,
        already_existed: bool,
        chosen_gdrive_profile: Option<String>,
        gdrive_verified_sha: bool,
        verified_single_part_checksum: bool,
        used_sigv4_multipart: bool,
    ) -> Result<PutReceipt> {
        // Post-PUT verification per drive policy.
        // Google Drive already verifies size + server-computed sha256Checksum in the upload response.
        let mode_label = if matches!(self.inner.as_ref(), BackendImpl::Gdrive(_))
            && self.cfg.transfer.verify_after_put != VerifyAfterPut::ReadbackSha
        {
            if gdrive_verified_sha {
                "gdrive_sha256"
            } else {
                "gdrive_size"
            }
        } else {
            match self.cfg.transfer.verify_after_put {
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
                    if verified_single_part_checksum {
                        // Single-part PutObject already sent `x-amz-checksum-sha256` and exact
                        // `Content-Length`, verified server-side before returning 200 + ETag.
                        "checksum_sha256"
                    } else {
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
                }
                VerifyAfterPut::ReadbackSha => {
                    let (got_sha, got_len) = self
                        .readback_sha256_on_profile(
                            key,
                            Some(expected_bytes),
                            chosen_gdrive_profile.as_deref(),
                        )
                        .await?;
                    if got_len != expected_bytes || got_sha != expected_sha256 {
                        return Err(SwapError::remote(format!(
                            "readback verify {key}: got {got_len}B {} != expected {expected_bytes}B {}",
                            &got_sha[..12],
                            &expected_sha256[..12.min(expected_sha256.len())]
                        )));
                    }
                    "readback_sha"
                }
            }
        };

        Ok(PutReceipt {
            key: key.to_string(),
            bytes: expected_bytes,
            verified_mode: mode_label.to_string(),
            e_tag,
            storage_class,
            already_existed,
            gdrive_profile: chosen_gdrive_profile,
        })
    }

    /// Fetch a bounded remote object (e.g. an immutable JSON manifest) strictly read-only
    /// in a single GET round-trip with a hard streaming byte ceiling (`max_bytes`).
    pub async fn get_bytes_bounded(
        &self,
        key: &str,
        max_bytes: u64,
        profile_hint: Option<&str>,
    ) -> Result<Bytes> {
        let deadline = self.deadline_for(max_bytes);
        let fut = async {
            match self.inner.as_ref() {
                BackendImpl::ObjectStore(store) => {
                    self.ensure_local_key_nofollow(key)?;
                    let path = ObjPath::from(key);
                    let res = store.get(&path).await.map_err(|e| match e {
                        object_store::Error::NotFound { .. } => SwapError::missing(key),
                        other => SwapError::remote(format!("get {key}: {other}")),
                    })?;
                    if res.meta.size > max_bytes {
                        return Err(SwapError::refused(format!(
                            "remote object {key} ({} B) exceeds max_bytes limit ({max_bytes} B)",
                            res.meta.size
                        )));
                    }
                    let mut out = Vec::with_capacity(res.meta.size.min(max_bytes).min(4 << 20) as usize);
                    let mut stream = res.into_stream();
                    while let Some(chunk) = stream
                        .try_next()
                        .await
                        .map_err(|e| SwapError::remote(format!("read {key}: {e}")))?
                    {
                        if (out.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
                            return Err(SwapError::refused(format!(
                                "remote object {key} stream exceeded max_bytes limit ({max_bytes} B)"
                            )));
                        }
                        if let Some(ref lim) = self.limiter {
                            lim.acquire(chunk.len()).await;
                        }
                        out.extend_from_slice(&chunk);
                    }
                    Ok(Bytes::from(out))
                }
                BackendImpl::Gdrive(pool) => {
                    let cands = pool.read_candidates(profile_hint).await?;
                    for (_, gd) in cands {
                        if let Some(m) = gd.head(key).await? {
                            if m.size > max_bytes {
                                return Err(SwapError::refused(format!(
                                    "remote object {key} ({} B) exceeds max_bytes limit ({max_bytes} B)",
                                    m.size
                                )));
                            }
                            return gd.get_exact_range(key, 0, m.size).await;
                        }
                    }
                    Err(SwapError::missing(key))
                }
                BackendImpl::Rclone { .. } => Err(SwapError::refused(
                    "direct bounded object fetch requires transfer.engine = \"native\"",
                )),
            }
        };
        tokio::time::timeout(deadline, fut)
            .await
            .map_err(|_| SwapError::remote(format!("get {key}: timed out after {}s", deadline.as_secs())))?
    }

    pub fn supports_range_read(&self) -> bool {
        matches!(
            self.inner.as_ref(),
            BackendImpl::ObjectStore(_) | BackendImpl::Gdrive(_)
        )
    }

    /// Fetch an exact byte range `[start, start + length)` into memory using HTTP Range (or local pread).
    pub async fn get_exact_range_on_profile(
        &self,
        key: &str,
        start: u64,
        length: u64,
        profile_hint: Option<&str>,
    ) -> Result<Bytes> {
        if length == 0 {
            return Ok(Bytes::new());
        }
        let end = start.saturating_add(length);
        let deadline = self.deadline_for(length);
        let fut = async {
            match self.inner.as_ref() {
                BackendImpl::ObjectStore(store) => {
                    self.ensure_local_key_nofollow(key)?;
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
                BackendImpl::Gdrive(pool) => {
                    let cands = pool.read_candidates(profile_hint).await?;
                    let mut last_missing = None;
                    for (_, gd) in cands {
                        match gd.get_exact_range(key, start, length).await {
                            Ok(data) => {
                                if let Some(ref lim) = self.limiter {
                                    lim.acquire(data.len()).await;
                                }
                                return Ok(data);
                            }
                            Err(e) if matches!(e.downcast_ref::<SwapError>(), Some(SwapError::Missing(_))) => {
                                last_missing = Some(e);
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    Err(last_missing.unwrap_or_else(|| SwapError::missing(key)))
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
        self.readback_sha256_on_profile(key, hint_bytes, None).await
    }

    pub async fn readback_sha256_on_profile(
        &self,
        key: &str,
        hint_bytes: Option<u64>,
        profile_hint: Option<&str>,
    ) -> Result<(String, u64)> {
        let deadline = self.deadline_for(hint_bytes.unwrap_or(100 << 20));
        let fut = async {
            match self.inner.as_ref() {
                BackendImpl::ObjectStore(store) => {
                    self.ensure_local_key_nofollow(key)?;
                    let path = ObjPath::from(key);
                    let res = store.get(&path).await.map_err(|e| match e {
                        object_store::Error::NotFound { .. } => SwapError::missing(key),
                        other => SwapError::remote(format!("get {key}: {other}")),
                    })?;
                    if let Some(limit) = hint_bytes {
                        if res.meta.size > limit {
                            return Err(SwapError::remote(format!(
                                "readback {key}: remote size {} exceeds expected {limit}",
                                res.meta.size
                            )));
                        }
                    }
                    let mut stream = res.into_stream();
                    let mut hasher = Sha256::new();
                    let mut total = 0u64;
                    while let Some(chunk) = stream
                        .try_next()
                        .await
                        .map_err(|e| SwapError::remote(format!("stream {key}: {e}")))?
                    {
                        if let Some(limit) = hint_bytes {
                            if total.saturating_add(chunk.len() as u64) > limit {
                                return Err(SwapError::remote(format!(
                                    "readback {key}: stream exceeded expected size {limit}"
                                )));
                            }
                        }
                        if let Some(ref lim) = self.limiter {
                            lim.acquire(chunk.len()).await;
                        }
                        hasher.update(&chunk);
                        total += chunk.len() as u64;
                    }
                    Ok((hex::encode(hasher.finalize()), total))
                }
                BackendImpl::Gdrive(pool) => {
                    let cands = pool.read_candidates(profile_hint).await?;
                    let mut last_missing = None;
                    for (_, gd) in cands {
                        match gd.readback_sha256(key).await {
                            Ok(res) => return Ok(res),
                            Err(e) if matches!(e.downcast_ref::<SwapError>(), Some(SwapError::Missing(_))) => {
                                last_missing = Some(e);
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    Err(last_missing.unwrap_or_else(|| SwapError::missing(key)))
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

    /// Download a small/medium object (`<= 64 MiB`) directly into an in-memory `Bytes` buffer
    /// (zero temp file write/read/unlink) when backed by `ObjectStore`.
    pub async fn get_bytes_in_memory(
        &self,
        key: &str,
        hint_bytes: Option<u64>,
    ) -> Result<Option<Bytes>> {
        let BackendImpl::ObjectStore(store) = self.inner.as_ref() else {
            return Ok(None);
        };
        self.ensure_local_key_nofollow(key)?;
        let Some(limit) = hint_bytes else {
            return Ok(None);
        };
        if limit > (64 << 20) || limit >= self.tuning.range_download_threshold_bytes {
            return Ok(None);
        }
        let deadline = self.deadline_for(limit);
        let path = ObjPath::from(key);
        let fut = async {
            let res = store.get(&path).await.map_err(|e| match e {
                object_store::Error::NotFound { .. } => SwapError::missing(key),
                other => SwapError::remote(format!("get {key}: {other}")),
            })?;
            if res.meta.size > limit {
                return Err(SwapError::remote(format!(
                    "get {key}: remote size {} exceeds expected {limit}",
                    res.meta.size
                )));
            }
            let mut out = Vec::with_capacity(res.meta.size.min(limit) as usize);
            let mut stream = res.into_stream();
            while let Some(chunk) = stream
                .try_next()
                .await
                .map_err(|e| SwapError::remote(format!("stream {key}: {e}")))?
            {
                if (out.len() as u64).saturating_add(chunk.len() as u64) > limit {
                    return Err(SwapError::remote(format!(
                        "get {key}: stream exceeded expected size {limit}"
                    )));
                }
                if let Some(ref lim) = self.limiter {
                    lim.acquire(chunk.len()).await;
                }
                out.extend_from_slice(&chunk);
            }
            Ok::<Bytes, anyhow::Error>(Bytes::from(out))
        };
        let bytes = tokio::time::timeout(deadline, fut)
            .await
            .map_err(|_| SwapError::remote(format!("get {key}: timed out")))??;
        Ok(Some(bytes))
    }

    /// Download `key` directly into an already-open file descriptor (created via descriptor-pinned
    /// `openat(O_CREAT|O_EXCL|O_NOFOLLOW)`), enforcing a hard `hint_bytes` ceiling and returning
    /// `(sha256, bytes)`. Zero path re-resolution occurs inside the destination tree.
    pub async fn get_to_open_file_on_profile(
        &self,
        key: &str,
        out_file: File,
        hint_bytes: Option<u64>,
        work_dir: &Path,
        profile_hint: Option<&str>,
    ) -> Result<(String, u64)> {
        if matches!(self.inner.as_ref(), BackendImpl::ObjectStore(_)) {
            let deadline = self.deadline_for(hint_bytes.unwrap_or(100 << 20));
            let fut = self.get_object_store_to_file(key, out_file, hint_bytes);
            return tokio::time::timeout(deadline, fut)
                .await
                .map_err(|_| SwapError::remote(format!("get {key}: timed out")))?;
        }
        let tmp_part = work_dir.join(format!("obj-{}.part", uuid::Uuid::new_v4().simple()));
        let (sha, len) = self
            .get_to_part_on_profile(key, &tmp_part, hint_bytes, profile_hint)
            .await?;
        let res = tokio::task::spawn_blocking(move || -> Result<()> {
            let mut src = open_nofollow_readonly(&tmp_part)?;
            let mut dst = out_file;
            std::io::copy(&mut src, &mut dst)?;
            dst.flush()?;
            let _ = fs::remove_file(&tmp_part);
            Ok(())
        })
        .await?;
        res?;
        Ok((sha, len))
    }

    async fn get_object_store_to_file(
        &self,
        key: &str,
        mut out_file: File,
        hint_bytes: Option<u64>,
    ) -> Result<(String, u64)> {
        let BackendImpl::ObjectStore(store) = self.inner.as_ref() else {
            return Err(SwapError::refused("expected ObjectStore backend"));
        };
        self.ensure_local_key_nofollow(key)?;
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
        let thresh = self.tuning.range_download_threshold_bytes;
        let r_conc = self.tuning.range_download_concurrency.clamp(1, 32);

        if total_size >= thresh && r_conc > 1 {
            let min_rchunk = if self.cfg.backend.kind == BackendKind::Local {
                64 << 10
            } else {
                2 << 20
            };
            let chunk = crate::config::adaptive_range_chunk_size(
                total_size,
                self.tuning.range_download_chunk_bytes,
                r_conc,
                min_rchunk,
            );
            out_file.set_len(total_size)?;
            let file_arc = Arc::new(out_file);
            let mut tasks = FuturesUnordered::new();
            let mut sha = Sha256::new();
            let mut next_hash_off = 0u64;
            let mut pending: std::collections::BTreeMap<u64, Bytes> =
                std::collections::BTreeMap::new();
            let mut off = 0u64;
            let spawn_range = |off: u64, end: u64| {
                let st = store.clone();
                let p = path.clone();
                let fa = file_arc.clone();
                let lim = self.limiter.clone();
                let rsem = self.range_sem.clone();
                let key_s = key.to_string();
                tokio::spawn(async move {
                    let _permit = rsem
                        .acquire_owned()
                        .await
                        .map_err(|_| SwapError::remote("range semaphore closed"))?;
                    let b = st.get_range(&p, off..end).await.map_err(|e| match e {
                        object_store::Error::NotFound { .. } => SwapError::missing(&key_s),
                        other => SwapError::remote(format!("range {key_s} {off}..{end}: {other}")),
                    })?;
                    let want = (end - off) as usize;
                    if b.len() != want {
                        return Err(SwapError::remote(format!(
                            "short range on {key_s} {off}..{end}: got {} != {want}",
                            b.len()
                        )));
                    }
                    if let Some(ref l) = lim {
                        l.acquire(b.len()).await;
                    }
                    let b_write = b.clone();
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        fa.write_all_at(&b_write, off)?;
                        Ok(())
                    })
                    .await??;
                    Ok::<(u64, Bytes), anyhow::Error>((off, b))
                })
            };
            while off < total_size && tasks.len() < r_conc {
                let end = (off + chunk).min(total_size);
                tasks.push(spawn_range(off, end));
                off = end;
            }
            while !tasks.is_empty() {
                if let Some(res) = tasks.try_next().await? {
                    let (chunk_off, chunk_bytes) = res?;
                    pending.insert(chunk_off, chunk_bytes);
                    if off < total_size && tasks.len() < r_conc {
                        let end = (off + chunk).min(total_size);
                        tasks.push(spawn_range(off, end));
                        off = end;
                    }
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
            if let Some(limit) = hint_bytes {
                if res.meta.size > limit {
                    return Err(SwapError::remote(format!(
                        "get {key}: remote size {} exceeds expected {limit}",
                        res.meta.size
                    )));
                }
            }
            let mut stream = res.into_stream();
            let mut sha = Sha256::new();
            let mut total = 0u64;
            while let Some(chunk) = stream
                .try_next()
                .await
                .map_err(|e| SwapError::remote(format!("stream {key}: {e}")))?
            {
                if let Some(limit) = hint_bytes {
                    if total.saturating_add(chunk.len() as u64) > limit {
                        return Err(SwapError::remote(format!(
                            "get {key}: stream exceeded expected size {limit}"
                        )));
                    }
                }
                if let Some(ref lim) = self.limiter {
                    lim.acquire(chunk.len()).await;
                }
                out_file.write_all(&chunk)?;
                sha.update(&chunk);
                total += chunk.len() as u64;
            }
            out_file.flush()?;
            Ok((hex::encode(sha.finalize()), total))
        }
    }

    /// Download `key` to `dest_part` using parallel HTTP `Range` GETs for large files,
    /// fsyncing, and returning `(sha256, bytes)`.
    pub async fn get_to_part_on_profile(
        &self,
        key: &str,
        dest_part: &Path,
        hint_bytes: Option<u64>,
        profile_hint: Option<&str>,
    ) -> Result<(String, u64)> {
        if let Some(parent) = dest_part.parent() {
            fs::create_dir_all(parent)?;
        }
        let deadline = self.deadline_for(hint_bytes.unwrap_or(100 << 20));
        let fut = self.get_to_part_inner(key, dest_part, hint_bytes, profile_hint);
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
        profile_hint: Option<&str>,
    ) -> Result<(String, u64)> {
        match self.inner.as_ref() {
            BackendImpl::ObjectStore(store) => {
                self.ensure_local_key_nofollow(key)?;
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
                let thresh = self.tuning.range_download_threshold_bytes;
                let r_conc = self.tuning.range_download_concurrency.clamp(1, 32);

                if total_size >= thresh && r_conc > 1 {
                    let min_rchunk = if self.cfg.backend.kind == BackendKind::Local {
                        64 << 10
                    } else {
                        2 << 20
                    };
                    let chunk = crate::config::adaptive_range_chunk_size(
                        total_size,
                        self.tuning.range_download_chunk_bytes,
                        r_conc,
                        min_rchunk,
                    );
                    let f = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(dest_part)?;
                    f.set_len(total_size)?;
                    let file_arc = Arc::new(f);
                    let mut tasks = FuturesUnordered::new();
                    let mut sha = Sha256::new();
                    let mut next_hash_off = 0u64;
                    let mut pending: std::collections::BTreeMap<u64, Bytes> =
                        std::collections::BTreeMap::new();
                    let mut off = 0u64;
                    let spawn_range = |off: u64, end: u64| {
                        let st = store.clone();
                        let p = path.clone();
                        let fa = file_arc.clone();
                        let lim = self.limiter.clone();
                        let rsem = self.range_sem.clone();
                        let key_s = key.to_string();
                        tokio::spawn(async move {
                            let _permit = rsem
                                .acquire_owned()
                                .await
                                .map_err(|e| SwapError::remote(format!("range semaphore: {e}")))?;
                            let bytes = st
                                .get_range(&p, off..end)
                                .await
                                .map_err(|e| SwapError::remote(format!("get_range {key_s} {off}..{end}: {e}")))?;
                            drop(_permit);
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
                        })
                    };

                    // Sliding window: keep `r_conc` range GETs saturated while hashing ordered
                    // chunks immediately in parallel and freeing completed buffers to bound RAM.
                    while off < total_size || !tasks.is_empty() {
                        while tasks.len() < r_conc && off < total_size {
                            let end = (off + chunk).min(total_size);
                            tasks.push(spawn_range(off, end));
                            off = end;
                        }
                        if let Some(res) = tasks.try_next().await? {
                            let (chunk_off, chunk_bytes) = res?;
                            pending.insert(chunk_off, chunk_bytes);
                            if off < total_size && tasks.len() < r_conc {
                                let end = (off + chunk).min(total_size);
                                tasks.push(spawn_range(off, end));
                                off = end;
                            }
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
                    if let Some(limit) = hint_bytes {
                        if res.meta.size > limit {
                            return Err(SwapError::remote(format!(
                                "get {key}: remote size {} exceeds expected {limit}",
                                res.meta.size
                            )));
                        }
                    }
                    let mut stream = res.into_stream();
                    let mut out = OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(dest_part)?;
                    let mut sha = Sha256::new();
                    let mut total = 0u64;
                    while let Some(chunk) = stream
                        .try_next()
                        .await
                        .map_err(|e| SwapError::remote(format!("stream {key}: {e}")))?
                    {
                        if let Some(limit) = hint_bytes {
                            if total.saturating_add(chunk.len() as u64) > limit {
                                return Err(SwapError::remote(format!(
                                    "get {key}: stream exceeded expected size {limit}"
                                )));
                            }
                        }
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
            BackendImpl::Gdrive(pool) => {
                let cands = pool.read_candidates(profile_hint).await?;
                let mut last_missing = None;
                for (_, gd) in cands {
                    match gd.get_to_part(key, dest_part, hint_bytes).await {
                        Ok(res) => return Ok(res),
                        Err(e) if matches!(e.downcast_ref::<SwapError>(), Some(SwapError::Missing(_))) => {
                            last_missing = Some(e);
                        }
                        Err(e) => return Err(e),
                    }
                }
                Err(last_missing.unwrap_or_else(|| SwapError::missing(key)))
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
                self.ensure_local_key_nofollow(key)?;
                let path = ObjPath::from(key);
                let b = store
                    .get_range(&path, start..end)
                    .await
                    .map_err(|e| SwapError::remote(format!("get_range {key}: {e}")))?;
                Ok(b.len())
            }
            BackendImpl::Gdrive(pool) => {
                let len = end.saturating_sub(start);
                let cands = pool.read_candidates(None).await?;
                let mut last_missing = None;
                for (_, gd) in cands {
                    match gd.get_exact_range(key, start, len).await {
                        Ok(b) => return Ok(b.len()),
                        Err(e) if matches!(e.downcast_ref::<SwapError>(), Some(SwapError::Missing(_))) => {
                            last_missing = Some(e);
                        }
                        Err(e) => return Err(e),
                    }
                }
                Err(last_missing.unwrap_or_else(|| SwapError::missing(key)))
            }
            BackendImpl::Rclone { .. } => {
                Err(SwapError::refused("get_range_bytes requires transfer.engine = \"native\""))
            }
        }
    }

    /// Permanently delete a temporary `_swapdrive_bench_tune_` probe object created by
    /// `swapdrive bench tune`. Structurally refuses any non-probe key so user data can never
    /// be deleted through SwapDrive.
    pub async fn delete_probe_object(&self, key: &str, profile_hint: Option<&str>) -> Result<()> {
        if !key.contains("_swapdrive_bench_tune_") {
            return Err(SwapError::refused(format!(
                "refused deleting non-probe remote object {key:?}"
            )));
        }
        match self.inner.as_ref() {
            BackendImpl::ObjectStore(store) => {
                self.ensure_local_key_nofollow(key)?;
                let path = ObjPath::from(key);
                match store.delete(&path).await {
                    Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
                    Err(e) => Err(SwapError::remote(format!("delete probe {key}: {e}"))),
                }
            }
            BackendImpl::Gdrive(router) => {
                let cands = router.read_candidates(profile_hint).await?;
                for (_, gd) in cands {
                    gd.delete_probe_key(key).await?;
                }
                Ok(())
            }
            BackendImpl::Rclone {
                bin, bucket, creds, ..
            } => {
                let target = format!("swapr2:{bucket}/{key}");
                let out = run_rclone(bin, creds, &["deletefile", &target], Duration::from_secs(60)).await?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if !stderr.contains("not found") && !stderr.contains("doesn't exist") {
                        return Err(SwapError::remote(format!(
                            "rclone deletefile probe {key}: {}",
                            stderr.trim()
                        )));
                    }
                }
                Ok(())
            }
        }
    }

    /// Generate a short-lived read-only SigV4 presigned GET URL directly via `AmazonS3`
    /// (or a Google Drive web viewer URL for `gdrive` backends).
    pub async fn presign_get_on_profile(
        cfg: &SwapConfig,
        key: &str,
        ttl_secs: u64,
        profile_hint: Option<&str>,
    ) -> Result<String> {
        if cfg.backend.kind == BackendKind::Local {
            return Err(SwapError::refused(
                "presigned URLs are only available for remote backends",
            ));
        }
        if cfg.backend.kind == BackendKind::Gdrive {
            let tuning = cfg.effective_transfer_tuning();
            let root_folder = cfg
                .backend
                .gdrive_root_folder
                .as_deref()
                .unwrap_or(crate::gdrive::DEFAULT_GDRIVE_ROOT_FOLDER);
            let profiles: Vec<String> = match profile_hint {
                Some(p) => vec![crate::gdrive::sanitize_profile_name(p)?],
                None => cfg.all_gdrive_profiles(),
            };
            let mut last_missing = None;
            for profile in profiles {
                let gd = crate::gdrive::GdriveClient::connect(
                    &profile,
                    root_folder,
                    &cfg.backend.bucket,
                    cfg.backend.gdrive_api_base.as_deref(),
                    None,
                    tuning.http2_only,
                    tuning.pool_max_idle_per_host,
                    cfg.transfer.connect_timeout_secs,
                    cfg.transfer.max_retries,
                    cfg.transfer.retry_backoff_ms,
                    tuning.multipart_chunk_bytes,
                    tuning.range_download_threshold_bytes,
                    tuning.range_download_chunk_bytes,
                    tuning.range_download_concurrency,
                )?;
                match gd.web_view_url(key).await {
                    Ok(u) => return Ok(u),
                    Err(e) if matches!(e.downcast_ref::<SwapError>(), Some(SwapError::Missing(_))) => {
                        last_missing = Some(e);
                    }
                    Err(e) => return Err(e),
                }
            }
            return Err(last_missing.unwrap_or_else(|| SwapError::missing(key)));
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
            .env_remove("RCLONE_CONFIG_SWAPR2_ACCESS_KEY_ID")
            .env_remove("RCLONE_CONFIG_SWAPR2_SECRET_ACCESS_KEY")
            .env_remove("RCLONE_CONFIG_SWAPR2_ENDPOINT")
            .env("RCLONE_CONFIG_SWAPR2_TYPE", "s3")
            .env("RCLONE_CONFIG_SWAPR2_PROVIDER", "Cloudflare")
            .env("RCLONE_CONFIG_SWAPR2_REGION", &region)
            .env("RCLONE_CONFIG_SWAPR2_NO_CHECK_BUCKET", "true")
            .env("RCLONE_CONFIG_SWAPR2_ENDPOINT", &ep)
            .env("RCLONE_CONFIG_SWAPR2_ACCESS_KEY_ID", &ak)
            .env("RCLONE_CONFIG_SWAPR2_SECRET_ACCESS_KEY", &sk)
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

fn is_conditional_create_conflict_err(err: &object_store::Error) -> bool {
    match err {
        object_store::Error::AlreadyExists { .. } | object_store::Error::Precondition { .. } => {
            true
        }
        other => {
            let msg = other.to_string();
            msg.contains("412")
                || msg.contains("PreconditionFailed")
                || msg.contains("ConditionalRequestConflict")
                || msg.contains("409 Conflict")
        }
    }
}

enum MultipartCreateOutcome {
    Created(Option<String>),
    AlreadyExists,
}

fn normalize_storage_class_label(raw: &str) -> Option<String> {
    let up = raw.trim().to_ascii_uppercase();
    if up.is_empty() {
        return None;
    }
    match up.as_str() {
        "STANDARD" => Some("STANDARD".to_string()),
        "STANDARD_IA" | "INFREQUENT_ACCESS" | "INFREQUENTACCESS" => {
            Some("STANDARD_IA".to_string())
        }
        _ => Some(up),
    }
}

fn xml_unescape(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    raw.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn xml_escape_text(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml_unescape(&xml[start..end]))
}

fn parse_list_objects_v2_xml(xml: &str) -> (Vec<ListedObject>, Option<String>) {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(s) = rest.find("<Contents>") {
        let after = &rest[s + "<Contents>".len()..];
        let Some(e) = after.find("</Contents>") else {
            break;
        };
        let block = &after[..e];
        if let Some(key) = xml_tag_text(block, "Key") {
            let size = xml_tag_text(block, "Size")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let e_tag = xml_tag_text(block, "ETag").filter(|s| !s.is_empty());
            let last_modified = xml_tag_text(block, "LastModified").filter(|s| !s.is_empty());
            let storage_class = xml_tag_text(block, "StorageClass")
                .as_deref()
                .and_then(normalize_storage_class_label);
            out.push(ListedObject {
                key,
                size,
                e_tag,
                last_modified,
                version_id: None,
                storage_class,
                gdrive_profile: None,
            });
        }
        rest = &after[e + "</Contents>".len()..];
    }
    let truncated = xml_tag_text(xml, "IsTruncated")
        .map(|s| s.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let next_token = if truncated {
        xml_tag_text(xml, "NextContinuationToken").filter(|s| !s.is_empty())
    } else {
        None
    };
    (out, next_token)
}

fn build_complete_multipart_xml(parts: &[(usize, PartId)]) -> String {
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (idx, pid) in parts {
        let part_num = idx + 1;
        let (etag, sha_opt) = if pid.content_id.contains("<e_tag>") {
            (
                xml_tag_text(&pid.content_id, "e_tag").unwrap_or_else(|| pid.content_id.clone()),
                xml_tag_text(&pid.content_id, "checksum_sha256"),
            )
        } else {
            (pid.content_id.clone(), None)
        };
        xml.push_str("<Part><PartNumber>");
        xml.push_str(&part_num.to_string());
        xml.push_str("</PartNumber><ETag>");
        xml.push_str(&xml_escape_text(&etag));
        xml.push_str("</ETag>");
        if let Some(sha) = sha_opt {
            xml.push_str("<ChecksumSHA256>");
            xml.push_str(&xml_escape_text(&sha));
            xml.push_str("</ChecksumSHA256>");
        }
        xml.push_str("</Part>");
    }
    xml.push_str("</CompleteMultipartUpload>");
    xml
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
