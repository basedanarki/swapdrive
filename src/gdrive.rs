use crate::apfs::open_nofollow_readonly;
use crate::auth::{expand_tilde, validate_https_endpoint};
use crate::error::SwapError;
use anyhow::{bail, Context, Result};
use bytes::{Bytes, BytesMut};
use futures::stream::FuturesUnordered;
use futures::TryStreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, RwLock, Semaphore};
use url::Url;
use uuid::Uuid;

pub const GDRIVE_SCOPE_FILE: &str = "https://www.googleapis.com/auth/drive.file";
pub const DEFAULT_GDRIVE_API_BASE: &str = "https://www.googleapis.com";
pub const DEFAULT_GDRIVE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const DEFAULT_GDRIVE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const DEFAULT_GDRIVE_ROOT_FOLDER: &str = "SwapDrive";
/// Google Drive enforces a ~750 GB / 24h per-account upload limit. Keep a 50 GiB safety cushion
/// when autobalancing across pooled accounts.
pub const GDRIVE_SOFT_DAILY_UPLOAD_CAP_BYTES: u64 = 700 * (1u64 << 30);
pub const SMALL_UPLOAD_LIMIT_BYTES: u64 = 8 << 20; // 8 MiB single-shot multipart; >8 MiB uses resumable chunks
const RESUMABLE_ALIGN_BYTES: u64 = 256 << 10; // Google Drive requires chunk sizes to be multiples of 256 KiB

/// Validate and normalize a Google Drive profile slug (`[a-z0-9_-]{1,48}`).
pub fn sanitize_profile_name(raw: &str) -> Result<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty()
        || s.len() > 48
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(SwapError::auth(format!(
            "invalid gdrive profile name {raw:?}; use 1-48 lowercase letters, digits, '-' or '_'"
        )));
    }
    Ok(s)
}

fn slugify_segment(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut prev_dash = true;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= max_len {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

/// Derive a clean local profile slug from a Google account email address,
/// reusing the existing profile name if that email is already logged in and
/// disambiguating collisions with domain or numeric suffixes.
pub fn derive_profile_from_email(
    email: Option<&str>,
    existing: &[GdriveProfileSummary],
) -> String {
    let used_names = |cand: &str| existing.iter().any(|p| p.profile == cand);
    if let Some(em) = email.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(found) = existing.iter().find(|p| {
            p.account_email
                .as_deref()
                .map(|e| e.eq_ignore_ascii_case(em))
                .unwrap_or(false)
        }) {
            return found.profile.clone();
        }
        let (local_raw, domain_raw) = em.split_once('@').unwrap_or((em, ""));
        let local = slugify_segment(local_raw, 36);
        let base = if local.is_empty() {
            "account".to_string()
        } else {
            local
        };
        if !used_names(&base) {
            return base;
        }
        let dom_label = domain_raw.split('.').next().unwrap_or("");
        let dom_slug = slugify_segment(dom_label, 14);
        if !dom_slug.is_empty() {
            let max_base = 47usize.saturating_sub(dom_slug.len());
            let with_dom = format!("{}-{dom_slug}", &base[..base.len().min(max_base)]);
            if !used_names(&with_dom) {
                return with_dom;
            }
        }
        for n in 2..1000u32 {
            let suffix = format!("-{n}");
            let max_base = 48usize.saturating_sub(suffix.len());
            let cand = format!("{}{suffix}", &base[..base.len().min(max_base)]);
            if !used_names(&cand) {
                return cand;
            }
        }
    }
    if !used_names("default") {
        return "default".to_string();
    }
    for n in 2..1000u32 {
        let cand = format!("account-{n}");
        if !used_names(&cand) {
            return cand;
        }
    }
    "default".to_string()
}

/// Resolve a user-supplied Google Drive selector that may be either a profile slug
/// (e.g. `work-ultra`) or an email address (e.g. `user@example.com`).
pub fn resolve_profile_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.contains('@') {
        let profiles = list_gdrive_profiles();
        if let Some(found) = profiles.iter().find(|p| {
            p.account_email
                .as_deref()
                .map(|e| e.eq_ignore_ascii_case(trimmed))
                .unwrap_or(false)
        }) {
            return Ok(found.profile.clone());
        }
        return Err(SwapError::auth(format!(
            "no logged-in Google Drive profile matches {trimmed:?}; run `swapdrive auth add gdrive` first"
        )));
    }
    sanitize_profile_name(trimmed)
}

pub fn gdrive_profiles_dir() -> PathBuf {
    expand_tilde("~/.config/swapdrive/gdrive")
}

pub fn gdrive_profile_path(profile: &str) -> Result<PathBuf> {
    let clean = sanitize_profile_name(profile)?;
    Ok(gdrive_profiles_dir().join(format!("{clean}.json")))
}

/// Persisted OAuth2 token store for one Google Drive profile (`chmod 0600`).
#[derive(Clone, Serialize, Deserialize)]
pub struct GdriveTokenFile {
    pub profile: String,
    #[serde(default)]
    pub account_email: Option<String>,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at_epoch: u64,
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default = "default_token_url")]
    pub token_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_usage_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_usage_in_drive_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_usage_in_trash_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_checked_at_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uploaded_24h_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uploaded_24h_window_start: Option<u64>,
}

impl std::fmt::Debug for GdriveTokenFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GdriveTokenFile")
            .field("profile", &self.profile)
            .field("account_email", &self.account_email)
            .field("scope", &self.scope)
            .field("expires_at_epoch", &self.expires_at_epoch)
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .finish()
    }
}

fn default_scope() -> String {
    GDRIVE_SCOPE_FILE.to_string()
}

fn default_token_url() -> String {
    DEFAULT_GDRIVE_TOKEN_URL.to_string()
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Strictly load a `0600` non-symlink Google Drive profile token file.
pub fn load_gdrive_token(profile: &str) -> Result<GdriveTokenFile> {
    let p = gdrive_profile_path(profile)?;
    let md = fs::symlink_metadata(&p).map_err(|_| {
        SwapError::auth(format!(
            "Google Drive profile {:?} is not logged in ({}). Run `swapdrive auth login gdrive --profile {}`",
            profile,
            p.display(),
            profile
        ))
    })?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(SwapError::auth(format!(
            "refused non-regular or symlinked gdrive token file {}",
            p.display()
        )));
    }
    let mode = md.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(SwapError::auth(format!(
            "gdrive token file {} must be chmod 0600 (found {:04o})",
            p.display(),
            mode
        )));
    }
    let txt = fs::read_to_string(&p)
        .with_context(|| format!("failed reading {}", p.display()))?;
    let tok: GdriveTokenFile = serde_json::from_str(&txt)
        .with_context(|| format!("invalid JSON in {}", p.display()))?;
    if tok.refresh_token.trim().is_empty() && tok.access_token.trim().is_empty() {
        return Err(SwapError::auth(format!(
            "gdrive token file {} contains no tokens",
            p.display()
        )));
    }
    Ok(tok)
}

/// Atomically persist a Google Drive OAuth token file with `0700` parent and `0600` mode BEFORE writing secrets.
pub fn save_gdrive_token(tok: &GdriveTokenFile) -> Result<PathBuf> {
    let p = gdrive_profile_path(&tok.profile)?;
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let tmp = p.with_extension(format!(
        "json.{}.{}.tmp",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let body = serde_json::to_vec_pretty(tok)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("failed creating temp token file {}", tmp.display()))?;
    f.write_all(&body)?;
    f.flush()?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, &p)?;
    Ok(p)
}

#[derive(Clone, Debug, Serialize)]
pub struct GdriveProfileSummary {
    pub profile: String,
    pub path: String,
    pub account_email: Option<String>,
    pub scope: String,
    pub quota_limit_bytes: Option<u64>,
    pub quota_usage_bytes: Option<u64>,
    pub quota_usage_in_drive_bytes: Option<u64>,
    pub quota_usage_in_trash_bytes: Option<u64>,
    pub quota_free_bytes: Option<u64>,
    pub quota_checked_at_epoch: Option<u64>,
    pub uploaded_24h_bytes: u64,
    pub daily_upload_headroom_bytes: u64,
}

pub fn effective_uploaded_24h(tok: &GdriveTokenFile, now_epoch: u64) -> u64 {
    let start = tok.uploaded_24h_window_start.unwrap_or(0);
    if start == 0 || now_epoch.saturating_sub(start) >= 86_400 {
        0
    } else {
        tok.uploaded_24h_bytes.unwrap_or(0)
    }
}

pub fn summary_from_token(tok: &GdriveTokenFile, path: &Path) -> GdriveProfileSummary {
    let now = now_epoch_secs();
    let free = match (tok.quota_limit_bytes, tok.quota_usage_bytes) {
        (Some(lim), Some(used)) => Some(lim.saturating_sub(used)),
        _ => None,
    };
    let uploaded_24h = effective_uploaded_24h(tok, now);
    GdriveProfileSummary {
        profile: tok.profile.clone(),
        path: path.display().to_string(),
        account_email: tok.account_email.clone(),
        scope: tok.scope.clone(),
        quota_limit_bytes: tok.quota_limit_bytes,
        quota_usage_bytes: tok.quota_usage_bytes,
        quota_usage_in_drive_bytes: tok.quota_usage_in_drive_bytes,
        quota_usage_in_trash_bytes: tok.quota_usage_in_trash_bytes,
        quota_free_bytes: free,
        quota_checked_at_epoch: tok.quota_checked_at_epoch,
        uploaded_24h_bytes: uploaded_24h,
        daily_upload_headroom_bytes: GDRIVE_SOFT_DAILY_UPLOAD_CAP_BYTES.saturating_sub(uploaded_24h),
    }
}

/// Update a profile's rolling 24h uploaded bytes & optimistic quota usage after a verified upload.
pub fn record_gdrive_upload_bytes(profile: &str, bytes: u64) {
    if bytes == 0 {
        return;
    }
    let Ok(mut tok) = load_gdrive_token(profile) else {
        return;
    };
    let now = now_epoch_secs();
    let cur = effective_uploaded_24h(&tok, now);
    if cur == 0 {
        tok.uploaded_24h_window_start = Some(now);
        tok.uploaded_24h_bytes = Some(bytes);
    } else {
        tok.uploaded_24h_bytes = Some(cur.saturating_add(bytes));
    }
    if let Some(used) = tok.quota_usage_bytes {
        tok.quota_usage_bytes = Some(used.saturating_add(bytes));
    }
    if let Some(in_drive) = tok.quota_usage_in_drive_bytes {
        tok.quota_usage_in_drive_bytes = Some(in_drive.saturating_add(bytes));
    }
    let _ = save_gdrive_token(&tok);
}

pub fn list_gdrive_profiles() -> Vec<GdriveProfileSummary> {
    let dir = gdrive_profiles_dir();
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Ok(tok) = load_gdrive_token(stem) {
            out.push(summary_from_token(&tok, &p));
        }
    }
    out.sort_by(|a, b| a.profile.cmp(&b.profile));
    out
}

pub fn remove_gdrive_profile(profile: &str) -> Result<bool> {
    let p = gdrive_profile_path(profile)?;
    if p.exists() {
        fs::remove_file(&p)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Minimal URL-safe unpadded Base64 (RFC 4648 §5) for PKCE S256 without adding a crate dependency.
fn base64url_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

fn generate_pkce_pair() -> (String, String) {
    let mut raw = Vec::with_capacity(48);
    raw.extend_from_slice(Uuid::new_v4().as_bytes());
    raw.extend_from_slice(Uuid::new_v4().as_bytes());
    raw.extend_from_slice(Uuid::new_v4().as_bytes());
    let verifier = base64url_no_pad(&raw);
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let challenge = base64url_no_pad(&hasher.finalize());
    (verifier, challenge)
}

#[derive(Deserialize)]
struct GoogleCredFileOuter {
    installed: Option<GoogleCredInner>,
    web: Option<GoogleCredInner>,
}

#[derive(Deserialize)]
struct GoogleCredInner {
    client_id: String,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    auth_uri: Option<String>,
    #[serde(default)]
    token_uri: Option<String>,
}

pub struct GdriveOAuthClientConfig {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub auth_uri: String,
    pub token_uri: String,
}

/// Default local path where a downloaded Google Cloud Desktop OAuth client JSON can be kept (`0600`).
pub fn default_client_secret_path() -> PathBuf {
    expand_tilde("~/.config/swapdrive/gdrive-client-secret.json")
}

/// Resolve OAuth client credentials from `--credentials-json`, explicit flags, env vars,
/// or `~/.config/swapdrive/gdrive-client-secret.json`.
pub fn resolve_oauth_client_config(
    credentials_json: Option<&Path>,
    client_id: Option<&str>,
    client_secret: Option<&str>,
) -> Result<GdriveOAuthClientConfig> {
    let load_json_file = |p: &Path| -> Result<GdriveOAuthClientConfig> {
        let txt = fs::read_to_string(p)
            .with_context(|| format!("failed reading Google OAuth JSON {}", p.display()))?;
        let outer: GoogleCredFileOuter = serde_json::from_str(&txt)
            .with_context(|| format!("invalid Google Cloud OAuth credentials JSON {}", p.display()))?;
        let inner = outer.installed.or(outer.web).ok_or_else(|| {
            SwapError::auth(
                "credentials JSON must contain an `installed` (Desktop app) or `web` object from Google Cloud Console",
            )
        })?;
        Ok(GdriveOAuthClientConfig {
            client_id: inner.client_id,
            client_secret: inner.client_secret.filter(|s| !s.trim().is_empty()),
            auth_uri: inner
                .auth_uri
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_GDRIVE_AUTH_URL.to_string()),
            token_uri: inner
                .token_uri
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_GDRIVE_TOKEN_URL.to_string()),
        })
    };

    if let Some(p) = credentials_json {
        return load_json_file(p);
    }

    let cid = client_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            std::env::var("SWAPDRIVE_GDRIVE_CLIENT_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let csec = client_secret
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            std::env::var("SWAPDRIVE_GDRIVE_CLIENT_SECRET")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    if let Some(client_id) = cid {
        return Ok(GdriveOAuthClientConfig {
            client_id,
            client_secret: csec,
            auth_uri: DEFAULT_GDRIVE_AUTH_URL.to_string(),
            token_uri: DEFAULT_GDRIVE_TOKEN_URL.to_string(),
        });
    }

    let default_json = default_client_secret_path();
    if default_json.is_file() {
        return load_json_file(&default_json);
    }

    Err(SwapError::auth(format!(
        "missing Google OAuth client ID. Download a Desktop OAuth client JSON from Google Cloud Console (enable Google Drive API) and save it at {} (or pass `--credentials-json /path/to/client_secret.json` or set SWAPDRIVE_GDRIVE_CLIENT_ID).",
        default_json.display()
    )))
}

fn open_browser_url(url: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
struct DriveAboutResponse {
    user: Option<DriveUser>,
    #[serde(rename = "storageQuota")]
    storage_quota: Option<DriveQuota>,
}

#[derive(Deserialize)]
struct DriveUser {
    #[serde(rename = "emailAddress")]
    email_address: Option<String>,
}

#[derive(Deserialize)]
struct DriveQuota {
    limit: Option<String>,
    usage: Option<String>,
    #[serde(rename = "usageInDrive", default)]
    usage_in_drive: Option<String>,
    #[serde(rename = "usageInDriveTrash", default)]
    usage_in_drive_trash: Option<String>,
}

fn encode_form(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for &(k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

fn url_with_query(base: &str, pairs: &[(&str, &str)]) -> Result<String> {
    let mut u = Url::parse(base).with_context(|| format!("invalid URL {base}"))?;
    {
        let mut qp = u.query_pairs_mut();
        for &(k, v) in pairs {
            qp.append_pair(k, v);
        }
    }
    Ok(u.into())
}

/// Interactive RFC 8252 PKCE Desktop OAuth2 login using non-sensitive `drive.file` scope.
/// Never touches your macOS Google Drive app or any files outside SwapDrive's folder.
/// When `profile` is `None`, the profile slug is automatically derived from the signed-in Google email.
pub async fn login_gdrive_oauth(
    profile: Option<&str>,
    oauth: &GdriveOAuthClientConfig,
    api_base: &str,
    open_browser: bool,
) -> Result<GdriveProfileSummary> {
    let explicit_profile = match profile {
        Some(p) if !p.trim().is_empty() => Some(sanitize_profile_name(p)?),
        _ => None,
    };
    validate_https_endpoint(&oauth.token_uri)?;
    validate_https_endpoint(api_base)?;

    let listener = TcpListener::bind("127.0.0.1:0")
        .context("failed binding localhost OAuth callback port")?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let (verifier, challenge) = generate_pkce_pair();
    let state_nonce = Uuid::new_v4().simple().to_string();

    let mut auth_url = Url::parse(&oauth.auth_uri).context("invalid OAuth auth_uri")?;
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", &oauth.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", GDRIVE_SCOPE_FILE)
        .append_pair("access_type", "offline")
        .append_pair("prompt", "consent select_account")
        .append_pair("state", &state_nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");

    eprintln!("\nSwapDrive Google Drive OAuth (sandboxed `drive.file` scope - cannot see existing Drive files):");
    match &explicit_profile {
        Some(p) => eprintln!("  Profile: {p}"),
        None => eprintln!("  Profile: (auto from Google account email)"),
    }
    eprintln!("  URL:     {}\n", auth_url.as_str());
    if open_browser {
        eprintln!("Opening browser to pick your Google account (waiting up to 5 minutes)...");
        open_browser_url(auth_url.as_str());
    } else {
        eprintln!("Open the URL above in your browser (waiting up to 5 minutes)...");
    }

    let expected_state = state_nonce.clone();
    let code = tokio::task::spawn_blocking(move || -> Result<String> {
        listener.set_nonblocking(true)?;
        let deadline = std::time::Instant::now() + Duration::from_secs(300);
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let path_q = first_line.split_whitespace().nth(1).unwrap_or("/");
                    if !path_q.starts_with("/callback") {
                        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                        continue;
                    }
                    let parsed = Url::parse(&format!("http://127.0.0.1{path_q}"))
                        .context("invalid callback query")?;
                    let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
                    if let Some(err) = params.get("error") {
                        let html = "<!doctype html><html><body style='background:#090A0D;color:#F4F6FA;font-family:sans-serif;padding:48px'><h2>SwapDrive authorization cancelled</h2><p>You can close this tab.</p></body></html>";
                        let _ = stream.write_all(
                            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}", html.len()).as_bytes(),
                        );
                        return Err(SwapError::auth(format!("Google OAuth denied: {err}")));
                    }
                    if params.get("state").map(String::as_str) != Some(expected_state.as_str()) {
                        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 14\r\n\r\nstate mismatch");
                        return Err(SwapError::auth("OAuth state mismatch (CSRF check failed)"));
                    }
                    let Some(code) = params.get("code").filter(|s| !s.is_empty()).cloned() else {
                        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 12\r\n\r\nmissing code");
                        return Err(SwapError::auth("OAuth callback did not include authorization code"));
                    };
                    let html = "<!doctype html><html><body style='background:#090A0D;color:#F4F6FA;font-family:-apple-system,sans-serif;padding:48px'><h2 style='color:#69E09E'>SwapDrive connected to Google Drive</h2><p>Sandboxed <code>drive.file</code> access granted. You can close this tab and return to your terminal.</p></body></html>";
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                            html.len()
                        )
                        .as_bytes(),
                    );
                    let _ = stream.flush();
                    return Ok(code);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return Err(SwapError::auth("OAuth browser login timed out after 5 minutes"));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(e.into()),
            }
        }
    })
    .await??;

    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(30))
        .build()?;
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("client_id", &oauth.client_id),
        ("redirect_uri", &redirect_uri),
        ("code_verifier", &verifier),
    ];
    if let Some(ref sec) = oauth.client_secret {
        form.push(("client_secret", sec.as_str()));
    }
    let resp = http
        .post(&oauth.token_uri)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(encode_form(&form))
        .send()
        .await?;
    let status = resp.status();
    let txt = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(SwapError::auth(format!(
            "Google token exchange failed ({status}): {}",
            txt.chars().take(300).collect::<String>()
        )));
    }
    let tok_resp: OAuthTokenResponse =
        serde_json::from_str(&txt).context("invalid JSON from Google token endpoint")?;
    let refresh_token = tok_resp.refresh_token.unwrap_or_default();
    if refresh_token.is_empty() {
        return Err(SwapError::auth(
            "Google did not return a refresh_token; retry with `prompt=consent` or revoke existing SwapDrive grant in Google Account security settings",
        ));
    }
    let expires_at_epoch = now_epoch_secs().saturating_add(tok_resp.expires_in.unwrap_or(3600));

    // Fetch account email & full storage quota via Drive v3 `/about` (read-only metadata).
    let about_url = format!(
        "{}/drive/v3/about?fields=user(emailAddress),storageQuota(limit,usage,usageInDrive,usageInDriveTrash)",
        api_base.trim_end_matches('/')
    );
    let mut email = None;
    let mut quota_limit = None;
    let mut quota_usage = None;
    let mut quota_usage_in_drive = None;
    let mut quota_usage_in_trash = None;
    if let Ok(ar) = http
        .get(&about_url)
        .bearer_auth(&tok_resp.access_token)
        .send()
        .await
    {
        if ar.status().is_success() {
            if let Ok(ab_txt) = ar.text().await {
                if let Ok(ab) = serde_json::from_str::<DriveAboutResponse>(&ab_txt) {
                    email = ab.user.and_then(|u| u.email_address);
                    if let Some(q) = ab.storage_quota {
                        quota_limit = q.limit.and_then(|s| s.parse::<u64>().ok());
                        quota_usage = q.usage.and_then(|s| s.parse::<u64>().ok());
                        quota_usage_in_drive = q.usage_in_drive.and_then(|s| s.parse::<u64>().ok());
                        quota_usage_in_trash = q.usage_in_drive_trash.and_then(|s| s.parse::<u64>().ok());
                    }
                }
            }
        }
    }

    let clean_profile = match explicit_profile {
        Some(p) => p,
        None => derive_profile_from_email(email.as_deref(), &list_gdrive_profiles()),
    };
    let now = now_epoch_secs();
    let token_file = GdriveTokenFile {
        profile: clean_profile.clone(),
        account_email: email,
        client_id: oauth.client_id.clone(),
        client_secret: oauth.client_secret.clone(),
        access_token: tok_resp.access_token,
        refresh_token,
        expires_at_epoch,
        scope: tok_resp.scope.unwrap_or_else(|| GDRIVE_SCOPE_FILE.to_string()),
        token_url: oauth.token_uri.clone(),
        quota_limit_bytes: quota_limit,
        quota_usage_bytes: quota_usage,
        quota_usage_in_drive_bytes: quota_usage_in_drive,
        quota_usage_in_trash_bytes: quota_usage_in_trash,
        quota_checked_at_epoch: Some(now),
        uploaded_24h_bytes: None,
        uploaded_24h_window_start: None,
    };
    let saved_path = save_gdrive_token(&token_file)?;
    Ok(summary_from_token(&token_file, &saved_path))
}

/// Live-refresh a logged-in Google Drive profile's `storageQuota` and email via `/drive/v3/about`
/// and persist the refreshed numbers into its `0600` profile file.
pub async fn refresh_gdrive_profile_quota(
    profile: &str,
    api_base_override: Option<&str>,
) -> Result<GdriveProfileSummary> {
    let client = GdriveClient::connect(
        profile,
        DEFAULT_GDRIVE_ROOT_FOLDER,
        "quota-probe",
        api_base_override,
        None,
        false,
        4,
        20,
        3,
        250,
        32 << 20,
        8 << 20,
        8 << 20,
        4,
    )?;
    client.refresh_quota().await
}

// ---------- Google Drive API v3 Native Storage Client ----------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GdriveObjectMeta {
    pub id: String,
    pub key: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_time: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct GdriveBucketCache {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_folder_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bucket_folder_id: Option<String>,
    #[serde(default)]
    bucket_known_indexed: bool,
    #[serde(default)]
    objects: HashMap<String, GdriveObjectMeta>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct GdriveIdDiskCache {
    #[serde(default = "default_id_cache_version")]
    version: u32,
    #[serde(default)]
    buckets: HashMap<String, GdriveBucketCache>,
}

fn default_id_cache_version() -> u32 {
    1
}

fn is_cas_object_key(key: &str) -> bool {
    let trimmed = key.trim_start_matches('/');
    trimmed.starts_with("packs/")
        || trimmed.starts_with("cas/")
        || trimmed.contains("/packs/")
        || trimmed.contains("/cas/")
}

#[derive(Deserialize)]
struct DriveFileResource {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    size: Option<String>,
    #[serde(default)]
    trashed: Option<bool>,
    #[serde(rename = "sha256Checksum", default)]
    sha256_checksum: Option<String>,
    #[serde(rename = "md5Checksum", default)]
    md5_checksum: Option<String>,
    #[serde(rename = "modifiedTime", default)]
    modified_time: Option<String>,
    #[serde(rename = "appProperties", default)]
    app_properties: Option<HashMap<String, String>>,
    #[serde(default)]
    description: Option<String>,
}

/// Google Drive API v3 hard UTF-8 byte limit per `appProperties` entry (`key.len() + value.len()`).
const GDRIVE_APP_PROP_MAX_BYTES: usize = 124;
/// Bounded display filename length (UTF-8 bytes) in Drive UI; truncated names include a digest suffix.
const GDRIVE_DISPLAY_NAME_MAX_BYTES: usize = 180;
/// Maximum canonical key length stored in Drive `description` JSON envelope (Drive allows 65,536 chars).
const GDRIVE_DESCRIPTION_MAX_KEY_BYTES: usize = 16_384;

const GDRIVE_FILE_FIELDS: &str =
    "id,name,size,sha256Checksum,md5Checksum,modifiedTime,appProperties,description";
const GDRIVE_FILE_FIELDS_WITH_TRASHED: &str =
    "id,name,size,trashed,sha256Checksum,md5Checksum,modifiedTime,appProperties,description";

#[derive(Deserialize)]
struct DriveFileListResponse {
    #[serde(rename = "nextPageToken", default)]
    next_page_token: Option<String>,
    #[serde(default)]
    files: Vec<DriveFileResource>,
}

#[derive(Serialize, Deserialize)]
struct DriveCanonicalKeyEnvelope {
    swapdrive_v: u8,
    key: String,
}

fn escape_drive_q(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

fn sha256_hex_str(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// Truncate `s` on a valid UTF-8 character boundary so `out.len() <= max_bytes`.
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn insert_bounded_app_prop(
    props: &mut serde_json::Map<String, serde_json::Value>,
    prop_key: &str,
    prop_val: &str,
) {
    let max_val_bytes = GDRIVE_APP_PROP_MAX_BYTES.saturating_sub(prop_key.len());
    let bounded = truncate_utf8_bytes(prop_val, max_val_bytes);
    debug_assert!(prop_key.len() + bounded.len() <= GDRIVE_APP_PROP_MAX_BYTES);
    props.insert(
        prop_key.to_string(),
        serde_json::Value::String(bounded.to_string()),
    );
}

/// Build strictly bounded Google Drive `appProperties` (`key.len() + value.len() <= 124` UTF-8 bytes)
/// plus an optional bounded `description` JSON envelope carrying the full canonical key whenever
/// `sd_key` would exceed Google Drive's 124-byte `appProperties` limit.
fn build_object_app_properties(
    key: &str,
    expected_sha256: &str,
) -> (serde_json::Map<String, serde_json::Value>, Option<String>) {
    let mut props = serde_json::Map::new();
    let key_sha = sha256_hex_str(key);
    // Primary lookup digest: 13 + 64 = 77 UTF-8 bytes (always within 124B limit, pure ASCII hex).
    insert_bounded_app_prop(&mut props, "sd_key_sha256", &key_sha);
    insert_bounded_app_prop(&mut props, "sd_sha256", expected_sha256);

    let description = if "sd_key".len() + key.len() <= GDRIVE_APP_PROP_MAX_BYTES {
        insert_bounded_app_prop(&mut props, "sd_key", key);
        None
    } else {
        insert_bounded_app_prop(&mut props, "sd_key_trunc", key);
        if key.len() <= GDRIVE_DESCRIPTION_MAX_KEY_BYTES {
            serde_json::to_string(&DriveCanonicalKeyEnvelope {
                swapdrive_v: 1,
                key: key.to_string(),
            })
            .ok()
        } else {
            None
        }
    };
    (props, description)
}

fn build_folder_app_properties(
    role: &str,
    bucket_prop: Option<&str>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut props = serde_json::Map::new();
    insert_bounded_app_prop(&mut props, "sd_role", role);
    if let Some(b) = bucket_prop {
        let bucket_sha = sha256_hex_str(b);
        // 16 + 64 = 80 UTF-8 bytes (always within 124B limit).
        insert_bounded_app_prop(&mut props, "sd_bucket_sha256", &bucket_sha);
        if "sd_bucket".len() + b.len() <= GDRIVE_APP_PROP_MAX_BYTES {
            insert_bounded_app_prop(&mut props, "sd_bucket", b);
        } else {
            insert_bounded_app_prop(&mut props, "sd_bucket_trunc", b);
        }
    }
    props
}

fn display_name_for_key(key: &str) -> String {
    let trimmed = key.trim_start_matches('/');
    if trimmed.is_empty() {
        return "object.bin".to_string();
    }
    let flat = trimmed.replace('/', "__");
    if flat.len() <= GDRIVE_DISPLAY_NAME_MAX_BYTES {
        return flat;
    }
    let tag = &sha256_hex_str(key)[..12];
    let head = truncate_utf8_bytes(&flat, GDRIVE_DISPLAY_NAME_MAX_BYTES.saturating_sub(14));
    format!("{head}__{tag}")
}

fn extract_verified_description_key(
    description: Option<&str>,
    expected_key_sha: Option<&str>,
) -> Option<String> {
    let raw = description?.trim();
    if !raw.starts_with('{') {
        return None;
    }
    let env: DriveCanonicalKeyEnvelope = serde_json::from_str(raw).ok()?;
    if env.swapdrive_v != 1 || env.key.is_empty() {
        return None;
    }
    if let Some(exp_sha) = expected_key_sha {
        if !sha256_hex_str(&env.key).eq_ignore_ascii_case(exp_sha) {
            return None;
        }
    }
    Some(env.key)
}

fn parse_resource_meta(res: DriveFileResource, fallback_key: Option<&str>) -> Option<GdriveObjectMeta> {
    let expected_key_sha = res
        .app_properties
        .as_ref()
        .and_then(|m| m.get("sd_key_sha256").map(String::as_str));
    let key = res
        .app_properties
        .as_ref()
        .and_then(|m| m.get("sd_key").cloned())
        .or_else(|| extract_verified_description_key(res.description.as_deref(), expected_key_sha))
        .or_else(|| fallback_key.map(String::from))
        .or_else(|| {
            res.app_properties
                .as_ref()
                .and_then(|m| m.get("sd_key_trunc").cloned())
        })
        .or(res.name)?;
    let size = res
        .size
        .as_deref()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let sha256 = res.sha256_checksum.or_else(|| {
        res.app_properties
            .as_ref()
            .and_then(|m| m.get("sd_sha256").cloned())
    });
    Some(GdriveObjectMeta {
        id: res.id,
        key,
        size,
        sha256,
        md5: res.md5_checksum,
        modified_time: res.modified_time,
    })
}

pub struct GdriveClient {
    http: reqwest::Client,
    profile: String,
    api_base: String,
    root_folder_name: String,
    bucket_name: String,
    token: Mutex<GdriveTokenFile>,
    root_folder_id: RwLock<Option<String>>,
    bucket_folder_id: RwLock<Option<String>>,
    bucket_known_indexed: RwLock<bool>,
    folder_init_lock: Mutex<()>,
    cache: RwLock<HashMap<String, GdriveObjectMeta>>,
    cache_path: Option<PathBuf>,
    cache_key: String,
    cache_persist_lock: Mutex<()>,
    cache_dirty: AtomicBool,
    last_cache_flush_ms: AtomicU64,
    max_retries: usize,
    retry_backoff_ms: u64,
    chunk_bytes: u64,
    range_threshold_bytes: u64,
    range_chunk_bytes: u64,
    range_concurrency: usize,
    range_sem: Arc<Semaphore>,
}

impl GdriveClient {
    #[allow(clippy::too_many_arguments)]
    pub fn connect(
        profile: &str,
        root_folder_name: &str,
        bucket_name: &str,
        api_base_override: Option<&str>,
        cache_path: Option<PathBuf>,
        http2_only: bool,
        pool_idle: usize,
        connect_timeout_secs: u64,
        max_retries: usize,
        retry_backoff_ms: u64,
        chunk_bytes: u64,
        range_threshold_bytes: u64,
        range_chunk_bytes: u64,
        range_concurrency: usize,
    ) -> Result<Self> {
        let tok = load_gdrive_token(profile)?;
        let api_base = api_base_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_GDRIVE_API_BASE)
            .trim_end_matches('/')
            .to_string();
        validate_https_endpoint(&api_base)?;
        validate_https_endpoint(&tok.token_url)?;

        let root_clean = if root_folder_name.trim().is_empty() {
            DEFAULT_GDRIVE_ROOT_FOLDER.to_string()
        } else {
            root_folder_name.trim().to_string()
        };
        let bucket_clean = bucket_name.trim().to_string();
        let cache_key = format!("{}\x1f{}\x1f{}\x1f{}", tok.profile, api_base, root_clean, bucket_clean);

        let mut cached_root_id = None;
        let mut cached_bucket_id = None;
        let mut cached_known_indexed = false;
        let mut cached_objects = HashMap::new();
        if let Some(ref cp) = cache_path {
            if let Ok(txt) = fs::read_to_string(cp) {
                if let Ok(disk) = serde_json::from_str::<GdriveIdDiskCache>(&txt) {
                    if let Some(b) = disk.buckets.get(&cache_key) {
                        cached_root_id = b.root_folder_id.clone();
                        cached_bucket_id = b.bucket_folder_id.clone();
                        cached_known_indexed = b.bucket_known_indexed;
                        cached_objects = b.objects.clone();
                    }
                }
            }
        }

        let aligned_chunk = ((chunk_bytes.max(4 << 20)) / RESUMABLE_ALIGN_BYTES)
            .max(1)
            .saturating_mul(RESUMABLE_ALIGN_BYTES);
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(connect_timeout_secs.clamp(5, 120)))
            .read_timeout(Duration::from_secs(45))
            .tcp_keepalive(Duration::from_secs(30))
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(pool_idle.clamp(8, 128))
            .tcp_nodelay(true)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("swapdrive/{}", env!("CARGO_PKG_VERSION")));
        if http2_only {
            builder = builder
                .http2_initial_stream_window_size(Some(4 << 20))
                .http2_initial_connection_window_size(Some(16 << 20))
                .http2_max_frame_size(Some(1 << 20))
                .http2_adaptive_window(true)
                .http2_keep_alive_interval(Some(Duration::from_secs(15)))
                .http2_keep_alive_timeout(Duration::from_secs(15))
                .http2_keep_alive_while_idle(true);
        } else {
            // Multi-TCP HTTP/1.1 keep-alive opens an independent TCP stream per concurrent upload
            // or Range GET, avoiding single-TCP HTTP/2 window bottlenecks on high-RTT links
            // (measured 2.6x-3.5x faster than multiplexed HTTP/2 against live Google Drive).
            builder = builder.http1_only();
        }
        let http = builder
            .build()
            .context("failed building Google Drive HTTP client")?;

        let profile_name = tok.profile.clone();
        Ok(Self {
            http,
            profile: profile_name,
            api_base,
            root_folder_name: root_clean,
            bucket_name: bucket_clean,
            token: Mutex::new(tok),
            root_folder_id: RwLock::new(cached_root_id),
            bucket_folder_id: RwLock::new(cached_bucket_id),
            bucket_known_indexed: RwLock::new(cached_known_indexed),
            folder_init_lock: Mutex::new(()),
            cache: RwLock::new(cached_objects),
            cache_path,
            cache_key,
            cache_persist_lock: Mutex::new(()),
            cache_dirty: AtomicBool::new(false),
            last_cache_flush_ms: AtomicU64::new(0),
            max_retries: max_retries.clamp(1, 10),
            retry_backoff_ms: retry_backoff_ms.max(100),
            chunk_bytes: aligned_chunk,
            range_threshold_bytes,
            range_chunk_bytes: range_chunk_bytes.max(1 << 20),
            range_concurrency: range_concurrency.clamp(1, 24),
            range_sem: Arc::new(Semaphore::new(24)),
        })
    }

    fn write_cache_disk_file(
        path_owned: &Path,
        key_owned: String,
        root_id: Option<String>,
        bucket_id: Option<String>,
        known_indexed: bool,
        objects: HashMap<String, GdriveObjectMeta>,
    ) {
        if let Some(parent) = path_owned.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut disk = fs::read_to_string(path_owned)
            .ok()
            .and_then(|s| serde_json::from_str::<GdriveIdDiskCache>(&s).ok())
            .unwrap_or_else(|| GdriveIdDiskCache {
                version: 1,
                buckets: HashMap::new(),
            });
        disk.version = 1;
        disk.buckets.insert(
            key_owned,
            GdriveBucketCache {
                root_folder_id: root_id,
                bucket_folder_id: bucket_id,
                bucket_known_indexed: known_indexed,
                objects,
            },
        );
        let Ok(body) = serde_json::to_vec(&disk) else {
            return;
        };
        let tmp = path_owned.with_extension(format!(
            "json.{}.{}.tmp",
            std::process::id(),
            &Uuid::new_v4().simple().to_string()[..8]
        ));
        if let Ok(mut f) = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&tmp)
        {
            if f.write_all(&body).is_ok() && f.flush().is_ok() {
                drop(f);
                let _ = fs::rename(&tmp, path_owned);
            } else {
                drop(f);
                let _ = fs::remove_file(&tmp);
            }
        }
    }

    fn now_epoch_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    async fn persist_cache(&self) {
        let Some(ref path) = self.cache_path else {
            return;
        };
        let _guard = self.cache_persist_lock.lock().await;
        self.cache_dirty.store(false, Ordering::Release);
        self.last_cache_flush_ms
            .store(Self::now_epoch_ms(), Ordering::Relaxed);
        let root_id = self.root_folder_id.read().await.clone();
        let bucket_id = self.bucket_folder_id.read().await.clone();
        let known_indexed = *self.bucket_known_indexed.read().await;
        let objects = self.cache.read().await.clone();
        let path_owned = path.clone();
        let key_owned = self.cache_key.clone();
        let _ = tokio::task::spawn_blocking(move || {
            Self::write_cache_disk_file(
                &path_owned,
                key_owned,
                root_id,
                bucket_id,
                known_indexed,
                objects,
            );
        })
        .await;
    }

    /// Mark the ID cache dirty and opportunistically flush at most once every 2 seconds without
    /// blocking concurrent uploads on `cache_persist_lock`. Any remaining dirty state is flushed
    /// synchronously in `Drop`.
    async fn mark_cache_dirty_and_maybe_persist(&self) {
        let Some(ref path) = self.cache_path else {
            return;
        };
        self.cache_dirty.store(true, Ordering::Release);
        let now_ms = Self::now_epoch_ms();
        let prev_ms = self.last_cache_flush_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(prev_ms) < 2_000 {
            return;
        }
        let Ok(_guard) = self.cache_persist_lock.try_lock() else {
            return;
        };
        self.cache_dirty.store(false, Ordering::Release);
        self.last_cache_flush_ms.store(now_ms, Ordering::Relaxed);
        let root_id = self.root_folder_id.read().await.clone();
        let bucket_id = self.bucket_folder_id.read().await.clone();
        let known_indexed = *self.bucket_known_indexed.read().await;
        let objects = self.cache.read().await.clone();
        let path_owned = path.clone();
        let key_owned = self.cache_key.clone();
        let _ = tokio::task::spawn_blocking(move || {
            Self::write_cache_disk_file(
                &path_owned,
                key_owned,
                root_id,
                bucket_id,
                known_indexed,
                objects,
            );
        })
        .await;
    }

    /// Live-refresh account email and `storageQuota` from `/drive/v3/about` and persist to profile file.
    pub async fn refresh_quota(&self) -> Result<GdriveProfileSummary> {
        let about_url = format!(
            "{}/drive/v3/about?fields=user(emailAddress),storageQuota(limit,usage,usageInDrive,usageInDriveTrash)",
            self.api_base
        );
        for attempt in 0..=self.max_retries {
            let tok = self.valid_access_token(false).await?;
            let resp = self
                .http
                .get(&about_url)
                .bearer_auth(&tok)
                .send()
                .await
                .map_err(|e| SwapError::remote(format!("gdrive about ({}): {e}", self.profile)))?;
            let status = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                let _ = self.valid_access_token(true).await?;
                continue;
            }
            if Self::is_retryable_status(status, &txt) && attempt < self.max_retries {
                self.backoff_sleep(attempt).await;
                continue;
            }
            if !status.is_success() {
                return Err(SwapError::remote(format!(
                    "gdrive about ({}) ({status}): {}",
                    self.profile,
                    txt.chars().take(240).collect::<String>()
                )));
            }
            let ab: DriveAboutResponse =
                serde_json::from_str(&txt).context("invalid JSON from gdrive /about")?;
            let mut g = self.token.lock().await;
            if let Some(em) = ab.user.and_then(|u| u.email_address) {
                g.account_email = Some(em);
            }
            if let Some(q) = ab.storage_quota {
                g.quota_limit_bytes = q.limit.and_then(|s| s.parse::<u64>().ok());
                g.quota_usage_bytes = q.usage.and_then(|s| s.parse::<u64>().ok());
                g.quota_usage_in_drive_bytes = q.usage_in_drive.and_then(|s| s.parse::<u64>().ok());
                g.quota_usage_in_trash_bytes =
                    q.usage_in_drive_trash.and_then(|s| s.parse::<u64>().ok());
            }
            g.quota_checked_at_epoch = Some(now_epoch_secs());
            let saved = save_gdrive_token(&g)?;
            return Ok(summary_from_token(&g, &saved));
        }
        Err(SwapError::remote(format!(
            "gdrive about ({}): retries exhausted",
            self.profile
        )))
    }

    async fn valid_access_token(&self, force_refresh: bool) -> Result<String> {
        let mut g = self.token.lock().await;
        let now = now_epoch_secs();
        if !force_refresh && !g.access_token.is_empty() && now.saturating_add(120) < g.expires_at_epoch
        {
            return Ok(g.access_token.clone());
        }
        if g.refresh_token.trim().is_empty() {
            if !g.access_token.is_empty() && !force_refresh {
                return Ok(g.access_token.clone());
            }
            return Err(SwapError::auth(format!(
                "Google Drive profile {:?} token expired and has no refresh_token; re-run `swapdrive auth login gdrive --profile {}`",
                g.profile, g.profile
            )));
        }
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("client_id", &g.client_id),
            ("refresh_token", &g.refresh_token),
        ];
        let csec_clone = g.client_secret.clone();
        if let Some(ref sec) = csec_clone {
            form.push(("client_secret", sec.as_str()));
        }
        let resp = self
            .http
            .post(&g.token_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(encode_form(&form))
            .send()
            .await
            .map_err(|e| SwapError::remote(format!("gdrive token refresh request failed: {e}")))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(SwapError::auth(format!(
                "gdrive token refresh failed ({status}); re-run `swapdrive auth login gdrive --profile {}`: {}",
                g.profile,
                body.chars().take(240).collect::<String>()
            )));
        }
        let refreshed: OAuthTokenResponse =
            serde_json::from_str(&body).context("invalid JSON from gdrive token refresh")?;
        g.access_token = refreshed.access_token;
        if let Some(rt) = refreshed.refresh_token.filter(|s| !s.trim().is_empty()) {
            g.refresh_token = rt;
        }
        g.expires_at_epoch = now.saturating_add(refreshed.expires_in.unwrap_or(3600));
        let _ = save_gdrive_token(&g);
        Ok(g.access_token.clone())
    }

    fn is_retryable_status(status: reqwest::StatusCode, body_preview: &str) -> bool {
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            return true;
        }
        if status == reqwest::StatusCode::FORBIDDEN {
            let low = body_preview.to_ascii_lowercase();
            return low.contains("ratelimitexceeded") || low.contains("userratelimitexceeded");
        }
        false
    }

    async fn backoff_sleep(&self, attempt: usize) {
        let shift = (attempt as u32).min(6);
        let base_ms = self.retry_backoff_ms.saturating_mul(1u64 << shift).min(15_000);
        let jitter_ms = (Uuid::new_v4().as_bytes()[0] as u64) * 2;
        tokio::time::sleep(Duration::from_millis(base_ms + jitter_ms)).await;
    }

    async fn find_folder_by_query(&self, name: &str, q: &str) -> Result<Option<String>> {
        let list_url = url_with_query(
            &format!("{}/drive/v3/files", self.api_base),
            &[
                ("q", q),
                ("fields", "files(id,name)"),
                ("pageSize", "10"),
                ("spaces", "drive"),
            ],
        )?;
        for attempt in 0..=self.max_retries {
            let tok = self.valid_access_token(false).await?;
            let resp = self
                .http
                .get(&list_url)
                .bearer_auth(&tok)
                .send()
                .await
                .map_err(|e| SwapError::remote(format!("gdrive list folder {name}: {e}")))?;
            let status = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                let _ = self.valid_access_token(true).await?;
                continue;
            }
            if Self::is_retryable_status(status, &txt) && attempt < self.max_retries {
                self.backoff_sleep(attempt).await;
                continue;
            }
            if !status.is_success() {
                return Err(SwapError::remote(format!(
                    "gdrive list folder {name} ({status}): {}",
                    txt.chars().take(240).collect::<String>()
                )));
            }
            let list: DriveFileListResponse = serde_json::from_str(&txt)?;
            return Ok(list.files.into_iter().next().map(|f| f.id));
        }
        Ok(None)
    }

    async fn find_or_create_folder(
        &self,
        name: &str,
        parent_id: Option<&str>,
        role: &str,
        bucket_prop: Option<&str>,
    ) -> Result<(String, bool)> {
        let mut base_q = format!(
            "mimeType='application/vnd.google-apps.folder' and trashed=false and appProperties has {{ key='sd_role' and value='{}' }}",
            escape_drive_q(role)
        );
        if let Some(pid) = parent_id {
            base_q.push_str(&format!(" and '{}' in parents", escape_drive_q(pid)));
        }

        if let Some(b) = bucket_prop {
            let b_sha = sha256_hex_str(b);
            let q_sha = format!(
                "{base_q} and appProperties has {{ key='sd_bucket_sha256' and value='{b_sha}' }}"
            );
            if let Some(id) = self.find_folder_by_query(name, &q_sha).await? {
                return Ok((id, false));
            }
            // Backward compatibility: find pre-existing bucket folders created before `sd_bucket_sha256`.
            if "sd_bucket".len() + b.len() <= GDRIVE_APP_PROP_MAX_BYTES {
                let q_legacy = format!(
                    "{base_q} and appProperties has {{ key='sd_bucket' and value='{}' }}",
                    escape_drive_q(b)
                );
                if let Some(id) = self.find_folder_by_query(name, &q_legacy).await? {
                    return Ok((id, false));
                }
            }
        } else if let Some(id) = self.find_folder_by_query(name, &base_q).await? {
            return Ok((id, false));
        }

        // Create sandboxed folder under `drive.file` with strictly bounded appProperties (<=124 UTF-8 bytes each).
        let props = build_folder_app_properties(role, bucket_prop);
        let mut meta = serde_json::json!({
            "name": name,
            "mimeType": "application/vnd.google-apps.folder",
            "appProperties": props,
        });
        if let Some(pid) = parent_id {
            meta["parents"] = serde_json::json!([pid]);
        }

        let meta_body = serde_json::to_vec(&meta)?;
        for attempt in 0..=self.max_retries {
            let tok = self.valid_access_token(false).await?;
            let resp = self
                .http
                .post(format!("{}/drive/v3/files?fields=id", self.api_base))
                .bearer_auth(&tok)
                .header("Content-Type", "application/json; charset=UTF-8")
                .body(meta_body.clone())
                .send()
                .await
                .map_err(|e| SwapError::remote(format!("gdrive create folder {name}: {e}")))?;
            let status = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                let _ = self.valid_access_token(true).await?;
                continue;
            }
            if Self::is_retryable_status(status, &txt) && attempt < self.max_retries {
                self.backoff_sleep(attempt).await;
                continue;
            }
            if !status.is_success() {
                return Err(SwapError::remote(format!(
                    "gdrive create folder {name} ({status}): {}",
                    txt.chars().take(240).collect::<String>()
                )));
            }
            let created: DriveFileResource = serde_json::from_str(&txt)?;
            return Ok((created.id, true));
        }
        bail!("gdrive create folder {name}: retries exhausted")
    }

    async fn invalidate_folder_ids(&self) {
        *self.root_folder_id.write().await = None;
        *self.bucket_folder_id.write().await = None;
        *self.bucket_known_indexed.write().await = false;
        self.persist_cache().await;
    }

    async fn bucket_folder_id(&self) -> Result<String> {
        let cached_bucket = self.bucket_folder_id.read().await.clone();
        if let Some(id) = cached_bucket {
            return Ok(id);
        }
        let _init_guard = self.folder_init_lock.lock().await;
        let cached_bucket = self.bucket_folder_id.read().await.clone();
        if let Some(id) = cached_bucket {
            return Ok(id);
        }
        let cached_root = self.root_folder_id.read().await.clone();
        let root_id = match cached_root {
            Some(rid) => rid,
            None => {
                let (rid, _) = self
                    .find_or_create_folder(&self.root_folder_name, None, "root", None)
                    .await?;
                *self.root_folder_id.write().await = Some(rid.clone());
                rid
            }
        };
        let (bkt_id, created) = self
            .find_or_create_folder(
                &self.bucket_name,
                Some(&root_id),
                "bucket",
                Some(&self.bucket_name),
            )
            .await?;
        *self.bucket_folder_id.write().await = Some(bkt_id.clone());
        if created {
            *self.bucket_known_indexed.write().await = true;
        }
        self.persist_cache().await;
        Ok(bkt_id)
    }

    /// List all SwapDrive objects in the bucket folder matching `prefix` and warm the ID cache.
    pub async fn list_prefix(&self, prefix: &str) -> Result<Vec<GdriveObjectMeta>> {
        let folder_id = self.bucket_folder_id().await?;
        let q = format!(
            "'{}' in parents and trashed = false and mimeType != 'application/vnd.google-apps.folder'",
            escape_drive_q(&folder_id)
        );
        let mut page_token: Option<String> = None;
        let mut all = Vec::new();
        loop {
            let list_fields = format!("nextPageToken,files({GDRIVE_FILE_FIELDS})");
            let mut qpairs: Vec<(&str, &str)> = vec![
                ("q", q.as_str()),
                ("pageSize", "1000"),
                ("spaces", "drive"),
                ("fields", list_fields.as_str()),
            ];
            if let Some(ref pt) = page_token {
                qpairs.push(("pageToken", pt.as_str()));
            }
            let page_url = url_with_query(&format!("{}/drive/v3/files", self.api_base), &qpairs)?;
            let mut resp_txt = None;
            for attempt in 0..=self.max_retries {
                let tok = self.valid_access_token(false).await?;
                let resp = self
                    .http
                    .get(&page_url)
                    .bearer_auth(&tok)
                    .send()
                    .await
                    .map_err(|e| SwapError::remote(format!("gdrive list {prefix}: {e}")))?;
                let status = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                    let _ = self.valid_access_token(true).await?;
                    continue;
                }
                if Self::is_retryable_status(status, &txt) && attempt < self.max_retries {
                    self.backoff_sleep(attempt).await;
                    continue;
                }
                if !status.is_success() {
                    return Err(SwapError::remote(format!(
                        "gdrive list {prefix} ({status}): {}",
                        txt.chars().take(240).collect::<String>()
                    )));
                }
                resp_txt = Some(txt);
                break;
            }
            let txt = resp_txt.ok_or_else(|| SwapError::remote("gdrive list: retries exhausted"))?;
            let page: DriveFileListResponse = serde_json::from_str(&txt)?;
            for f in page.files {
                if let Some(meta) = parse_resource_meta(f, None) {
                    all.push(meta);
                }
            }
            match page.next_page_token.filter(|s| !s.is_empty()) {
                Some(pt) => page_token = Some(pt),
                None => break,
            }
        }

        // Deduplicate by key keeping the latest modified entry and update cache.
        let mut by_key: HashMap<String, GdriveObjectMeta> = HashMap::with_capacity(all.len());
        for m in all {
            match by_key.get(&m.key) {
                Some(prev) if prev.modified_time >= m.modified_time => {}
                _ => {
                    by_key.insert(m.key.clone(), m);
                }
            }
        }
        {
            let mut w = self.cache.write().await;
            for (k, v) in &by_key {
                w.insert(k.clone(), v.clone());
            }
        }
        if prefix.is_empty() {
            *self.bucket_known_indexed.write().await = true;
        }
        self.persist_cache().await;
        let mut filtered: Vec<GdriveObjectMeta> = by_key
            .into_values()
            .filter(|m| prefix.is_empty() || m.key.starts_with(prefix))
            .collect();
        filtered.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(filtered)
    }

    async fn fetch_meta_by_id(&self, id: &str, key: &str) -> Result<Option<GdriveObjectMeta>> {
        let url = format!(
            "{}/drive/v3/files/{}?fields={GDRIVE_FILE_FIELDS_WITH_TRASHED}",
            self.api_base, id
        );
        for attempt in 0..=self.max_retries {
            let tok = self.valid_access_token(false).await?;
            let resp = self
                .http
                .get(&url)
                .bearer_auth(&tok)
                .send()
                .await
                .map_err(|e| SwapError::remote(format!("gdrive get meta {key}: {e}")))?;
            let status = resp.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            let txt = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                let _ = self.valid_access_token(true).await?;
                continue;
            }
            if Self::is_retryable_status(status, &txt) && attempt < self.max_retries {
                self.backoff_sleep(attempt).await;
                continue;
            }
            if !status.is_success() {
                return Err(SwapError::remote(format!(
                    "gdrive get meta {key} ({status}): {}",
                    txt.chars().take(240).collect::<String>()
                )));
            }
            let res: DriveFileResource = serde_json::from_str(&txt)?;
            if res.trashed.unwrap_or(false) {
                return Ok(None);
            }
            return Ok(parse_resource_meta(res, Some(key)));
        }
        Err(SwapError::remote(format!(
            "gdrive get meta {key}: retries exhausted"
        )))
    }

    async fn query_key_by_app_prop(
        &self,
        folder_id: &str,
        key: &str,
        prop_key: &str,
        prop_val: &str,
    ) -> Result<Option<GdriveObjectMeta>> {
        let q = format!(
            "'{}' in parents and trashed = false and appProperties has {{ key='{}' and value='{}' }}",
            escape_drive_q(folder_id),
            escape_drive_q(prop_key),
            escape_drive_q(prop_val)
        );
        let list_fields = format!("files({GDRIVE_FILE_FIELDS})");
        let head_url = url_with_query(
            &format!("{}/drive/v3/files", self.api_base),
            &[
                ("q", q.as_str()),
                ("pageSize", "5"),
                ("orderBy", "modifiedTime desc"),
                ("spaces", "drive"),
                ("fields", list_fields.as_str()),
            ],
        )?;
        for attempt in 0..=self.max_retries {
            let tok = self.valid_access_token(false).await?;
            let resp = self
                .http
                .get(&head_url)
                .bearer_auth(&tok)
                .send()
                .await
                .map_err(|e| SwapError::remote(format!("gdrive head {key}: {e}")))?;
            let status = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                let _ = self.valid_access_token(true).await?;
                continue;
            }
            if Self::is_retryable_status(status, &txt) && attempt < self.max_retries {
                self.backoff_sleep(attempt).await;
                continue;
            }
            if !status.is_success() {
                return Err(SwapError::remote(format!(
                    "gdrive head {key} ({status}): {}",
                    txt.chars().take(240).collect::<String>()
                )));
            }
            let list: DriveFileListResponse = serde_json::from_str(&txt)?;
            if let Some(first) = list.files.into_iter().next() {
                if let Some(meta) = parse_resource_meta(first, Some(key)) {
                    self.cache.write().await.insert(key.to_string(), meta.clone());
                    self.mark_cache_dirty_and_maybe_persist().await;
                    return Ok(Some(meta));
                }
            }
            return Ok(None);
        }
        Err(SwapError::remote(format!("gdrive head {key}: retries exhausted")))
    }

    async fn resolve_key(&self, key: &str, force_refresh: bool) -> Result<Option<GdriveObjectMeta>> {
        if !force_refresh {
            if let Some(hit) = self.cache.read().await.get(key).cloned() {
                return Ok(Some(hit));
            }
        }
        let folder_id = self.bucket_folder_id().await?;
        let key_sha = sha256_hex_str(key);
        if let Some(meta) = self
            .query_key_by_app_prop(&folder_id, key, "sd_key_sha256", &key_sha)
            .await?
        {
            return Ok(Some(meta));
        }
        // Backward compatibility: resolve pre-existing short-key Drive objects written before `sd_key_sha256`.
        if "sd_key".len() + key.len() <= GDRIVE_APP_PROP_MAX_BYTES {
            return self
                .query_key_by_app_prop(&folder_id, key, "sd_key", key)
                .await;
        }
        Ok(None)
    }

    pub async fn head(&self, key: &str) -> Result<Option<GdriveObjectMeta>> {
        // Fast direct primary-key lookup when cached ID exists (1 fast RTT vs 3 search RTTs),
        // with automatic eviction & search fallback if deleted/trashed externally.
        let cached_opt = self.cache.read().await.get(key).cloned();
        if let Some(cached) = cached_opt {
            if let Some(fresh) = self.fetch_meta_by_id(&cached.id, key).await? {
                self.cache.write().await.insert(key.to_string(), fresh.clone());
                self.mark_cache_dirty_and_maybe_persist().await;
                return Ok(Some(fresh));
            }
            self.cache.write().await.remove(key);
            self.persist_cache().await;
        }
        self.resolve_key(key, true).await
    }

    /// Upload a file to Google Drive (`<=8 MiB` single-shot multipart; `>8 MiB` resumable chunks)
    /// and verify Google's server-computed `size` and `sha256Checksum` directly from the response.
    pub async fn put_file(
        &self,
        local_path: &Path,
        key: &str,
        expected_sha256: &str,
        expected_bytes: u64,
        content_type: &str,
    ) -> Result<GdriveObjectMeta> {
        let mut retried_stale_cache = false;
        loop {
            let folder_id = self.bucket_folder_id().await?;
            // Fast path: check local ID cache first; for brand-new CAS keys (`packs/` / `cas/`)
            // or a fresh/indexed bucket, skip the slow pre-PUT Drive search RTT and POST directly.
            let cached_id = self.cache.read().await.get(key).map(|m| m.id.clone());
            let known_indexed = *self.bucket_known_indexed.read().await;
            let existing_id = if let Some(id) = cached_id {
                Some(id)
            } else if is_cas_object_key(key) || known_indexed || retried_stale_cache {
                None
            } else {
                self.resolve_key(key, false).await?.map(|m| m.id)
            };
            let disp_name = display_name_for_key(key);
            let (app_props, description) = build_object_app_properties(key, expected_sha256);

            let mut meta_json = serde_json::json!({
                "name": disp_name,
                "mimeType": content_type,
                "appProperties": app_props,
            });
            if let Some(desc) = description {
                meta_json["description"] = serde_json::Value::String(desc);
            }
            if existing_id.is_none() {
                meta_json["parents"] = serde_json::json!([folder_id]);
            }

            let upload_res = if expected_bytes <= SMALL_UPLOAD_LIMIT_BYTES {
                self.put_multipart_small(
                    local_path,
                    key,
                    expected_bytes,
                    content_type,
                    &meta_json,
                    existing_id.as_deref(),
                )
                .await
            } else {
                self.put_resumable_large(
                    local_path,
                    key,
                    expected_bytes,
                    content_type,
                    &meta_json,
                    existing_id.as_deref(),
                )
                .await
            };

            let uploaded = match upload_res {
                Ok(m) => m,
                Err(e) if !retried_stale_cache && e.to_string().contains("(404 ") => {
                    retried_stale_cache = true;
                    if existing_id.is_some() {
                        self.cache.write().await.remove(key);
                        self.persist_cache().await;
                    } else {
                        self.invalidate_folder_ids().await;
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };

            if uploaded.size != expected_bytes {
                return Err(SwapError::remote(format!(
                    "gdrive put {key}: server size {} != expected {expected_bytes}",
                    uploaded.size
                )));
            }
            if let Some(ref srv_sha) = uploaded.sha256 {
                if !srv_sha.is_empty() && !srv_sha.eq_ignore_ascii_case(expected_sha256) {
                    return Err(SwapError::remote(format!(
                        "gdrive put {key}: server sha256Checksum {srv_sha} != expected {expected_sha256}"
                    )));
                }
            }
            self.cache.write().await.insert(key.to_string(), uploaded.clone());
            self.mark_cache_dirty_and_maybe_persist().await;
            record_gdrive_upload_bytes(&self.profile, expected_bytes);
            return Ok(uploaded);
        }
    }

    /// Upload an in-memory `<=8 MiB` payload directly via single-shot multipart (zero disk staging).
    pub async fn put_bytes(
        &self,
        data: Bytes,
        key: &str,
        expected_sha256: &str,
        content_type: &str,
    ) -> Result<GdriveObjectMeta> {
        let expected_bytes = data.len() as u64;
        if expected_bytes > SMALL_UPLOAD_LIMIT_BYTES {
            return Err(SwapError::remote(format!(
                "gdrive put_bytes {key}: payload {expected_bytes} exceeds single-shot multipart limit"
            )));
        }
        let mut retried_stale_cache = false;
        loop {
            let folder_id = self.bucket_folder_id().await?;
            let cached_id = self.cache.read().await.get(key).map(|m| m.id.clone());
            let known_indexed = *self.bucket_known_indexed.read().await;
            let existing_id = if let Some(id) = cached_id {
                Some(id)
            } else if is_cas_object_key(key) || known_indexed || retried_stale_cache {
                None
            } else {
                self.resolve_key(key, false).await?.map(|m| m.id)
            };
            let disp_name = display_name_for_key(key);
            let (app_props, description) = build_object_app_properties(key, expected_sha256);

            let mut meta_json = serde_json::json!({
                "name": disp_name,
                "mimeType": content_type,
                "appProperties": app_props,
            });
            if let Some(desc) = description {
                meta_json["description"] = serde_json::Value::String(desc);
            }
            if existing_id.is_none() {
                meta_json["parents"] = serde_json::json!([folder_id]);
            }

            let boundary = format!("swapdrive_mp_{}", Uuid::new_v4().simple());
            let meta_bytes = serde_json::to_vec(&meta_json)?;
            let prefix = format!(
                "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n"
            );
            let mid = format!("\r\n--{boundary}\r\nContent-Type: {content_type}\r\n\r\n");
            let suffix = format!("\r\n--{boundary}--\r\n");
            let mut body = Vec::with_capacity(
                prefix.len() + meta_bytes.len() + mid.len() + data.len() + suffix.len(),
            );
            body.extend_from_slice(prefix.as_bytes());
            body.extend_from_slice(&meta_bytes);
            body.extend_from_slice(mid.as_bytes());
            body.extend_from_slice(&data);
            body.extend_from_slice(suffix.as_bytes());

            let upload_res = self
                .send_multipart_body(
                    Bytes::from(body),
                    &boundary,
                    key,
                    existing_id.as_deref(),
                )
                .await;

            let uploaded = match upload_res {
                Ok(m) => m,
                Err(e) if !retried_stale_cache && e.to_string().contains("(404 ") => {
                    retried_stale_cache = true;
                    if existing_id.is_some() {
                        self.cache.write().await.remove(key);
                        self.persist_cache().await;
                    } else {
                        self.invalidate_folder_ids().await;
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };

            if uploaded.size != expected_bytes {
                return Err(SwapError::remote(format!(
                    "gdrive put {key}: server size {} != expected {expected_bytes}",
                    uploaded.size
                )));
            }
            if let Some(ref srv_sha) = uploaded.sha256 {
                if !srv_sha.is_empty() && !srv_sha.eq_ignore_ascii_case(expected_sha256) {
                    return Err(SwapError::remote(format!(
                        "gdrive put {key}: server sha256Checksum {srv_sha} != expected {expected_sha256}"
                    )));
                }
            }
            self.cache.write().await.insert(key.to_string(), uploaded.clone());
            self.mark_cache_dirty_and_maybe_persist().await;
            record_gdrive_upload_bytes(&self.profile, expected_bytes);
            return Ok(uploaded);
        }
    }

    async fn put_multipart_small(
        &self,
        local_path: &Path,
        key: &str,
        expected_bytes: u64,
        content_type: &str,
        meta_json: &serde_json::Value,
        existing_id: Option<&str>,
    ) -> Result<GdriveObjectMeta> {
        let boundary = format!("swapdrive_mp_{}", Uuid::new_v4().simple());
        let meta_bytes = serde_json::to_vec(meta_json)?;
        let prefix = format!(
            "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n"
        );
        let mid = format!("\r\n--{boundary}\r\nContent-Type: {content_type}\r\n\r\n");
        let suffix = format!("\r\n--{boundary}--\r\n");
        let p = local_path.to_path_buf();
        let key_s = key.to_string();
        // Single-allocation multipart body: read file bytes straight after the MIME header.
        let body_bytes = tokio::task::spawn_blocking(move || -> Result<Bytes> {
            let mut f = open_nofollow_readonly(&p)?;
            let header_len = prefix.len() + meta_bytes.len() + mid.len();
            let mut body = Vec::with_capacity(header_len + (expected_bytes as usize) + suffix.len());
            body.extend_from_slice(prefix.as_bytes());
            body.extend_from_slice(&meta_bytes);
            body.extend_from_slice(mid.as_bytes());
            f.read_to_end(&mut body)?;
            let read_len = (body.len() - header_len) as u64;
            if read_len != expected_bytes {
                return Err(SwapError::remote(format!(
                    "put {key_s}: file size changed before upload ({read_len} != {expected_bytes})"
                )));
            }
            body.extend_from_slice(suffix.as_bytes());
            Ok(Bytes::from(body))
        })
        .await??;

        self.send_multipart_body(body_bytes, &boundary, key, existing_id)
            .await
    }

    async fn send_multipart_body(
        &self,
        body_bytes: Bytes,
        boundary: &str,
        key: &str,
        existing_id: Option<&str>,
    ) -> Result<GdriveObjectMeta> {

        let url = match existing_id {
            Some(id) => format!(
                "{}/upload/drive/v3/files/{}?uploadType=multipart&fields={GDRIVE_FILE_FIELDS}",
                self.api_base, id
            ),
            None => format!(
                "{}/upload/drive/v3/files?uploadType=multipart&fields={GDRIVE_FILE_FIELDS}",
                self.api_base
            ),
        };
        let ctype = format!("multipart/related; boundary={boundary}");

        for attempt in 0..=self.max_retries {
            let tok = self.valid_access_token(false).await?;
            let req = if existing_id.is_some() {
                self.http.patch(&url)
            } else {
                self.http.post(&url)
            };
            let resp = match req
                .bearer_auth(&tok)
                .header("Content-Type", &ctype)
                .body(body_bytes.clone())
                .send()
                .await
            {
                Ok(r) => r,
                Err(_) if attempt < self.max_retries => {
                    self.backoff_sleep(attempt).await;
                    continue;
                }
                Err(e) => return Err(SwapError::remote(format!("gdrive multipart put {key}: {e}"))),
            };
            let status = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                let _ = self.valid_access_token(true).await?;
                continue;
            }
            if Self::is_retryable_status(status, &txt) && attempt < self.max_retries {
                self.backoff_sleep(attempt).await;
                continue;
            }
            if !status.is_success() {
                return Err(SwapError::remote(format!(
                    "gdrive multipart put {key} ({status}): {}",
                    txt.chars().take(240).collect::<String>()
                )));
            }
            let res: DriveFileResource = serde_json::from_str(&txt)?;
            return parse_resource_meta(res, Some(key))
                .ok_or_else(|| SwapError::remote(format!("gdrive put {key}: missing metadata")));
        }
        Err(SwapError::remote(format!(
            "gdrive multipart put {key}: retries exhausted"
        )))
    }

    async fn put_resumable_large(
        &self,
        local_path: &Path,
        key: &str,
        expected_bytes: u64,
        content_type: &str,
        meta_json: &serde_json::Value,
        existing_id: Option<&str>,
    ) -> Result<GdriveObjectMeta> {
        let init_url = match existing_id {
            Some(id) => format!(
                "{}/upload/drive/v3/files/{}?uploadType=resumable&fields={GDRIVE_FILE_FIELDS}",
                self.api_base, id
            ),
            None => format!(
                "{}/upload/drive/v3/files?uploadType=resumable&fields={GDRIVE_FILE_FIELDS}",
                self.api_base
            ),
        };

        let init_meta_bytes = serde_json::to_vec(meta_json)?;
        // 1. Initiate resumable session to obtain `Location` upload URI.
        let mut session_uri: Option<String> = None;
        for attempt in 0..=self.max_retries {
            let tok = self.valid_access_token(false).await?;
            let req = if existing_id.is_some() {
                self.http.patch(&init_url)
            } else {
                self.http.post(&init_url)
            };
            let resp = req
                .bearer_auth(&tok)
                .header("Content-Type", "application/json; charset=UTF-8")
                .header("X-Upload-Content-Type", content_type)
                .header("X-Upload-Content-Length", expected_bytes.to_string())
                .body(init_meta_bytes.clone())
                .send()
                .await
                .map_err(|e| SwapError::remote(format!("gdrive resumable init {key}: {e}")))?;
            let status = resp.status();
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            let txt = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                let _ = self.valid_access_token(true).await?;
                continue;
            }
            if Self::is_retryable_status(status, &txt) && attempt < self.max_retries {
                self.backoff_sleep(attempt).await;
                continue;
            }
            if !status.is_success() {
                return Err(SwapError::remote(format!(
                    "gdrive resumable init {key} ({status}): {}",
                    txt.chars().take(240).collect::<String>()
                )));
            }
            session_uri = loc;
            break;
        }
        let upload_uri = session_uri
            .ok_or_else(|| SwapError::remote(format!("gdrive resumable init {key}: missing Location header")))?;

        // 2. Stream aligned chunks with read-ahead disk overlap & Range resume recovery.
        let src = Arc::new(open_nofollow_readonly(local_path)?);
        let st_before = src.metadata()?;
        let spawn_chunk_read = |sf: Arc<File>, off: u64, len: usize| {
            tokio::task::spawn_blocking(move || -> Result<Bytes> {
                let mut b = vec![0u8; len];
                sf.read_exact_at(&mut b, off)?;
                Ok(Bytes::from(b))
            })
        };
        let mut offset = 0u64;
        let mut prefetched: Option<(u64, usize, tokio::task::JoinHandle<Result<Bytes>>)> =
            if expected_bytes > 0 {
                let first_len = expected_bytes.min(self.chunk_bytes) as usize;
                Some((0, first_len, spawn_chunk_read(src.clone(), 0, first_len)))
            } else {
                None
            };
        while offset < expected_bytes {
            let chunk_len = (expected_bytes - offset).min(self.chunk_bytes) as usize;
            let bytes_chunk = match prefetched.take() {
                Some((poff, plen, handle)) if poff == offset && plen == chunk_len => handle.await??,
                _ => spawn_chunk_read(src.clone(), offset, chunk_len).await??,
            };
            let next_expected = offset + (chunk_len as u64);
            if next_expected < expected_bytes {
                let next_len = (expected_bytes - next_expected).min(self.chunk_bytes) as usize;
                prefetched = Some((
                    next_expected,
                    next_len,
                    spawn_chunk_read(src.clone(), next_expected, next_len),
                ));
            }
            let end_inclusive = offset + (chunk_len as u64) - 1;
            let content_range = format!("bytes {offset}-{end_inclusive}/{expected_bytes}");

            let mut chunk_done = false;
            for attempt in 0..=self.max_retries {
                let resp = self
                    .http
                    .put(&upload_uri)
                    .header("Content-Type", content_type)
                    .header("Content-Range", &content_range)
                    .body(bytes_chunk.clone())
                    .send()
                    .await;
                match resp {
                    Ok(r) => {
                        let status = r.status();
                        let range_hdr = r
                            .headers()
                            .get("range")
                            .and_then(|v| v.to_str().ok())
                            .map(String::from);
                        let txt = r.text().await.unwrap_or_default();
                        if status.as_u16() == 308 {
                            // Resume Incomplete: advance to server's acknowledged offset.
                            if let Some(rh) = range_hdr {
                                if let Some(acked_end) = rh
                                    .rsplit('-')
                                    .next()
                                    .and_then(|s| s.trim().parse::<u64>().ok())
                                {
                                    offset = acked_end.saturating_add(1);
                                } else {
                                    offset += chunk_len as u64;
                                }
                            } else {
                                offset += chunk_len as u64;
                            }
                            chunk_done = true;
                            break;
                        }
                        if status.is_success() {
                            let st_after = src.metadata()?;
                            if crate::apfs::stat_identity(&st_after)
                                != crate::apfs::stat_identity(&st_before)
                            {
                                return Err(SwapError::remote(format!(
                                    "put {key}: local file mutated during resumable upload"
                                )));
                            }
                            let res: DriveFileResource = serde_json::from_str(&txt)?;
                            return parse_resource_meta(res, Some(key)).ok_or_else(|| {
                                SwapError::remote(format!("gdrive resumable put {key}: missing metadata"))
                            });
                        }
                        if Self::is_retryable_status(status, &txt) && attempt < self.max_retries {
                            self.backoff_sleep(attempt).await;
                            // Query server offset before retrying.
                            if let Ok(qr) = self
                                .http
                                .put(&upload_uri)
                                .header("Content-Range", format!("bytes */{expected_bytes}"))
                                .send()
                                .await
                            {
                                if qr.status().as_u16() == 308 {
                                    if let Some(acked_end) = qr
                                        .headers()
                                        .get("range")
                                        .and_then(|v| v.to_str().ok())
                                        .and_then(|s| s.rsplit('-').next())
                                        .and_then(|s| s.trim().parse::<u64>().ok())
                                    {
                                        let next_off = acked_end.saturating_add(1);
                                        if next_off > offset {
                                            offset = next_off;
                                            chunk_done = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        return Err(SwapError::remote(format!(
                            "gdrive resumable chunk {key} ({status}): {}",
                            txt.chars().take(240).collect::<String>()
                        )));
                    }
                    Err(e) if attempt < self.max_retries => {
                        let _ = e;
                        self.backoff_sleep(attempt).await;
                    }
                    Err(e) => {
                        return Err(SwapError::remote(format!(
                            "gdrive resumable chunk {key}: {e}"
                        )));
                    }
                }
            }
            if !chunk_done {
                return Err(SwapError::remote(format!(
                    "gdrive resumable upload {key}: chunk retries exhausted"
                )));
            }
        }
        Err(SwapError::remote(format!(
            "gdrive resumable upload {key}: reached EOF without server completion response"
        )))
    }

    /// Issue a single HTTP `206 Partial Content` Range GET for `start..start+length` on `?alt=media`
    /// with automatic stale-cache `404` recovery.
    pub async fn get_exact_range(&self, key: &str, start: u64, length: u64) -> Result<Bytes> {
        if length == 0 {
            return Ok(Bytes::new());
        }
        let mut refreshed = false;
        loop {
            let meta = self
                .resolve_key(key, refreshed)
                .await?
                .ok_or_else(|| SwapError::missing(key))?;
            match self.get_exact_range_by_id(&meta.id, key, start, length).await {
                Ok(b) => return Ok(b),
                Err(e) if !refreshed && matches!(e.downcast_ref::<SwapError>(), Some(SwapError::Missing(_))) => {
                    self.cache.write().await.remove(key);
                    self.persist_cache().await;
                    refreshed = true;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn get_exact_range_by_id(
        &self,
        file_id: &str,
        key: &str,
        start: u64,
        length: u64,
    ) -> Result<Bytes> {
        let end_inclusive = start.saturating_add(length).saturating_sub(1);
        let range_hdr = format!("bytes={start}-{end_inclusive}");
        let url = format!("{}/drive/v3/files/{file_id}?alt=media", self.api_base);

        for attempt in 0..=self.max_retries {
            let tok = self.valid_access_token(false).await?;
            let resp = match self
                .http
                .get(&url)
                .bearer_auth(&tok)
                .header("Range", &range_hdr)
                .send()
                .await
            {
                Ok(r) => r,
                Err(_) if attempt < self.max_retries => {
                    self.backoff_sleep(attempt).await;
                    continue;
                }
                Err(e) => return Err(SwapError::remote(format!("gdrive range {key}: {e}"))),
            };
            let status = resp.status();
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                let _ = self.valid_access_token(true).await?;
                continue;
            }
            if status == reqwest::StatusCode::NOT_FOUND {
                return Err(SwapError::missing(key));
            }
            if (status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error())
                && attempt < self.max_retries
            {
                self.backoff_sleep(attempt).await;
                continue;
            }
            if !(status == reqwest::StatusCode::PARTIAL_CONTENT || status == reqwest::StatusCode::OK)
            {
                let txt = resp.text().await.unwrap_or_default();
                if Self::is_retryable_status(status, &txt) && attempt < self.max_retries {
                    self.backoff_sleep(attempt).await;
                    continue;
                }
                return Err(SwapError::remote(format!(
                    "gdrive range {key} ({status}): {}",
                    txt.chars().take(240).collect::<String>()
                )));
            }
            let bytes_res: std::result::Result<Bytes, reqwest::Error> =
                if status == reqwest::StatusCode::PARTIAL_CONTENT && length <= (64 << 20) {
                    // Pre-allocate exact range capacity once to avoid repeated Vec reallocations during body streaming.
                    let mut out = BytesMut::with_capacity(length as usize);
                    let mut resp = resp;
                    let mut stream_err = None;
                    loop {
                        match resp.chunk().await {
                            Ok(Some(chunk)) => out.extend_from_slice(&chunk),
                            Ok(None) => break,
                            Err(e) => {
                                stream_err = Some(e);
                                break;
                            }
                        }
                    }
                    match stream_err {
                        Some(e) => Err(e),
                        None => Ok(out.freeze()),
                    }
                } else {
                    resp.bytes().await
                };
            let bytes = match bytes_res {
                Ok(b) => b,
                Err(_) if attempt < self.max_retries => {
                    self.backoff_sleep(attempt).await;
                    continue;
                }
                Err(e) => return Err(SwapError::remote(format!("gdrive range body {key}: {e}"))),
            };
            if status == reqwest::StatusCode::OK
                && (bytes.len() as u64) > length
                && (start as usize) + (length as usize) <= bytes.len()
            {
                return Ok(bytes.slice((start as usize)..(start as usize + length as usize)));
            }
            if bytes.len() as u64 != length {
                return Err(SwapError::remote(format!(
                    "gdrive short range {key} {start}..{}: got {} != {length}",
                    start + length,
                    bytes.len()
                )));
            }
            return Ok(bytes);
        }
        Err(SwapError::remote(format!("gdrive range {key}: retries exhausted")))
    }

    pub async fn readback_sha256(&self, key: &str) -> Result<(String, u64)> {
        let mut refreshed = false;
        loop {
            let meta = self
                .resolve_key(key, refreshed)
                .await?
                .ok_or_else(|| SwapError::missing(key))?;
            let url = format!("{}/drive/v3/files/{}?alt=media", self.api_base, meta.id);
            let tok = self.valid_access_token(false).await?;
            let mut resp = self
                .http
                .get(&url)
                .bearer_auth(&tok)
                .send()
                .await
                .map_err(|e| SwapError::remote(format!("gdrive readback {key}: {e}")))?;
            if resp.status() == reqwest::StatusCode::NOT_FOUND && !refreshed {
                self.cache.write().await.remove(key);
                self.persist_cache().await;
                refreshed = true;
                continue;
            }
            if !resp.status().is_success() {
                return Err(SwapError::remote(format!(
                    "gdrive readback {key} ({})",
                    resp.status()
                )));
            }
            let mut hasher = Sha256::new();
            let mut total = 0u64;
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| SwapError::remote(format!("gdrive readback stream {key}: {e}")))?
            {
                hasher.update(&chunk);
                total += chunk.len() as u64;
            }
            return Ok((hex::encode(hasher.finalize()), total));
        }
    }

    /// Download `key` to `dest_part` using parallel HTTP `Range` GETs for large files
    /// and streaming SHA-256 verification, with stale-cache `404` recovery.
    pub async fn get_to_part(
        self: &Arc<Self>,
        key: &str,
        dest_part: &Path,
        hint_bytes: Option<u64>,
    ) -> Result<(String, u64)> {
        let mut refreshed = false;
        loop {
            let meta = self
                .resolve_key(key, refreshed)
                .await?
                .ok_or_else(|| SwapError::missing(key))?;
            let total_size = hint_bytes.unwrap_or(meta.size);

            if total_size >= self.range_threshold_bytes && self.range_concurrency > 1 {
                let f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(dest_part)?;
                f.set_len(total_size)?;
                let file_arc = Arc::new(f);
                let r_conc = self.range_concurrency.max(1);
                let eff_chunk = crate::config::adaptive_range_chunk_size(
                    total_size,
                    self.range_chunk_bytes,
                    r_conc,
                    2 << 20,
                );
                let mut tasks = FuturesUnordered::new();
                let mut sha = Sha256::new();
                let mut next_hash_off = 0u64;
                let mut pending: std::collections::BTreeMap<u64, Bytes> =
                    std::collections::BTreeMap::new();
                let mut off = 0u64;
                let file_id = meta.id.clone();
                let spawn_range = |start_off: u64, len: u64| {
                    let cli = self.clone();
                    let fid = file_id.clone();
                    let key_s = key.to_string();
                    let fa = file_arc.clone();
                    tokio::spawn(async move {
                        let _permit = cli
                            .range_sem
                            .clone()
                            .acquire_owned()
                            .await
                            .map_err(|e| SwapError::remote(format!("range semaphore: {e}")))?;
                        let bytes = cli.get_exact_range_by_id(&fid, &key_s, start_off, len).await?;
                        drop(_permit);
                        let to_write = bytes.clone();
                        tokio::task::spawn_blocking(move || -> Result<()> {
                            fa.write_all_at(&to_write, start_off)?;
                            Ok(())
                        })
                        .await??;
                        Ok::<(u64, Bytes), anyhow::Error>((start_off, bytes))
                    })
                };

                let mut stale_404 = false;
                while off < total_size || !tasks.is_empty() {
                    while tasks.len() < r_conc && off < total_size {
                        let len = (total_size - off).min(eff_chunk);
                        tasks.push(spawn_range(off, len));
                        off += len;
                    }
                    if let Some(res) = tasks.try_next().await? {
                        match res {
                            Ok((chunk_off, chunk_bytes)) => {
                                pending.insert(chunk_off, chunk_bytes);
                                if off < total_size && tasks.len() < r_conc {
                                    let len = (total_size - off).min(eff_chunk);
                                    tasks.push(spawn_range(off, len));
                                    off += len;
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
                            Err(e)
                                if !refreshed
                                    && matches!(
                                        e.downcast_ref::<SwapError>(),
                                        Some(SwapError::Missing(_))
                                    ) =>
                            {
                                stale_404 = true;
                                break;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
                drop(file_arc);
                if stale_404 {
                    self.cache.write().await.remove(key);
                    self.persist_cache().await;
                    refreshed = true;
                    continue;
                }
                if next_hash_off != total_size {
                    return Err(SwapError::remote(format!(
                        "incomplete gdrive range hash for {key}: {next_hash_off} != {total_size}"
                    )));
                }
                return Ok((hex::encode(sha.finalize()), total_size));
            }

            // Single streaming download for files below range threshold.
            let url = format!("{}/drive/v3/files/{}?alt=media", self.api_base, meta.id);
            let mut got_404 = false;
            for attempt in 0..=self.max_retries {
                let tok = self.valid_access_token(false).await?;
                let resp = self
                    .http
                    .get(&url)
                    .bearer_auth(&tok)
                    .send()
                    .await
                    .map_err(|e| SwapError::remote(format!("gdrive get {key}: {e}")))?;
                let status = resp.status();
                if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                    let _ = self.valid_access_token(true).await?;
                    continue;
                }
                if status == reqwest::StatusCode::NOT_FOUND {
                    self.cache.write().await.remove(key);
                    self.persist_cache().await;
                    if !refreshed {
                        got_404 = true;
                        break;
                    }
                    return Err(SwapError::missing(key));
                }
                if (status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error())
                    && attempt < self.max_retries
                {
                    self.backoff_sleep(attempt).await;
                    continue;
                }
                if !status.is_success() {
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(SwapError::remote(format!(
                        "gdrive get {key} ({status}): {}",
                        txt.chars().take(240).collect::<String>()
                    )));
                }
                let mut out = File::create(dest_part)?;
                let mut sha = Sha256::new();
                let mut total = 0u64;
                let mut resp = resp;
                while let Some(chunk) = resp
                    .chunk()
                    .await
                    .map_err(|e| SwapError::remote(format!("gdrive get stream {key}: {e}")))?
                {
                    out.write_all(&chunk)?;
                    sha.update(&chunk);
                    total += chunk.len() as u64;
                }
                out.flush()?;
                return Ok((hex::encode(sha.finalize()), total));
            }
            if got_404 {
                refreshed = true;
                continue;
            }
            return Err(SwapError::remote(format!("gdrive get {key}: retries exhausted")));
        }
    }

    pub async fn web_view_url(&self, key: &str) -> Result<String> {
        let meta = self
            .resolve_key(key, false)
            .await?
            .ok_or_else(|| SwapError::missing(key))?;
        Ok(format!("https://drive.google.com/file/d/{}/view", meta.id))
    }

    /// Permanently delete a temporary `_swapdrive_bench_tune_` probe file created by `swapdrive bench tune`.
    /// Refuses any key that does not carry the `_swapdrive_bench_tune_` probe prefix so real user data
    /// can never be deleted through this method.
    pub async fn delete_probe_key(&self, key: &str) -> Result<()> {
        if !key.contains("_swapdrive_bench_tune_") {
            return Err(SwapError::refused(format!(
                "refused deleting non-probe Google Drive key {key:?}"
            )));
        }
        let cached = self.cache.read().await.get(key).cloned();
        let meta = match cached {
            Some(m) => Some(m),
            None => self.resolve_key(key, false).await?,
        };
        let Some(m) = meta else {
            return Ok(());
        };
        let url = format!("{}/drive/v3/files/{}", self.api_base, m.id);
        for attempt in 0..=self.max_retries {
            let tok = self.valid_access_token(false).await?;
            let resp = self
                .http
                .delete(&url)
                .bearer_auth(&tok)
                .send()
                .await
                .map_err(|e| SwapError::remote(format!("gdrive delete probe {key}: {e}")))?;
            let status = resp.status();
            if status == reqwest::StatusCode::NOT_FOUND || status.is_success() {
                self.cache.write().await.remove(key);
                self.mark_cache_dirty_and_maybe_persist().await;
                return Ok(());
            }
            let txt = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                let _ = self.valid_access_token(true).await?;
                continue;
            }
            if Self::is_retryable_status(status, &txt) && attempt < self.max_retries {
                self.backoff_sleep(attempt).await;
                continue;
            }
            return Err(SwapError::remote(format!(
                "gdrive delete probe {key} ({status}): {}",
                txt.chars().take(240).collect::<String>()
            )));
        }
        Ok(())
    }
}

impl Drop for GdriveClient {
    fn drop(&mut self) {
        if !self.cache_dirty.swap(false, Ordering::AcqRel) {
            return;
        }
        let Some(ref path) = self.cache_path else {
            return;
        };
        let root_id = self.root_folder_id.get_mut().clone();
        let bucket_id = self.bucket_folder_id.get_mut().clone();
        let known_indexed = *self.bucket_known_indexed.get_mut();
        let objects = self.cache.get_mut().clone();
        Self::write_cache_disk_file(
            path,
            self.cache_key.clone(),
            root_id,
            bucket_id,
            known_indexed,
            objects,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_profile_derivation_handles_reuse_and_collisions() {
        let empty: Vec<GdriveProfileSummary> = Vec::new();
        assert_eq!(
            derive_profile_from_email(Some("Alex.Dev+ultra@example.com"), &empty),
            "alex-dev-ultra"
        );
        assert_eq!(
            derive_profile_from_email(Some("studiovault@example.com"), &empty),
            "studiovault"
        );
        assert_eq!(derive_profile_from_email(None, &empty), "default");

        let make = |profile: &str, email: &str| GdriveProfileSummary {
            profile: profile.into(),
            path: format!("/tmp/{profile}.json"),
            account_email: Some(email.into()),
            scope: GDRIVE_SCOPE_FILE.into(),
            quota_limit_bytes: None,
            quota_usage_bytes: None,
            quota_usage_in_drive_bytes: None,
            quota_usage_in_trash_bytes: None,
            quota_free_bytes: None,
            quota_checked_at_epoch: None,
            uploaded_24h_bytes: 0,
            daily_upload_headroom_bytes: GDRIVE_SOFT_DAILY_UPLOAD_CAP_BYTES,
        };
        let existing = vec![make("alex", "alex@example.com")];
        // Re-authenticating the same email reuses the existing profile name.
        assert_eq!(
            derive_profile_from_email(Some("ALEX@example.com"), &existing),
            "alex"
        );
        // A different account with the same local-part disambiguates by domain label.
        assert_eq!(
            derive_profile_from_email(Some("alex@acme.io"), &existing),
            "alex-acme"
        );
        // Same local + domain label collision falls back to numeric suffix.
        let existing2 = vec![make("alex", "alex@example.com"), make("alex-acme", "alex@acme.com")];
        assert_eq!(
            derive_profile_from_email(Some("alex@acme.io"), &existing2),
            "alex-2"
        );
    }

    #[test]
    fn pkce_and_profile_sanitization_work() {
        assert_eq!(sanitize_profile_name("Ultra_20TB").unwrap(), "ultra_20tb");
        assert!(sanitize_profile_name("../evil").is_err());
        assert!(sanitize_profile_name("a/b").is_err());
        assert!(sanitize_profile_name("").is_err());

        let (v, c) = generate_pkce_pair();
        assert_eq!(v.len(), 64);
        assert_eq!(c.len(), 43);
        assert!(!v.contains('='));
        assert!(!c.contains('='));
        assert!(!v.contains('+'));
        assert!(!v.contains('/'));
    }

    #[test]
    fn parses_google_desktop_credentials_json() {
        let tmp = tempfile::TempDir::new().unwrap();
        let p = tmp.path().join("client_secret.json");
        fs::write(
            &p,
            r#"{"installed":{"client_id":"123.apps.googleusercontent.com","client_secret":"GOCSPX-test","auth_uri":"https://accounts.google.com/o/oauth2/auth","token_uri":"https://oauth2.googleapis.com/token"}}"#,
        )
        .unwrap();
        let cfg = resolve_oauth_client_config(Some(&p), None, None).unwrap();
        assert_eq!(cfg.client_id, "123.apps.googleusercontent.com");
        assert_eq!(cfg.client_secret.as_deref(), Some("GOCSPX-test"));
        assert_eq!(cfg.token_uri, "https://oauth2.googleapis.com/token");
    }

    #[test]
    fn app_properties_respect_124_byte_utf8_limit_for_long_and_multibyte_keys() {
        let dummy_sha = "a".repeat(64);
        let short_key = "workspace/runs/short.parquet";
        let exact_118 = format!("p/{}", "x".repeat(116));
        assert_eq!(exact_118.len(), 118);
        let over_119 = format!("p/{}", "x".repeat(117));
        assert_eq!(over_119.len(), 119);
        let long_nested = "workspace/datasets/2026-12-13/partitions/quarterly_metrics_and_feature_window_rollups/region_west/aggregated_checkpoint_snapshot_v2020_2021_verified_bundle.parquet";
        assert!(long_nested.len() > 160);
        let multibyte_long = format!(
            "workspace/données/{}/résumé_日本語_🚀_final_snapshot.parquet",
            "segment_é_".repeat(15)
        );
        assert!(multibyte_long.len() > 180);

        for k in [
            short_key,
            exact_118.as_str(),
            over_119.as_str(),
            long_nested,
            multibyte_long.as_str(),
        ] {
            let (props, desc) = build_object_app_properties(k, &dummy_sha);
            assert!(props.len() <= 30, "Drive allows at most 30 appProperties");
            for (pk, pv) in &props {
                let val_s = pv.as_str().unwrap();
                assert!(
                    pk.len() + val_s.len() <= GDRIVE_APP_PROP_MAX_BYTES,
                    "entry {pk:?}={val_s:?} exceeded 124 UTF-8 bytes ({})",
                    pk.len() + val_s.len()
                );
            }
            assert_eq!(
                props.get("sd_key_sha256").and_then(|v| v.as_str()),
                Some(sha256_hex_str(k).as_str())
            );
            if k.len() <= 118 {
                assert_eq!(props.get("sd_key").and_then(|v| v.as_str()), Some(k));
                assert!(desc.is_none());
            } else {
                assert!(props.get("sd_key").is_none());
                assert!(props.get("sd_key_trunc").is_some());
                assert!(desc.is_some());
            }

            // Round-trip canonical key recovery with NO fallback_key (simulating cold list_prefix).
            let mut app_map = HashMap::new();
            for (pk, pv) in props {
                app_map.insert(pk, pv.as_str().unwrap().to_string());
            }
            let parsed = parse_resource_meta(
                DriveFileResource {
                    id: "gd-1".into(),
                    name: Some(display_name_for_key(k)),
                    size: Some("42".into()),
                    trashed: Some(false),
                    sha256_checksum: Some(dummy_sha.clone()),
                    md5_checksum: None,
                    modified_time: None,
                    app_properties: Some(app_map.clone()),
                    description: desc.clone(),
                },
                None,
            )
            .unwrap();
            assert_eq!(parsed.key, k, "must recover full canonical key on cold list");
            assert!(display_name_for_key(k).len() <= GDRIVE_DISPLAY_NAME_MAX_BYTES);

            // Tampered description envelope must NOT override sd_key_sha256 verification.
            if k.len() > 118 {
                let spoofed_desc = serde_json::json!({
                    "swapdrive_v": 1,
                    "key": "evil/wrong/path.bin"
                })
                .to_string();
                let verified = extract_verified_description_key(
                    Some(&spoofed_desc),
                    app_map.get("sd_key_sha256").map(String::as_str),
                );
                assert!(verified.is_none(), "spoofed description key must be rejected");
            }
        }

        // Long bucket folder name (>115 UTF-8 bytes) must also stay <= 124 UTF-8 bytes per entry.
        let long_bucket = format!("archive-bucket-{}", "é".repeat(70));
        assert!(long_bucket.len() > 140);
        let fprops = build_folder_app_properties("bucket", Some(&long_bucket));
        for (pk, pv) in &fprops {
            let val_s = pv.as_str().unwrap();
            assert!(pk.len() + val_s.len() <= GDRIVE_APP_PROP_MAX_BYTES);
        }
        assert!(fprops.get("sd_bucket").is_none());
        assert!(fprops.get("sd_bucket_sha256").is_some());
        assert!(fprops.get("sd_bucket_trunc").is_some());
    }
}
