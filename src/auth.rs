use crate::config::{AuthSource, AuthSpec};
use crate::error::SwapError;
use anyhow::{Context, Result};
use regex::Regex;
use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// String wrapper that NEVER leaks secret bytes via `Debug` or `Display`.
#[derive(Clone)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(v: String) -> Self {
        Self(v)
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Clone, Debug)]
pub struct S3Credentials {
    pub access_key_id: SecretString,
    pub secret_access_key: SecretString,
    pub endpoint: String,
    pub bucket_override: Option<String>,
    pub region_override: Option<String>,
    pub source_label: String,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct AuthCheck {
    pub role: String,
    pub configured_source: String,
    pub available: bool,
    pub resolved_from: Option<String>,
    pub endpoint_scheme_ok: Option<bool>,
    pub note: Option<String>,
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(raw)
}

fn unquote(v: &str) -> String {
    let bytes = v.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'')
            || (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"'))
    {
        v[1..v.len() - 1].to_string()
    } else {
        v.to_string()
    }
}

/// Strictly parse a non-symlink `chmod 0600` KEY=value env file (never executed/sourced).
/// Enforces HTTPS for remote endpoints and blocks private/link-local SSRF unless loopback.
pub fn read_env_file(path: &Path) -> Result<S3Credentials> {
    let md = fs::symlink_metadata(path)
        .map_err(|_| SwapError::auth(format!("env file not found: {}", path.display())))?;
    if md.file_type().is_symlink() {
        return Err(SwapError::auth(format!(
            "{} must not be a symlink",
            path.display()
        )));
    }
    if !md.is_file() {
        return Err(SwapError::auth(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let mode = md.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(SwapError::auth(format!(
            "{} must have mode 0600 (found {:04o})",
            path.display(),
            mode
        )));
    }
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed reading {}", path.display()))?;
    let rec_re = Regex::new(
        r"^(R2_ACCESS_KEY_ID|R2_SECRET_ACCESS_KEY|R2_ENDPOINT|R2_BUCKET|R2_REGION|AWS_ENDPOINT_URL|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_DEFAULT_REGION)=([^\s]*)$",
    )
    .unwrap();

    let mut ak: Option<String> = None;
    let mut sk: Option<String> = None;
    let mut ep: Option<String> = None;
    let mut bucket: Option<String> = None;
    let mut region: Option<String> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(caps) = rec_re.captures(line) else {
            return Err(SwapError::auth(format!(
                "{} line {} contains invalid record; expected simple R2_*/AWS_* KEY=value",
                path.display(),
                idx + 1
            )));
        };
        let key = &caps[1];
        let val = unquote(&caps[2]);
        match key {
            "R2_ACCESS_KEY_ID" => ak = Some(val),
            "AWS_ACCESS_KEY_ID" if ak.is_none() => ak = Some(val),
            "R2_SECRET_ACCESS_KEY" => sk = Some(val),
            "AWS_SECRET_ACCESS_KEY" if sk.is_none() => sk = Some(val),
            "R2_ENDPOINT" => ep = Some(val),
            "AWS_ENDPOINT_URL" if ep.is_none() => ep = Some(val),
            "R2_BUCKET" => bucket = Some(val),
            "R2_REGION" | "AWS_DEFAULT_REGION" => region = Some(val),
            _ => {}
        }
    }

    let (Some(ak), Some(sk), Some(ep)) = (ak, sk, ep) else {
        return Err(SwapError::auth(format!(
            "{} must define R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, and R2_ENDPOINT",
            path.display()
        )));
    };
    if ak.is_empty() || sk.is_empty() || ep.is_empty() {
        return Err(SwapError::auth(format!(
            "{} contains empty required credential value",
            path.display()
        )));
    }
    validate_https_endpoint(&ep)?;
    Ok(S3Credentials {
        access_key_id: SecretString::new(ak),
        secret_access_key: SecretString::new(sk),
        endpoint: ep,
        bucket_override: bucket.filter(|b| !b.is_empty()),
        region_override: region.filter(|r| !r.is_empty()),
        source_label: format!("env_file:{}", path.display()),
    })
}

fn current_user() -> String {
    if let Ok(u) = std::env::var("USER") {
        if !u.is_empty() {
            return u;
        }
    }
    Command::new("id")
        .arg("-un")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn keychain_get(service: &str) -> Option<String> {
    let user = current_user();
    let out = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-a", &user, "-s", service, "-w"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim_end_matches(&['\r', '\n'][..]).to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub fn keychain_set(service: &str, value: &str) -> Result<()> {
    let user = current_user();
    let status = Command::new("/usr/bin/security")
        .args(["add-generic-password", "-U", "-a", &user, "-s", service, "-w", value])
        .status()
        .context("failed invoking /usr/bin/security")?;
    if !status.success() {
        return Err(SwapError::auth(format!(
            "macOS Keychain rejected storing service {service}"
        )));
    }
    Ok(())
}

pub fn read_keychain(prefix: &str) -> Result<S3Credentials> {
    if prefix.is_empty() {
        return Err(SwapError::auth("keychain_prefix is empty"));
    }
    let ak_svc = format!("{prefix}-access-key-id");
    let sk_svc = format!("{prefix}-secret-access-key");
    let ep_svc = format!("{prefix}-endpoint");
    let (Some(ak), Some(sk), Some(ep)) = (
        keychain_get(&ak_svc),
        keychain_get(&sk_svc),
        keychain_get(&ep_svc),
    ) else {
        return Err(SwapError::auth(format!(
            "missing macOS Keychain items under {prefix}-{{access-key-id,secret-access-key,endpoint}}"
        )));
    };
    validate_https_endpoint(&ep)?;
    Ok(S3Credentials {
        access_key_id: SecretString::new(ak),
        secret_access_key: SecretString::new(sk),
        endpoint: ep,
        bucket_override: None,
        region_override: None,
        source_label: format!("keychain:{prefix}-*"),
    })
}

/// Strictly read an S3/R2 remote section from an INI `rclone.conf` file without logging secrets.
pub fn read_rclone_conf(conf_path: &Path, remote_name: &str) -> Result<S3Credentials> {
    let clean_remote = remote_name.trim().trim_end_matches(':');
    if clean_remote.is_empty() {
        return Err(SwapError::auth("rclone_remote name is empty"));
    }
    let md = fs::symlink_metadata(conf_path)
        .map_err(|_| SwapError::auth(format!("rclone config not found: {}", conf_path.display())))?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(SwapError::auth(format!(
            "rclone config must be a regular non-symlink file: {}",
            conf_path.display()
        )));
    }
    let mode = md.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(SwapError::auth(format!(
            "{} must not be group/world readable (found {:04o}; expected 0600)",
            conf_path.display(),
            mode
        )));
    }
    let text = fs::read_to_string(conf_path)?;
    let target_header = format!("[{clean_remote}]");
    let mut in_section = false;
    let mut found_section = false;
    let mut ak: Option<String> = None;
    let mut sk: Option<String> = None;
    let mut ep: Option<String> = None;
    let mut region: Option<String> = None;
    let mut typ: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == target_header;
            if in_section {
                found_section = true;
            }
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            let v = unquote(v.trim());
            match k {
                "type" => typ = Some(v),
                "access_key_id" => ak = Some(v),
                "secret_access_key" => sk = Some(v),
                "endpoint" => ep = Some(v),
                "region" => region = Some(v),
                _ => {}
            }
        }
    }

    if !found_section {
        return Err(SwapError::auth(format!(
            "remote [{clean_remote}] not found in {}",
            conf_path.display()
        )));
    }
    if typ.as_deref() != Some("s3") {
        return Err(SwapError::auth(format!(
            "remote [{clean_remote}] has type {:?}, expected \"s3\"",
            typ
        )));
    }
    let (Some(ak), Some(sk), Some(ep)) = (ak, sk, ep) else {
        return Err(SwapError::auth(format!(
            "remote [{clean_remote}] is missing access_key_id, secret_access_key, or endpoint"
        )));
    };
    validate_https_endpoint(&ep)?;
    Ok(S3Credentials {
        access_key_id: SecretString::new(ak),
        secret_access_key: SecretString::new(sk),
        endpoint: ep,
        bucket_override: None,
        region_override: region.filter(|r| !r.is_empty()),
        source_label: format!("rclone_conf:{clean_remote}"),
    })
}

pub fn is_loopback_http_endpoint(ep: &str) -> bool {
    let Ok(u) = url::Url::parse(ep) else {
        return false;
    };
    if u.scheme() != "http" {
        return false;
    }
    matches!(
        u.host_str(),
        Some("127.0.0.1") | Some("localhost") | Some("[::1]") | Some("::1")
    )
}

pub fn validate_https_endpoint(ep: &str) -> Result<()> {
    if !ep.starts_with("https://") && !is_loopback_http_endpoint(ep) {
        return Err(SwapError::auth(
            "R2/S3 endpoint must use https:// (plaintext HTTP allowed on loopback only)",
        ));
    }
    let parsed = url::Url::parse(ep)
        .map_err(|e| SwapError::config(format!("invalid endpoint URL: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SwapError::config(
            "endpoint URL must not embed credentials or userinfo; configure [auth.ro] and [auth.rw] instead",
        ));
    }
    Ok(())
}

pub fn resolve_credentials(spec: &AuthSpec, fallback_endpoint: Option<&str>) -> Result<S3Credentials> {
    let mut creds = match spec.source {
        AuthSource::None => {
            return Err(SwapError::auth("auth.source is \"none\"; no S3 credentials configured"));
        }
        AuthSource::EnvFile => {
            let p = expand_tilde(spec.env_file.as_deref().unwrap_or(""));
            read_env_file(&p)?
        }
        AuthSource::Keychain => {
            let pfx = spec.keychain_prefix.as_deref().unwrap_or("");
            read_keychain(pfx)?
        }
        AuthSource::EnvThenKeychain => {
            if let Some(ref ef) = spec.env_file {
                let p = expand_tilde(ef);
                if fs::symlink_metadata(&p).is_ok() {
                    return read_env_file(&p);
                }
            }
            if let Some(ref pfx) = spec.keychain_prefix {
                if !pfx.is_empty() {
                    if let Ok(c) = read_keychain(pfx) {
                        return Ok(c);
                    }
                }
            }
            return Err(SwapError::auth(format!(
                "no R2 credentials found; create chmod 0600 {} or store macOS Keychain items {}-{{access-key-id,secret-access-key,endpoint}}",
                spec.env_file.as_deref().unwrap_or("<env_file>"),
                spec.keychain_prefix.as_deref().unwrap_or("<prefix>")
            )));
        }
        AuthSource::RcloneConf => {
            let conf = expand_tilde(
                spec.rclone_config
                    .as_deref()
                    .unwrap_or("~/.config/rclone/rclone.conf"),
            );
            let rem = spec.rclone_remote.as_deref().unwrap_or("");
            read_rclone_conf(&conf, rem)?
        }
    };
    if creds.endpoint.is_empty() {
        if let Some(ep) = fallback_endpoint {
            validate_https_endpoint(ep)?;
            creds.endpoint = ep.to_string();
        }
    }
    Ok(creds)
}

pub fn check_auth(role: &str, spec: &AuthSpec, fallback_endpoint: Option<&str>) -> AuthCheck {
    let configured = spec.source.as_str().to_string();
    if matches!(spec.source, AuthSource::None) {
        return AuthCheck {
            role: role.to_string(),
            configured_source: configured,
            available: true,
            resolved_from: Some("none".to_string()),
            endpoint_scheme_ok: None,
            note: Some("local/no-auth backend".to_string()),
        };
    }
    match resolve_credentials(spec, fallback_endpoint) {
        Ok(c) => AuthCheck {
            role: role.to_string(),
            configured_source: configured,
            available: true,
            resolved_from: Some(c.source_label),
            endpoint_scheme_ok: Some(c.endpoint.starts_with("https://")),
            note: None,
        },
        Err(e) => AuthCheck {
            role: role.to_string(),
            configured_source: configured,
            available: false,
            resolved_from: None,
            endpoint_scheme_ok: None,
            note: Some(e.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn env_file_rejects_bad_mode_symlink_and_shell_injection() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("r2.env");
        fs::write(
            &p,
            "R2_ACCESS_KEY_ID=abc\nR2_SECRET_ACCESS_KEY=xyz\nR2_ENDPOINT=https://example.r2.cloudflarestorage.com\n",
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_env_file(&p).is_err(), "0644 must be rejected");

        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        let c = read_env_file(&p).unwrap();
        assert_eq!(c.access_key_id.expose(), "abc");
        assert_eq!(format!("{:?}", c.secret_access_key), "<redacted>");

        let link = dir.path().join("link.env");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(read_env_file(&link).is_err(), "symlink must be rejected");

        let bad = dir.path().join("bad.env");
        fs::write(&bad, "R2_ACCESS_KEY_ID=$(whoami)\nR2_SECRET_ACCESS_KEY=x;rm -rf /\n").unwrap();
        fs::set_permissions(&bad, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_env_file(&bad).is_err(), "spaces / shell injection must fail");
    }

    #[test]
    fn rclone_conf_parses_strictly() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("rclone.conf");
        fs::write(
            &p,
            "[my_r2]\ntype = s3\nprovider = Cloudflare\naccess_key_id = ak123\nsecret_access_key = sk456\nendpoint = https://acct.r2.cloudflarestorage.com\nregion = auto\n",
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        let c = read_rclone_conf(&p, "my_r2:").unwrap();
        assert_eq!(c.access_key_id.expose(), "ak123");
        assert_eq!(c.secret_access_key.expose(), "sk456");
        assert_eq!(c.region_override.as_deref(), Some("auto"));
    }
}
