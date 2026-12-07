use regex::Regex;
use std::sync::OnceLock;
use thiserror::Error;

/// Redact Cloudflare R2 32-hex account IDs and SigV4 query secrets from error strings
/// so remote diagnostics are safe to paste into logs or threads.
pub fn redact_sensitive(raw: &str) -> String {
    static R2_RE: OnceLock<Regex> = OnceLock::new();
    static SIG_RE: OnceLock<Regex> = OnceLock::new();
    static CRED_RE: OnceLock<Regex> = OnceLock::new();
    let r2 = R2_RE.get_or_init(|| {
        Regex::new(r"(?i)\b[0-9a-f]{32}(\.[a-z0-9-]+)?\.r2\.cloudflarestorage\.com\b").unwrap()
    });
    let sig = SIG_RE.get_or_init(|| Regex::new(r"(?i)(X-Amz-Signature=)[0-9a-f]+").unwrap());
    let cred = CRED_RE.get_or_init(|| Regex::new(r"(?i)(X-Amz-Credential=)[^&\s]+").unwrap());

    let s1 = r2.replace_all(raw, "<r2-account>$1.r2.cloudflarestorage.com");
    let s2 = sig.replace_all(&s1, "${1}<redacted>");
    cred.replace_all(&s2, "${1}<redacted>").into_owned()
}

/// Structured errors so CLI maps STOP/policy refusals to exit code 2,
/// auth failures to exit code 3, free-disk floor refusals to exit code 4,
/// and transient/missing runtime failures to exit code 1.
#[derive(Debug, Error)]
pub enum SwapError {
    #[error("refused: {0}")]
    Refused(String),

    #[error("auth error: {0}")]
    Auth(String),

    #[error("insufficient free disk: {0}")]
    DiskFloor(String),

    #[error("remote object missing: {0}")]
    Missing(String),

    #[error("remote error: {0}")]
    Remote(String),
}

impl SwapError {
    pub fn refused(msg: impl Into<String>) -> anyhow::Error {
        Self::Refused(redact_sensitive(&msg.into())).into()
    }

    pub fn auth(msg: impl Into<String>) -> anyhow::Error {
        Self::Auth(redact_sensitive(&msg.into())).into()
    }

    pub fn disk_floor(msg: impl Into<String>) -> anyhow::Error {
        Self::DiskFloor(redact_sensitive(&msg.into())).into()
    }

    pub fn missing(msg: impl Into<String>) -> anyhow::Error {
        Self::Missing(redact_sensitive(&msg.into())).into()
    }

    pub fn remote(msg: impl Into<String>) -> anyhow::Error {
        Self::Remote(redact_sensitive(&msg.into())).into()
    }
}

pub fn error_kind_for(err: &anyhow::Error) -> &'static str {
    for cause in err.chain() {
        if let Some(ce) = cause.downcast_ref::<SwapError>() {
            return match ce {
                SwapError::Refused(_) => "refused",
                SwapError::Auth(_) => "auth",
                SwapError::DiskFloor(_) => "disk_floor",
                SwapError::Missing(_) => "missing",
                SwapError::Remote(_) => "remote",
            };
        }
    }
    "error"
}

pub fn exit_code_for(err: &anyhow::Error) -> i32 {
    for cause in err.chain() {
        if let Some(ce) = cause.downcast_ref::<SwapError>() {
            return match ce {
                SwapError::Refused(_) => 2,
                SwapError::Auth(_) => 3,
                SwapError::DiskFloor(_) => 4,
                SwapError::Missing(_) | SwapError::Remote(_) => 1,
            };
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::redact_sensitive;

    #[test]
    fn redacts_r2_account_ids_and_sigv4_params() {
        let msg = "GET https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com/b/k?X-Amz-Credential=AKIA/2026&X-Amz-Signature=deadbeef01 failed";
        let out = redact_sensitive(msg);
        assert!(!out.contains("0123456789abcdef0123456789abcdef"));
        assert!(!out.contains("deadbeef01"));
        assert!(!out.contains("AKIA"));
        assert!(out.contains("<r2-account>.r2.cloudflarestorage.com"));
        assert!(out.contains("X-Amz-Signature=<redacted>"));
        assert!(out.contains("X-Amz-Credential=<redacted>"));
    }
}
