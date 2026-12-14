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

    #[error("conflict: {0}")]
    Conflict(String),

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

    pub fn conflict(msg: impl Into<String>) -> anyhow::Error {
        Self::Conflict(redact_sensitive(&msg.into())).into()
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
                SwapError::Conflict(_) => "conflict",
                SwapError::Remote(_) => "remote",
            };
        }
        if let Some(re) = cause.downcast_ref::<reqwest::Error>() {
            if re.is_timeout() {
                return "timeout";
            }
            if let Some(st) = re.status() {
                let code = st.as_u16();
                if code == 401 || code == 403 {
                    return "auth";
                }
                if code == 404 {
                    return "missing";
                }
                if code == 429 {
                    return "rate_limited";
                }
                if code >= 500 {
                    return "remote";
                }
            }
            return "network";
        }
        if let Some(oe) = cause.downcast_ref::<object_store::Error>() {
            return match oe {
                object_store::Error::NotFound { .. } => "missing",
                object_store::Error::PermissionDenied { .. }
                | object_store::Error::Unauthenticated { .. } => "auth",
                object_store::Error::AlreadyExists { .. }
                | object_store::Error::Precondition { .. } => "conflict",
                _ => "remote",
            };
        }
        if cause.downcast_ref::<rusqlite::Error>().is_some() {
            return "state_db";
        }
        if cause.downcast_ref::<toml::de::Error>().is_some()
            || cause.downcast_ref::<toml::ser::Error>().is_some()
            || cause.downcast_ref::<serde_json::Error>().is_some()
        {
            return "config_parse";
        }
        if let Some(ioe) = cause.downcast_ref::<std::io::Error>() {
            if ioe.raw_os_error() == Some(28) {
                return "disk_full";
            }
            return match ioe.kind() {
                std::io::ErrorKind::NotFound => "not_found",
                std::io::ErrorKind::PermissionDenied => "permission",
                std::io::ErrorKind::AlreadyExists => "conflict",
                std::io::ErrorKind::TimedOut => "timeout",
                std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::NotConnected
                | std::io::ErrorKind::BrokenPipe => "network",
                _ => "io",
            };
        }
    }

    let msg = format!("{err:#}").to_ascii_lowercase();
    if msg.contains("stop file") || msg.contains(".swapdrive/stop") {
        "stopped"
    } else if msg.contains("budget") {
        "budget"
    } else if msg.contains("lock") && (msg.contains("busy") || msg.contains("held")) {
        "lock_busy"
    } else if msg.contains("checksum") || msg.contains("sha256") || msg.contains("tamper") {
        "integrity"
    } else if msg.contains("429") || msg.contains("rate limit") {
        "rate_limited"
    } else if msg.contains("timeout") || msg.contains("timed out") {
        "timeout"
    } else if msg.contains("oauth") || msg.contains("credential") || msg.contains("token") {
        "auth"
    } else if msg.contains("swapdrive.toml") || msg.contains("config") || msg.contains("unknown drive") {
        "config"
    } else {
        "other"
    }
}

pub fn exit_code_for(err: &anyhow::Error) -> i32 {
    for cause in err.chain() {
        if let Some(ce) = cause.downcast_ref::<SwapError>() {
            return match ce {
                SwapError::Refused(_) => 2,
                SwapError::Auth(_) => 3,
                SwapError::DiskFloor(_) => 4,
                SwapError::Conflict(_) => 5,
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

    #[test]
    fn classifies_typed_and_message_error_buckets() {
        use super::{error_kind_for, SwapError};
        assert_eq!(error_kind_for(&SwapError::auth("bad key")), "auth");
        assert_eq!(error_kind_for(&SwapError::disk_floor("low")), "disk_floor");
        let io_nf = anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::NotFound, "gone"));
        assert_eq!(error_kind_for(&io_nf), "not_found");
        let io_perm = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        ));
        assert_eq!(error_kind_for(&io_perm), "permission");
        let bad_json = anyhow::Error::new(serde_json::from_str::<serde_json::Value>("{").unwrap_err());
        assert_eq!(error_kind_for(&bad_json), "config_parse");
        assert_eq!(error_kind_for(&anyhow::anyhow!("unknown drive foo")), "config");
        assert_eq!(error_kind_for(&anyhow::anyhow!("sha256 mismatch on pull")), "integrity");
        assert_eq!(error_kind_for(&anyhow::anyhow!("429 too many requests")), "rate_limited");
        assert_eq!(error_kind_for(&anyhow::anyhow!("unclassified failure")), "other");
    }
}
