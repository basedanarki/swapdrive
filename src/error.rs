use regex::Regex;
use serde::Serialize;
use std::sync::OnceLock;
use thiserror::Error;

/// Replace every match of `re` whose left and right neighbors are not ASCII alphanumeric
/// (so `_`, `-`, `/`, `.`, spaces, quotes, and string boundaries all act as token delimiters,
/// avoiding Rust regex's `\b` blindspot on `_` while never consuming adjacent delimiters).
fn replace_alnum_bounded(text: &str, re: &Regex, repl: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for m in re.find_iter(text) {
        let left_ok = m.start() == 0 || !bytes[m.start() - 1].is_ascii_alphanumeric();
        let right_ok = m.end() == bytes.len() || !bytes[m.end()].is_ascii_alphanumeric();
        if left_ok && right_ok {
            out.push_str(&text[last..m.start()]);
            out.push_str(repl);
            last = m.end();
        }
    }
    if last == 0 {
        return text.to_string();
    }
    out.push_str(&text[last..]);
    out
}

/// Redact Cloudflare R2 32-hex account IDs, SigV4 query/header secrets, Bearer/Basic auth,
/// cloud/API tokens (AWS AKIA, Anthropic/OpenAI sk-, GitHub ghp_, Slack xox*, Google AIza, PEM),
/// and credential key-value assignments so diagnostics and feedback are safe to paste or transmit.
pub fn redact_sensitive(raw: &str) -> String {
    static R2_RE: OnceLock<Regex> = OnceLock::new();
    static R2_ACCT_KV_RE: OnceLock<Regex> = OnceLock::new();
    static SIG_RE: OnceLock<Regex> = OnceLock::new();
    static CRED_RE: OnceLock<Regex> = OnceLock::new();
    static SEC_TOK_RE: OnceLock<Regex> = OnceLock::new();
    static AWS4_CRED_RE: OnceLock<Regex> = OnceLock::new();
    static AWS4_SIG_RE: OnceLock<Regex> = OnceLock::new();
    static USERINFO_RE: OnceLock<Regex> = OnceLock::new();
    static BEARER_RE: OnceLock<Regex> = OnceLock::new();
    static BASIC_RE: OnceLock<Regex> = OnceLock::new();
    static PEM_RE: OnceLock<Regex> = OnceLock::new();
    static AWS_KEY_RE: OnceLock<Regex> = OnceLock::new();
    static SK_KEY_RE: OnceLock<Regex> = OnceLock::new();
    static STRIPE_KEY_RE: OnceLock<Regex> = OnceLock::new();
    static GITLAB_TOK_RE: OnceLock<Regex> = OnceLock::new();
    static GH_TOK_RE: OnceLock<Regex> = OnceLock::new();
    static NPM_TOK_RE: OnceLock<Regex> = OnceLock::new();
    static SLACK_TOK_RE: OnceLock<Regex> = OnceLock::new();
    static GOOGLE_KEY_RE: OnceLock<Regex> = OnceLock::new();
    static GOCSPX_RE: OnceLock<Regex> = OnceLock::new();
    static YA29_RE: OnceLock<Regex> = OnceLock::new();
    static GREFRESH_RE: OnceLock<Regex> = OnceLock::new();
    static HF_TOK_RE: OnceLock<Regex> = OnceLock::new();
    static SG_TOK_RE: OnceLock<Regex> = OnceLock::new();
    static TWILIO_SK_RE: OnceLock<Regex> = OnceLock::new();
    static SLACK_HOOK_RE: OnceLock<Regex> = OnceLock::new();
    static JWT_RE: OnceLock<Regex> = OnceLock::new();
    static JSON_SECRET_RE: OnceLock<Regex> = OnceLock::new();
    static KV_SECRET_RE: OnceLock<Regex> = OnceLock::new();
    static CLI_FLAG_SECRET_RE: OnceLock<Regex> = OnceLock::new();
    static MYSQL_P_RE: OnceLock<Regex> = OnceLock::new();

    let r2 = R2_RE.get_or_init(|| {
        Regex::new(r"(?i)\b[0-9a-f]{32}(\.[a-z0-9-]+)?\.r2\.cloudflarestorage\.com\b").unwrap()
    });
    let r2_acct_kv = R2_ACCT_KV_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(\b(?:account(?:_id|\s+id)?|r2_account(?:_id)?|cf_account(?:_id)?|cloudflare_account(?:_id)?)\s*(?:[:=]\s*|\s+)["']?)[0-9a-f]{32}\b"#,
        )
        .unwrap()
    });
    let sig = SIG_RE.get_or_init(|| Regex::new(r"(?i)(X-Amz-Signature=)[0-9a-f]+").unwrap());
    let cred = CRED_RE.get_or_init(|| Regex::new(r#"(?i)(X-Amz-Credential=)[^&\s"']+"#).unwrap());
    let sec_tok =
        SEC_TOK_RE.get_or_init(|| Regex::new(r#"(?i)(X-Amz-Security-Token=)[^&\s"']+"#).unwrap());
    let aws4_cred = AWS4_CRED_RE
        .get_or_init(|| Regex::new(r#"(?i)(^|[\s,])(Credential=)[^,&\s"']+"#).unwrap());
    let aws4_sig = AWS4_SIG_RE
        .get_or_init(|| Regex::new(r"(?i)(^|[\s,])(Signature=)[0-9a-f]{16,}").unwrap());
    let userinfo = USERINFO_RE.get_or_init(|| {
        Regex::new(r"(?i)((?:https?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|sftp|ftp)://)[^/\s@]+@").unwrap()
    });
    let bearer = BEARER_RE.get_or_init(|| {
        Regex::new(r"(?i)(Authorization\s*:\s*Bearer\s+|Bearer\s+)[A-Za-z0-9._~+/=-]{8,}").unwrap()
    });
    let basic = BASIC_RE.get_or_init(|| {
        Regex::new(r"(?i)(Authorization\s*:\s*Basic\s+|\bBasic\s+)[A-Za-z0-9+/=]{8,}").unwrap()
    });
    let pem = PEM_RE.get_or_init(|| {
        Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)?").unwrap()
    });
    let aws_key = AWS_KEY_RE
        .get_or_init(|| Regex::new(r"(?i)(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}").unwrap());
    let sk_key = SK_KEY_RE.get_or_init(|| {
        Regex::new(r"sk-(?:ant-[A-Za-z0-9_-]{8,}|proj-[A-Za-z0-9_-]{8,}|[A-Za-z0-9_-]{20,})")
            .unwrap()
    });
    let stripe_key = STRIPE_KEY_RE.get_or_init(|| {
        Regex::new(r"(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}").unwrap()
    });
    let gitlab_tok = GITLAB_TOK_RE
        .get_or_init(|| Regex::new(r"glpat-[A-Za-z0-9_-]{16,}").unwrap());
    let gh_tok = GH_TOK_RE.get_or_init(|| {
        Regex::new(r"(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9]{10,}_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9]{20,})")
            .unwrap()
    });
    let npm_tok = NPM_TOK_RE
        .get_or_init(|| Regex::new(r"npm_[A-Za-z0-9]{20,}").unwrap());
    let slack_tok =
        SLACK_TOK_RE.get_or_init(|| Regex::new(r"xox[baprs]-[A-Za-z0-9-]{10,}").unwrap());
    let google_key =
        GOOGLE_KEY_RE.get_or_init(|| Regex::new(r"AIza[0-9A-Za-z_-]{20,}").unwrap());
    let gocspx =
        GOCSPX_RE.get_or_init(|| Regex::new(r"GOCSPX-[A-Za-z0-9_-]{16,}").unwrap());
    let ya29 = YA29_RE.get_or_init(|| Regex::new(r"ya29\.[A-Za-z0-9._-]{20,}").unwrap());
    let grefresh = GREFRESH_RE.get_or_init(|| Regex::new(r"1//[A-Za-z0-9_-]{20,}").unwrap());
    let hf_tok = HF_TOK_RE.get_or_init(|| Regex::new(r"(?:hf_|pypi-)[A-Za-z0-9_-]{20,}").unwrap());
    let sg_tok = SG_TOK_RE
        .get_or_init(|| Regex::new(r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}").unwrap());
    let twilio_sk =
        TWILIO_SK_RE.get_or_init(|| Regex::new(r"SK[0-9a-fA-F]{32}").unwrap());
    let slack_hook = SLACK_HOOK_RE.get_or_init(|| {
        Regex::new(r"(?i)https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")
            .unwrap()
    });
    let jwt = JWT_RE.get_or_init(|| {
        Regex::new(r"eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}").unwrap()
    });
    let json_secret = JSON_SECRET_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)("(?:[a-z0-9_.-]*(?:password|passwd|passphrase|apikey)|[a-z0-9_.-]+[_-]pwd|(?:[a-z0-9_.-]*[_-])?(?:token|secret|api[_-]?key|access[_-]?key(?:[_-]?id)?|secret[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|auth[_-]?key|master[_-]?key|credential|authorization|pw|pass))"\s*:\s*")[^"]*(")"#,
        )
        .unwrap()
    });
    let kv = KV_SECRET_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)((?:^|[\s,;{(&?'"-])(?:[a-z0-9_.-]*(?:password|passwd|passphrase|apikey)|[a-z0-9_.-]+[_-]pwd|(?:[a-z0-9_.-]*[_-])?(?:token|secret|api[_-]?key|access[_-]?key(?:[_-]?id)?|secret[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|auth[_-]?key|master[_-]?key|credential|pw|pass))\s*([:=])\s*["']?)([^\s"',&;})]+)"#,
        )
        .unwrap()
    });
    let cli_flag_secret = CLI_FLAG_SECRET_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)((?:^|[\s,;{(&'"])--(?:[a-z0-9_-]*(?:password|passwd|passphrase|apikey)|(?:[a-z0-9_-]*[_-])?(?:token|secret|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|auth[_-]?key|master[_-]?key|credential|pw|pwd|pass))(?:\s+|=)["']?)([^\s"',&;})-][^\s"',&;})]*)"#,
        )
        .unwrap()
    });
    let mysql_p = MYSQL_P_RE.get_or_init(|| {
        Regex::new(r#"(?i)(\bmysql(?:admin|dump)?\s+(?:[^\n]{0,120}\s+)?-p["']?)([^\s"',&;})]+)"#)
            .unwrap()
    });

    let s = r2.replace_all(raw, "<r2-account>$1.r2.cloudflarestorage.com");
    let s = r2_acct_kv.replace_all(&s, "${1}<r2-account>");
    let s = sig.replace_all(&s, "${1}<redacted>");
    let s = cred.replace_all(&s, "${1}<redacted>");
    let s = sec_tok.replace_all(&s, "${1}<redacted>");
    let s = aws4_cred.replace_all(&s, "${1}${2}<redacted>");
    let s = aws4_sig.replace_all(&s, "${1}${2}<redacted>");
    let s = userinfo.replace_all(&s, "${1}<redacted>@");
    let s = bearer.replace_all(&s, "${1}<redacted>");
    let s = basic.replace_all(&s, "${1}<redacted>");
    let s = pem.replace_all(&s, "<redacted-private-key>");
    let s = replace_alnum_bounded(&s, aws_key, "<redacted>");
    let s = replace_alnum_bounded(&s, sk_key, "<redacted>");
    let s = replace_alnum_bounded(&s, stripe_key, "<redacted>");
    let s = replace_alnum_bounded(&s, gitlab_tok, "<redacted>");
    let s = replace_alnum_bounded(&s, gh_tok, "<redacted>");
    let s = replace_alnum_bounded(&s, npm_tok, "<redacted>");
    let s = replace_alnum_bounded(&s, slack_tok, "<redacted>");
    let s = replace_alnum_bounded(&s, google_key, "<redacted>");
    let s = replace_alnum_bounded(&s, gocspx, "<redacted>");
    let s = replace_alnum_bounded(&s, ya29, "<redacted>");
    let s = replace_alnum_bounded(&s, grefresh, "<redacted>");
    let s = replace_alnum_bounded(&s, hf_tok, "<redacted>");
    let s = replace_alnum_bounded(&s, sg_tok, "<redacted>");
    let s = replace_alnum_bounded(&s, twilio_sk, "<redacted>");
    let s = slack_hook.replace_all(&s, "https://hooks.slack.com/services/<redacted>");
    let s = replace_alnum_bounded(&s, jwt, "<redacted-jwt>");
    let s = json_secret.replace_all(&s, "${1}<redacted>${2}");
    let s = cli_flag_secret.replace_all(&s, "${1}<redacted>");
    let s = mysql_p.replace_all(&s, "${1}<redacted>");
    let s_owned = s.into_owned();
    let mut out = kv
        .replace_all(&s_owned, |caps: &regex::Captures| {
            let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let sep = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if sep == ":" {
                let val_start = caps.get(3).map(|m| m.start()).unwrap_or(s_owned.len());
                let rest_low = s_owned[val_start..].to_ascii_lowercase();
                if rest_low.starts_with("no such file")
                    || rest_low.starts_with("permission denied")
                    || rest_low.starts_with("is a directory")
                    || rest_low.starts_with("not a directory")
                    || rest_low.starts_with("operation not permitted")
                    || rest_low.starts_with("file exists")
                    || rest_low.starts_with("invalid argument")
                    || rest_low.starts_with("os error")
                    || rest_low.starts_with("broken pipe")
                {
                    return full.to_string();
                }
            }
            format!("{}<redacted>", &caps[1])
        })
        .into_owned();
    if out
        .chars()
        .any(|c| crate::apfs::is_unsafe_control_or_bidi(c) && c != '\n' && c != '\t')
    {
        let mut sanitized = String::with_capacity(out.len());
        for c in out.chars() {
            if crate::apfs::is_unsafe_control_or_bidi(c) && c != '\n' && c != '\t' {
                for ec in c.escape_debug() {
                    sanitized.push(ec);
                }
            } else {
                sanitized.push(c);
            }
        }
        out = sanitized;
    }
    out
}

/// Escape all Unicode control and bidi-override characters (including ESC, BEL, CR, LF, DEL 0x7f,
/// and U+202A–U+202E / U+2066–U+2069) into printable ASCII debug escapes so untrusted paths can
/// never inject raw control or spoofing bytes into terminal or JSON outputs.
pub fn escape_path_controls(s: &str) -> String {
    if !s.chars().any(crate::apfs::is_unsafe_control_or_bidi) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if crate::apfs::is_unsafe_control_or_bidi(c) {
            for ec in c.escape_debug() {
                out.push(ec);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Quote a path or argument safely for POSIX `sh` / `bash` / `zsh` copy-paste commands using single
/// quotes so backticks, `$var`, `$(...)`, `!`, quotes, globs, and whitespace can never expand.
/// Simple ASCII arguments containing only `[A-Za-z0-9._/@:+-]` remain clean and unquoted.
pub fn shell_quote(s: &str) -> String {
    let clean = escape_path_controls(s);
    if !clean.is_empty()
        && clean.bytes().all(|b| {
            matches!(
                b,
                b'A'..=b'Z'
                    | b'a'..=b'z'
                    | b'0'..=b'9'
                    | b'.'
                    | b'_'
                    | b'/'
                    | b'@'
                    | b':'
                    | b'+'
                    | b'-'
            )
        })
    {
        return clean;
    }
    let mut out = String::with_capacity(clean.len() + 2);
    out.push('\'');
    for ch in clean.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Quote a positional filesystem path for copy-paste CLI commands: prefixes paths starting with
/// `-` with `./` so CLI option parsers never misinterpret filenames like `-rf.bin` or `--help.bin`
/// as flags, then applies POSIX single-quote escaping via `shell_quote`.
pub fn shell_quote_path(s: &str) -> String {
    if s.starts_with('-') {
        shell_quote(&format!("./{s}"))
    } else {
        shell_quote(s)
    }
}

/// Format an arbitrary search query command safely for `swapdrive search ...`.
pub fn format_search_hint(tok: &str, want_json: bool) -> String {
    let q = shell_quote(tok);
    let j = if want_json { " --json" } else { "" };
    if tok.starts_with('-') {
        format!("swapdrive search{j} -- {q}")
    } else {
        format!("swapdrive search {q}{j}")
    }
}

/// Structured errors so CLI maps:
/// - STOP / policy / config / invalid-arg / lock refusals -> exit code 2
/// - auth failures -> exit code 3
/// - free-disk floor refusals -> exit code 4
/// - conditional-create / CAS conflict -> exit code 5
/// - transient/missing runtime failures -> exit code 1
#[derive(Debug, Error)]
pub enum SwapError {
    #[error("refused: {0}")]
    Refused(String),

    #[error("refused (lock busy): {0}")]
    LockBusy(String),

    #[error("stopped: {0}")]
    Stopped(String),

    #[error("config error: {0}")]
    Config(String),

    #[error("invalid argument: {0}")]
    InvalidArg(String),

    #[error("auth error: {0}")]
    Auth(String),

    #[error("insufficient free disk: {0}")]
    DiskFloor(String),

    #[error("not found: {0}")]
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

    pub fn lock_busy(msg: impl Into<String>) -> anyhow::Error {
        Self::LockBusy(redact_sensitive(&msg.into())).into()
    }

    pub fn stopped(msg: impl Into<String>) -> anyhow::Error {
        Self::Stopped(redact_sensitive(&msg.into())).into()
    }

    pub fn config(msg: impl Into<String>) -> anyhow::Error {
        Self::Config(redact_sensitive(&msg.into())).into()
    }

    pub fn invalid_arg(msg: impl Into<String>) -> anyhow::Error {
        Self::InvalidArg(redact_sensitive(&msg.into())).into()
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

/// Structured, self-healing error envelope emitted by `--json` (or `SWAPDRIVE_OUTPUT=json`)
/// and formatted cleanly on stderr in human mode.
#[derive(Clone, Debug, Serialize)]
pub struct ErrorEnvelope {
    pub ok: bool,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    pub exit_code: i32,
    pub retryable: bool,
    pub error: String,
    pub hint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_command: Option<String>,
}

pub fn error_kind_for(err: &anyhow::Error) -> &'static str {
    for cause in err.chain() {
        if let Some(ce) = cause.downcast_ref::<SwapError>() {
            return match ce {
                SwapError::Refused(_) | SwapError::LockBusy(_) => "refused",
                SwapError::Stopped(_) => "stopped",
                SwapError::Config(_) => "config",
                SwapError::InvalidArg(_) => "invalid_arg",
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
    if msg.contains("invalid byte size") || msg.contains("invalid --set") || msg.contains("unknown --set") {
        "invalid_arg"
    } else if msg.contains("swapdrive.toml")
        || msg.contains("config")
        || msg.contains("unknown drive")
        || msg.contains("must be >=")
        || msg.contains("must be <=")
        || msg.contains("must be > 0")
    {
        "config"
    } else if msg.contains("checksum")
        || msg.contains("sha256")
        || msg.contains("tamper")
        || msg.contains("manifest verification failed")
    {
        "integrity"
    } else if msg.contains("429") || msg.contains("rate limit") {
        "rate_limited"
    } else if msg.contains("timeout") || msg.contains("timed out") {
        "timeout"
    } else if msg.contains("oauth") || msg.contains("credential") || msg.contains("token") {
        "auth"
    } else {
        "other"
    }
}

pub fn exit_code_for(err: &anyhow::Error) -> i32 {
    for cause in err.chain() {
        if let Some(ce) = cause.downcast_ref::<SwapError>() {
            return match ce {
                SwapError::Refused(_)
                | SwapError::LockBusy(_)
                | SwapError::Stopped(_)
                | SwapError::Config(_)
                | SwapError::InvalidArg(_) => 2,
                SwapError::Auth(_) => 3,
                SwapError::DiskFloor(_) => 4,
                SwapError::Conflict(_) => 5,
                SwapError::Missing(_) | SwapError::Remote(_) => 1,
            };
        }
        if cause.downcast_ref::<toml::de::Error>().is_some() {
            return 2;
        }
    }
    1
}

fn extract_stop_file_label(msg: &str) -> Option<String> {
    if let Some(idx) = msg.find(" at ") {
        let rest = &msg[idx + 4..];
        let tok = rest
            .split(|c: char| c == ';' || c == ')' || c.is_whitespace())
            .next()
            .unwrap_or("")
            .trim_matches(|c| c == '"' || c == '\'' || c == '`');
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    }
    if let Some(start) = msg.find('(') {
        if let Some(end) = msg[start + 1..].find(')') {
            let inner = msg[start + 1..start + 1 + end].trim();
            if !inner.is_empty() && !inner.contains(' ') {
                return Some(inner.to_string());
            }
        }
    }
    None
}

/// Build a full self-healing diagnostic envelope for any runtime error.
pub fn diagnose_error(err: &anyhow::Error) -> ErrorEnvelope {
    let kind = error_kind_for(err);
    let exit_code = exit_code_for(err);
    let msg = redact_sensitive(&format!("{err:#}"));
    let low = msg.to_ascii_lowercase();

    let is_typed_lock_busy = err
        .chain()
        .any(|c| matches!(c.downcast_ref::<SwapError>(), Some(SwapError::LockBusy(_))));

    let (reason, retryable, hint, next_command): (Option<&'static str>, bool, String, Option<String>) =
        match kind {
            "stopped" => {
                let stop_label = extract_stop_file_label(&msg)
                    .unwrap_or_else(|| ".swapdrive/STOP".to_string());
                (
                    Some("stop_file"),
                    false,
                    format!(
                        "A {stop_label} kill switch is active and blocks write operations. Have a human operator verify it is safe and remove {stop_label} before retrying."
                    ),
                    Some("swapdrive status --json".to_string()),
                )
            }
            "refused" => {
                if is_typed_lock_busy
                    || low.contains("write lock")
                    || low.contains("write lease")
                    || low.contains("write.lock")
                    || low.contains("drive.lock")
                    || low.contains("active writer")
                    || low.contains("lock busy")
                {
                    (
                        Some("lock_busy"),
                        true,
                        "Another SwapDrive writer currently holds write.lock; read commands (status, ls, info, pull) remain unblocked."
                            .to_string(),
                        Some("swapdrive status --json".to_string()),
                    )
                } else if low.contains("destination already exists") {
                    (
                        Some("already_exists"),
                        false,
                        "Destination path already exists; choose a different destination or remove the existing target first."
                            .to_string(),
                        Some("swapdrive ls --json".to_string()),
                    )
                } else if low.contains("already exists") {
                    let is_cfg = low.contains("swapdrive.toml") || low.contains("cold.toml");
                    (
                        Some("already_exists"),
                        false,
                        if is_cfg {
                            "Target file already exists; inspect existing setup or pass --force only if you intend to overwrite it."
                                .to_string()
                        } else {
                            "Target output file already exists; choose a different path or remove the existing file first."
                                .to_string()
                        },
                        if is_cfg {
                            Some("swapdrive doctor --json".to_string())
                        } else {
                            None
                        },
                    )
                } else if low.contains("already inside an existing swapdrive drive") {
                    (
                        Some("enclosing_drive"),
                        false,
                        "This directory is already inside a parent SwapDrive drive; run onboard from the drive root or pass --force only if you intentionally want a nested drive."
                            .to_string(),
                        Some("swapdrive doctor --json".to_string()),
                    )
                } else if low.contains("standard_ia")
                    || low.contains("max_ia_restore_bytes")
                    || low.contains("max-ia-bytes")
                    || low.contains("ia retrieval")
                    || low.contains("ia cap")
                    || low.contains("ia_cap")
                {
                    (
                        Some("ia_cap_exceeded"),
                        false,
                        "Requested restore exceeds the STANDARD_IA retrieval cap; narrow paths or raise --max-ia-bytes."
                            .to_string(),
                        Some("swapdrive pull --dry-run --json".to_string()),
                    )
                } else if low.contains("escapes drive root")
                    || low.contains("outside drive root")
                    || low.contains("inside drive root")
                    || low.contains("drive-letter")
                    || low.contains("colon prefix")
                    || low.contains("control characters")
                    || low.contains("invalid remote key")
                    || low.contains("invalid logical path")
                    || low.contains("--key must not be empty")
                    || low.contains("remote key must not be empty")
                    || low.contains("logical path must not be empty")
                    || low.contains("traverses symlink")
                    || low.contains("traverses a symlink")
                {
                    (
                        Some("invalid_path"),
                        false,
                        "Pass a relative path inside the drive root without `..` or symlinks."
                            .to_string(),
                        Some("swapdrive ls --json".to_string()),
                    )
                } else if low.contains("presign")
                    || low.contains("local backend")
                    || low.contains("backend.kind = \"local\"")
                {
                    (
                        Some("unsupported_backend_op"),
                        false,
                        "This operation is not supported for the configured backend; inspect backend settings."
                            .to_string(),
                        Some("swapdrive describe config backend --json".to_string()),
                    )
                } else {
                    (
                        Some("policy_refused"),
                        false,
                        "Operation was refused by safety or policy rules; inspect command contract or file policy."
                            .to_string(),
                        Some("swapdrive explain policies".to_string()),
                    )
                }
            }
            "config" | "config_parse" => {
                if low.contains("no swapdrive.toml") {
                    (
                        Some("missing_config"),
                        false,
                        "No swapdrive.toml found in current or parent directories; run onboard to analyze this folder or pass -c/-d."
                            .to_string(),
                        Some("swapdrive onboard".to_string()),
                    )
                } else if low.contains("not registered") || low.contains("unknown drive") {
                    (
                        Some("unknown_drive"),
                        false,
                        "Named drive was not found in ~/.config/swapdrive/drives.toml; list or register drives first."
                            .to_string(),
                        Some("swapdrive drives list --json".to_string()),
                    )
                } else if low.contains("keychain_prefix") {
                    (
                        Some("missing_keychain_prefix"),
                        false,
                        "Set keychain_prefix under [auth.ro] or [auth.rw] in swapdrive.toml before storing Keychain credentials."
                            .to_string(),
                        Some("swapdrive describe config auth --json".to_string()),
                    )
                } else if low.contains("--set") {
                    (
                        Some("invalid_set_value"),
                        false,
                        "The --set override value failed config validation or type parsing; inspect valid types with `swapdrive describe config`."
                            .to_string(),
                        Some("swapdrive describe config --json".to_string()),
                    )
                } else if low.contains("is a directory") {
                    (
                        Some("invalid_config_path"),
                        false,
                        "The configured path points to a directory instead of a swapdrive.toml file; pass `-c <dir>/swapdrive.toml` or update ~/.config/swapdrive/drives.toml with `swapdrive drives add`."
                            .to_string(),
                        None,
                    )
                } else if low.contains("drives.toml") {
                    (
                        Some("invalid_drives_registry"),
                        false,
                        "The drive registry at ~/.config/swapdrive/drives.toml contains invalid TOML; fix the syntax error at the highlighted line before retrying."
                            .to_string(),
                        None,
                    )
                } else {
                    (
                        Some("invalid_config"),
                        false,
                        "Configuration failed validation or parsing; inspect valid keys with `swapdrive describe config`."
                            .to_string(),
                        Some("swapdrive config validate".to_string()),
                    )
                }
            }
            "invalid_arg" => {
                if low.contains("unknown --set key") {
                    let next = msg
                        .split("did you mean \"")
                        .nth(1)
                        .and_then(|rest| rest.split('"').next())
                        .filter(|s| !s.is_empty())
                        .map(|cand| format!("swapdrive describe config {cand} --json"))
                        .unwrap_or_else(|| "swapdrive describe config --json".to_string());
                    (
                        Some("unknown_set_key"),
                        false,
                        "Check valid dotted config keys and value types with `swapdrive describe config`."
                            .to_string(),
                        Some(next),
                    )
                } else if low.contains("invalid --set override value") {
                    (
                        Some("invalid_set_value"),
                        false,
                        "The --set override value does not match the key's expected type or enum; inspect valid values with `swapdrive describe config`."
                            .to_string(),
                        Some("swapdrive describe config --json".to_string()),
                    )
                } else if low.contains("--set") {
                    (
                        Some("invalid_set_syntax"),
                        false,
                        "Use `--set section.key=value` syntax (for example `--set budget.hot_cap_bytes=16GiB`)."
                            .to_string(),
                        Some("swapdrive describe config --json".to_string()),
                    )
                } else if low.contains("unknown explain topic") {
                    let next = msg
                        .split("did you mean \"")
                        .nth(1)
                        .and_then(|rest| rest.split('"').next())
                        .filter(|s| !s.is_empty())
                        .map(|cand| format!("swapdrive explain {cand}"))
                        .unwrap_or_else(|| "swapdrive explain".to_string());
                    (
                        Some("unknown_topic"),
                        false,
                        "Run `swapdrive explain` to list all curated topics or `swapdrive explain path <file>` for a live file check."
                            .to_string(),
                        Some(next),
                    )
                } else if low.contains("unknown config key") {
                    let next = msg
                        .split("did you mean \"")
                        .nth(1)
                        .and_then(|rest| rest.split('"').next())
                        .filter(|s| !s.is_empty())
                        .map(|cand| format!("swapdrive describe config {cand} --json"))
                        .unwrap_or_else(|| "swapdrive describe config --json".to_string());
                    (
                        Some("unknown_config_key"),
                        false,
                        "List all configuration sections and keys with `swapdrive describe config`."
                            .to_string(),
                        Some(next),
                    )
                } else if low.contains("--zstd") {
                    (
                        Some("binary_zstd_stdout"),
                        false,
                        "Write zstd-compressed manifests to a file with `-o <path.json.zst>` instead of streaming binary to stdout."
                            .to_string(),
                        Some("swapdrive manifest export --zstd -o manifest.json.zst".to_string()),
                    )
                } else if low.contains("unknown command \"") {
                    let next = if let Some(rest) = msg
                        .split("run `swapdrive describe config ")
                        .nth(1)
                        .or_else(|| msg.split("Run `swapdrive describe config ").nth(1))
                    {
                        rest.split('`')
                            .next()
                            .filter(|s| !s.is_empty())
                            .map(|cfg_tok| format!("swapdrive describe config {cfg_tok} --json"))
                            .unwrap_or_else(|| "swapdrive describe config --json".to_string())
                    } else if let Some(rest) = msg.split("did you mean \"").nth(1) {
                        rest.split('"')
                            .next()
                            .filter(|s| !s.is_empty())
                            .map(|cmd| format!("swapdrive describe {cmd} --json"))
                            .unwrap_or_else(|| "swapdrive search".to_string())
                    } else if let Some(rest) = msg.split("unknown command \"").nth(1) {
                        rest.split('"')
                            .next()
                            .filter(|s| !s.is_empty())
                            .map(|tok| format_search_hint(tok, true))
                            .unwrap_or_else(|| "swapdrive search --json".to_string())
                    } else {
                        "swapdrive search --json".to_string()
                    };
                    (
                        Some("unknown_command"),
                        false,
                        "Search available commands by keyword or inspect the compact index with `swapdrive describe --json`."
                            .to_string(),
                        Some(next),
                    )
                } else if low.contains("swapdrive_output") {
                    (
                        Some("invalid_env"),
                        false,
                        "Set SWAPDRIVE_OUTPUT to `json`, `human`, `text`, or unset it."
                            .to_string(),
                        Some("swapdrive describe --json".to_string()),
                    )
                } else if low.contains("explain path")
                    || low.contains("escapes drive root")
                    || low.contains("outside drive root")
                    || low.contains("relative to the drive root")
                    || low.contains("traverses a symlink")
                    || low.contains("traverses symlink")
                {
                    (
                        Some("invalid_explain_path"),
                        false,
                        "Pass a relative path inside the drive root without `..` or symlinks."
                            .to_string(),
                        Some("swapdrive ls --json".to_string()),
                    )
                } else if low.contains("invalid --tag") || low.contains("invalid --limit") || low.contains("invalid --kind") || low.contains("invalid --capability") {
                    (
                        Some("invalid_search_filter"),
                        false,
                        "Inspect supported search filters and ranges with `swapdrive describe search --json`."
                            .to_string(),
                        Some("swapdrive describe search --json".to_string()),
                    )
                } else if low.contains("--max-steps") || low.contains("code plan") || low.contains("workflow") || low.contains("step ") || low.contains("unknown op") || low.contains("unknown field") || low.contains("missing field") || low.contains("cannot access field") || low.contains("cannot compare") {
                    (
                        Some("invalid_code_plan"),
                        false,
                        "Validate workflow syntax, allowed ops, and per-op args with `swapdrive describe code --json`."
                            .to_string(),
                        Some("swapdrive describe code --json".to_string()),
                    )
                } else if low.contains("byte size") {
                    (
                        Some("invalid_bytesize"),
                        false,
                        "Use binary or decimal size units such as 64MiB, 16GiB, 500MB, or 0."
                            .to_string(),
                        Some("swapdrive describe config budget.hot_cap_bytes".to_string()),
                    )
                } else {
                    (
                        Some("invalid_argument"),
                        false,
                        "Check required arguments and allowed values using `swapdrive describe <command>`."
                            .to_string(),
                        Some("swapdrive describe --json".to_string()),
                    )
                }
            }
            "auth" => (
                Some("missing_or_invalid_credentials"),
                false,
                "Check configured credentials for your backend (R2/S3 env/Keychain/rclone or Google Drive OAuth)."
                    .to_string(),
                Some("swapdrive auth status --json".to_string()),
            ),
            "disk_floor" | "disk_full" => (
                Some("host_free_below_floor"),
                false,
                "Local free disk space would drop below budget.min_host_free_bytes; evict cold files or pull a smaller subset."
                    .to_string(),
                Some("swapdrive plan --json".to_string()),
            ),
            "conflict" => (
                Some("remote_conflict"),
                false,
                "Remote object already exists with different content or failed conditional-create (If-None-Match: *)."
                    .to_string(),
                Some("swapdrive reconcile --json".to_string()),
            ),
            "missing" => (
                Some("object_or_file_missing"),
                false,
                "Target file, stub, or remote object does not exist; inspect tracked paths with `swapdrive ls`."
                    .to_string(),
                Some("swapdrive ls --json".to_string()),
            ),
            "integrity" => {
                if low.contains("manifest") {
                    (
                        Some("manifest_integrity_mismatch"),
                        false,
                        "Manifest verification failed; inspect mismatches with `swapdrive manifest verify` before restoring."
                            .to_string(),
                        Some("swapdrive describe manifest verify --json".to_string()),
                    )
                } else {
                    (
                        Some("checksum_mismatch"),
                        false,
                        "SHA-256 verification failed; do not trust the payload and run `swapdrive verify --remote`."
                            .to_string(),
                        Some("swapdrive verify --remote --json".to_string()),
                    )
                }
            }
            "timeout" | "network" | "rate_limited" | "remote" => (
                Some("transient_remote"),
                true,
                "Transient network or remote storage failure; retry safely (SwapDrive uploads and restores are idempotent)."
                    .to_string(),
                Some("swapdrive doctor --remote".to_string()),
            ),
            "state_db" => (
                Some("sqlite_error"),
                false,
                "Local SQLite catalog error; check catalog state or re-compact safely."
                    .to_string(),
                Some("swapdrive catalog status --json".to_string()),
            ),
            "not_found" => {
                if low.contains("cannot locate config") {
                    (
                        Some("missing_config"),
                        false,
                        "Specified config file does not exist; pass a valid `-c <path>` or run `swapdrive onboard`."
                            .to_string(),
                        Some("swapdrive onboard".to_string()),
                    )
                } else {
                    (
                        Some("path_not_found"),
                        false,
                        "Specified local file or config path does not exist; verify the path and retry."
                            .to_string(),
                        Some("swapdrive status --json".to_string()),
                    )
                }
            }
            "permission" => (
                Some("permission_denied"),
                false,
                "Filesystem permission denied; check file ownership and mode bits (env files require 0600)."
                    .to_string(),
                Some("swapdrive doctor".to_string()),
            ),
            _ => (
                None,
                false,
                "Run `swapdrive doctor` to inspect configuration, auth, and local state."
                    .to_string(),
                Some("swapdrive doctor".to_string()),
            ),
        };

    ErrorEnvelope {
        ok: false,
        kind,
        reason,
        exit_code,
        retryable,
        error: msg,
        hint,
        next_command,
    }
}

fn extract_clap_suggestion(raw: &str) -> Option<String> {
    for marker in [
        "a similar subcommand exists: '",
        "some similar subcommands exist: '",
    ] {
        if let Some(idx) = raw.find(marker) {
            let rest = &raw[idx + marker.len()..];
            if let Some(end) = rest.find('\'') {
                let cand = rest[..end].trim();
                if !cand.is_empty() {
                    return Some(cand.to_string());
                }
            }
        }
    }
    None
}

fn extract_unrecognized_subcommand(raw: &str) -> Option<String> {
    let marker = "unrecognized subcommand '";
    let start = raw.find(marker)? + marker.len();
    let rest = &raw[start..];
    let end = rest.find('\'')?;
    let cand = rest[..end].trim();
    if cand.is_empty() || cand.contains(' ') {
        None
    } else {
        Some(cand.to_string())
    }
}

fn rewrite_clap_subcommand_tip(msg: &str, best_leaf: Option<&str>) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    let mut skip_next_blank = false;
    for line in msg.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("tip: a similar subcommand exists:")
            || trimmed.starts_with("tip: some similar subcommands exist:")
        {
            if let Some(leaf) = best_leaf {
                out_lines.push(format!("  tip: a similar subcommand exists: '{leaf}'"));
            } else {
                skip_next_blank = true;
            }
            continue;
        }
        if skip_next_blank && line.trim().is_empty() {
            skip_next_blank = false;
            continue;
        }
        skip_next_blank = false;
        out_lines.push(line.to_string());
    }
    out_lines.join("\n")
}

/// Build a structured error envelope for clap CLI parse/usage failures when JSON output is active.
pub fn diagnose_usage(raw_msg: &str, hinted_cmd: Option<&str>) -> ErrorEnvelope {
    let redacted = redact_sensitive(raw_msg.trim());
    let unknown_sub = extract_unrecognized_subcommand(&redacted);
    let parent_hint = hinted_cmd.filter(|c| !c.is_empty());
    let typo_suggestion = unknown_sub
        .as_deref()
        .filter(|u| !(u.starts_with('<') && u.ends_with('>')))
        .and_then(|u| crate::introspect::suggest_subcommand_typo(parent_hint, u));
    let cleaned = if unknown_sub.is_some() {
        let tip_leaf = typo_suggestion.map(|s| s.rsplit(' ').next().unwrap_or(s));
        rewrite_clap_subcommand_tip(&redacted, tip_leaf)
    } else {
        redacted
    };
    let suggested = typo_suggestion
        .map(String::from)
        .or_else(|| parent_hint.map(String::from))
        .or_else(|| {
            if unknown_sub.is_some() {
                None
            } else {
                extract_clap_suggestion(&cleaned)
            }
        });
    let (next, hint) = match suggested.as_deref() {
        Some(c) => {
            let n = format!("swapdrive describe {c} --json");
            let h = format!("Check exact flags and examples for `{c}` with `{n}`.");
            (n, h)
        }
        None => {
            if let Some(unknown) = unknown_sub {
                let is_redacted_tok = unknown.starts_with('<') && unknown.ends_with('>');
                let has_search_tok =
                    !is_redacted_tok && unknown.chars().any(|c| c.is_ascii_alphanumeric());
                if has_search_tok {
                    let n = format_search_hint(&unknown, true);
                    let h = format!(
                        "Unrecognized command `{unknown}`; search available commands with `{n}` or inspect `swapdrive --help`."
                    );
                    (n, h)
                } else {
                    (
                        "swapdrive describe --json".to_string(),
                        format!(
                            "Unrecognized command `{unknown}`; inspect available commands with `swapdrive describe --json` or `swapdrive --help`."
                        ),
                    )
                }
            } else {
                (
                    "swapdrive describe --json".to_string(),
                    "Unknown command or invalid option; use `swapdrive search <query>` or `swapdrive describe --json` to discover commands."
                        .to_string(),
                )
            }
        }
    };
    ErrorEnvelope {
        ok: false,
        kind: "usage",
        reason: Some("cli_parse_error"),
        exit_code: 2,
        retryable: false,
        error: cleaned,
        hint,
        next_command: Some(next),
    }
}

#[cfg(test)]
mod tests {
    use super::{diagnose_error, error_kind_for, exit_code_for, redact_sensitive, SwapError};

    #[test]
    fn redacts_r2_account_ids_sigv4_and_oauth_secrets() {
        let msg = "GET https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com/b/k?X-Amz-Credential=AKIA/2026&X-Amz-Signature=deadbeef01 Authorization: Bearer ya29.SuperSecretToken123 refresh_token=1//abcXYZ999 client_secret=\"topsecret99\" failed";
        let out = redact_sensitive(msg);
        assert!(!out.contains("0123456789abcdef0123456789abcdef"));
        assert!(!out.contains("deadbeef01"));
        assert!(!out.contains("AKIA"));
        assert!(!out.contains("ya29.SuperSecretToken123"));
        assert!(!out.contains("1//abcXYZ999"));
        assert!(!out.contains("topsecret99"));
        assert!(out.contains("<r2-account>.r2.cloudflarestorage.com"));
        assert!(out.contains("X-Amz-Signature=<redacted>"));
        assert!(out.contains("X-Amz-Credential=<redacted>"));
        assert!(out.contains("Bearer <redacted>"));
        assert!(out.contains("refresh_token=<redacted>"));

        let extra = r#"{"client_secret":"jsonSec123","refresh_token":"jsonRef456","password":"pw789"} https://user:pass99@storage.example.com/obj?X-Amz-Security-Token=tokXYZ password=inlinepw"#;
        let extra_out = redact_sensitive(extra);
        for leaked in ["jsonSec123", "jsonRef456", "pw789", "user:pass99", "tokXYZ", "inlinepw"] {
            assert!(!extra_out.contains(leaked), "secret {leaked} leaked in: {extra_out}");
        }
        assert!(extra_out.contains("https://<redacted>@storage.example.com"));
        assert!(extra_out.contains("X-Amz-Security-Token=<redacted>"));

        let bare = "AKIAIOSFODNN7EXAMPLE sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWX ghp_1234567890abcdefghij xoxb-1234567890-abcdefghij secret: s3cr3tvalue Basic dXNlcjpwYXNz";
        let bare_out = redact_sensitive(bare);
        for leaked in [
            "AKIAIOSFODNN7EXAMPLE",
            "sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWX",
            "ghp_1234567890abcdefghij",
            "xoxb-1234567890-abcdefghij",
            "s3cr3tvalue",
            "dXNlcjpwYXNz",
        ] {
            assert!(!bare_out.contains(leaked), "bare token {leaked} leaked in: {bare_out}");
        }
        // Normal config/field names containing "secret" must not be mangled.
        assert_eq!(
            redact_sensitive("skipped_secret_or_sqlite=0 scan.secret_content_regex"),
            "skipped_secret_or_sqlite=0 scan.secret_content_regex"
        );
    }

    #[test]
    fn classifies_typed_and_message_error_buckets() {
        assert_eq!(error_kind_for(&SwapError::auth("bad key")), "auth");
        assert_eq!(exit_code_for(&SwapError::auth("bad key")), 3);
        assert_eq!(error_kind_for(&SwapError::disk_floor("low")), "disk_floor");
        assert_eq!(exit_code_for(&SwapError::disk_floor("low")), 4);
        assert_eq!(error_kind_for(&SwapError::stopped("STOP set")), "stopped");
        assert_eq!(exit_code_for(&SwapError::stopped("STOP set")), 2);
        assert_eq!(error_kind_for(&SwapError::config("no swapdrive.toml")), "config");
        assert_eq!(exit_code_for(&SwapError::config("no swapdrive.toml")), 2);
        assert_eq!(error_kind_for(&SwapError::invalid_arg("bad --set")), "invalid_arg");
        assert_eq!(exit_code_for(&SwapError::invalid_arg("bad --set")), 2);

        let lock_env = diagnose_error(&SwapError::refused("write lock busy (op=push pid=123)"));
        assert_eq!(lock_env.kind, "refused");
        assert_eq!(lock_env.reason, Some("lock_busy"));
        assert!(lock_env.retryable);
        assert!(!lock_env.hint.is_empty());

        let io_nf = anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::NotFound, "gone"));
        assert_eq!(error_kind_for(&io_nf), "not_found");
        let io_perm = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        ));
        assert_eq!(error_kind_for(&io_perm), "permission");
        let bad_json =
            anyhow::Error::new(serde_json::from_str::<serde_json::Value>("{").unwrap_err());
        assert_eq!(error_kind_for(&bad_json), "config_parse");
        assert_eq!(error_kind_for(&anyhow::anyhow!("unknown drive foo")), "config");
        assert_eq!(
            error_kind_for(&anyhow::anyhow!("budget.max_monthly_usd must be >= 0")),
            "config"
        );
        assert_eq!(
            error_kind_for(&anyhow::anyhow!("sha256 mismatch on pull")),
            "integrity"
        );
        assert_eq!(
            error_kind_for(&anyhow::anyhow!("429 too many requests")),
            "rate_limited"
        );
        assert_eq!(
            error_kind_for(&anyhow::anyhow!("unclassified failure")),
            "other"
        );
    }
}
