//! Strict URL parsing and positive allowlist validation for remote CAS transports.

use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
};

use xqua_os::{Error, Result};

/// Parsed and validated remote CAS URL across the supported transports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteUrl {
    /// Local or mounted filesystem mirror (`file:///abs/path`).
    File { root: PathBuf },
    /// HTTP/1.1 or HTTPS remote CAS server.
    Http {
        tls: bool,
        host: String,
        port: Option<u16>,
        prefix: String,
    },
    /// Amazon S3 or S3-compatible object bucket (`s3://bucket[/prefix]`).
    S3 { bucket: String, prefix: String },
    /// Remote `xqua server --stdio` over SSH (`ssh://[user@]host[:port]/abs/path`).
    Ssh {
        user: Option<String>,
        host: String,
        port: Option<u16>,
        path: String,
    },
    /// GitHub Actions Cache API v2 (`gha://` or `gha://<prefix>`).
    Gha { prefix: String },
}

impl RemoteUrl {
    /// Sanitized URL string guaranteed to contain zero credentials.
    pub fn sanitized(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for RemoteUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RemoteUrl::File { root } => {
                let s = root.to_string_lossy();
                if let Some(unc) = s.strip_prefix(r"\\") {
                    write!(f, "file://{}", unc.replace('\\', "/"))
                } else {
                    let norm = s.replace('\\', "/");
                    if norm.starts_with('/') {
                        write!(f, "file://{norm}")
                    } else {
                        write!(f, "file:///{norm}")
                    }
                }
            }
            RemoteUrl::Http {
                tls,
                host,
                port,
                prefix,
            } => {
                let scheme = if *tls { "https" } else { "http" };
                match port {
                    Some(port) => write!(f, "{scheme}://{host}:{port}"),
                    None => write!(f, "{scheme}://{host}"),
                }?;
                if !prefix.is_empty() {
                    write!(f, "/{prefix}")?;
                }
                Ok(())
            }
            RemoteUrl::S3 { bucket, prefix } => {
                let trimmed = prefix.trim_matches('/');
                if trimmed.is_empty() {
                    write!(f, "s3://{bucket}")
                } else {
                    write!(f, "s3://{bucket}/{trimmed}")
                }
            }
            RemoteUrl::Ssh {
                user,
                host,
                port,
                path,
            } => {
                write!(f, "ssh://")?;
                if let Some(user) = user {
                    write!(f, "{user}@")?;
                }
                write!(f, "{host}")?;
                if let Some(port) = port {
                    write!(f, ":{port}")?;
                }
                write!(f, "{path}")
            }
            RemoteUrl::Gha { prefix } => {
                let trimmed = prefix.trim_matches('/');
                if trimmed.is_empty() {
                    write!(f, "gha://default")
                } else {
                    write!(f, "gha://{trimmed}")
                }
            }
        }
    }
}

/// True when `host` is a literal loopback hostname or IP address.
pub fn is_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return ip.is_loopback();
    }
    let inner = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = inner.parse::<Ipv6Addr>() {
        return ip.is_loopback();
    }
    false
}

/// True when the raw URL appears to embed credentials, query strings, or fragments.
pub fn has_embedded_credentials(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.contains(['?', '#']) {
        return true;
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    if scheme.eq_ignore_ascii_case("ssh") {
        authority
            .split_once('@')
            .is_some_and(|(user, _)| user.contains(':'))
    } else {
        authority.contains('@')
    }
}

/// Parse and validate a remote CAS URL.
pub fn parse_url(raw: &str, allow_insecure_http: bool) -> Result<RemoteUrl> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::usage(
            "remote.bad_url",
            "remote URL must not contain control characters",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::usage("remote.bad_url", "remote URL is empty"));
    }
    if trimmed.contains(['?', '#']) {
        return Err(Error::operational(
            "workspace.remote_token_forbidden",
            "remote URL must not contain query parameters or fragments",
        ));
    }
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| Error::usage("remote.bad_url", "remote URL must include scheme://"))?;
    let scheme_lower = scheme.to_ascii_lowercase();
    match scheme_lower.as_str() {
        "file" => Ok(RemoteUrl::File {
            root: parse_file_url_path(rest, cfg!(windows))?,
        }),
        "http" | "https" => parse_http_url(scheme_lower == "https", rest, allow_insecure_http),
        "s3" => parse_s3_url(rest),
        "ssh" => parse_ssh_url(rest),
        "gha" => parse_gha_url(rest),
        _ => Err(Error::usage(
            "remote.bad_url",
            format!("unsupported remote scheme: {scheme}"),
        )),
    }
}

/// Parse the path component after `file://` under POSIX or Windows path rules.
pub fn parse_file_url_path(rest: &str, windows_semantics: bool) -> Result<PathBuf> {
    if rest.is_empty() || rest.contains(['\\', '?', '#']) {
        return Err(Error::usage("remote.bad_url", "invalid file:// URL path"));
    }
    if rest.split('/').any(|seg| seg == "..") {
        return Err(Error::usage(
            "remote.bad_url",
            "file:// URL must not contain '..'",
        ));
    }
    if windows_semantics {
        let local_rest = rest.strip_prefix("localhost/").map(|s| format!("/{s}"));
        let candidate = local_rest.as_deref().unwrap_or(rest);
        if let Some(after_slash) = candidate.strip_prefix('/') {
            let bytes = after_slash.as_bytes();
            if bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'/'
            {
                let trimmed = after_slash.trim_end_matches('/');
                if trimmed.len() == 2 {
                    return Ok(PathBuf::from(format!("{trimmed}/")));
                }
                return Ok(PathBuf::from(trimmed));
            }
            return Err(Error::usage(
                "remote.bad_url",
                "Windows file:// URL requires a drive letter like file:///C:/path",
            ));
        }
        // UNC path: file://server/share/...
        let mut parts = rest.split('/');
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        if server.is_empty()
            || share.is_empty()
            || server == "."
            || server == ".."
            || share == "."
            || share == ".."
            || server.contains(['@', ':'])
        {
            return Err(Error::usage(
                "remote.bad_url",
                "invalid UNC path in file:// URL",
            ));
        }
        let trimmed = rest.trim_end_matches('/');
        let unc = format!("\\\\{}", trimmed.replace('/', "\\"));
        return Ok(PathBuf::from(unc));
    }

    let posix = if let Some(after_localhost) = rest.strip_prefix("localhost/") {
        format!("/{after_localhost}")
    } else if rest.starts_with('/') {
        rest.to_string()
    } else {
        return Err(Error::usage(
            "remote.bad_url",
            "file:// URL must use an absolute path (file:///abs/path)",
        ));
    };
    let trimmed = if posix.len() > 1 {
        posix.trim_end_matches('/')
    } else {
        posix.as_str()
    };
    if trimmed.is_empty() || trimmed == "/" {
        return Err(Error::usage(
            "remote.bad_url",
            "file:// URL root path cannot be empty or '/'",
        ));
    }
    Ok(PathBuf::from(trimmed))
}

fn parse_http_url(tls: bool, rest: &str, allow_insecure_http: bool) -> Result<RemoteUrl> {
    if rest.is_empty() || rest.contains('\\') {
        return Err(Error::usage("remote.bad_url", "invalid http(s) remote URL"));
    }
    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err(Error::operational(
            "workspace.remote_token_forbidden",
            "embedded credentials are forbidden in http(s) remote URLs",
        ));
    }
    let (host, port) = parse_host_port(authority)?;
    let prefix = normalize_http_prefix(raw_path)?;
    if !tls && !is_loopback(&host) && !allow_insecure_http {
        return Err(Error::operational(
            "remote.tls_required",
            format!("non-loopback http://{host} requires allow_insecure_http = true"),
        ));
    }
    Ok(RemoteUrl::Http {
        tls,
        host,
        port,
        prefix,
    })
}

fn parse_host_port(authority: &str) -> Result<(String, Option<u16>)> {
    if authority.is_empty() {
        return Err(Error::usage("remote.bad_url", "missing host in remote URL"));
    }
    let (host_raw, port) = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| Error::usage("remote.bad_url", "unclosed IPv6 bracket in remote URL"))?;
        let inner = &authority[1..end];
        if inner.parse::<Ipv6Addr>().is_err() {
            return Err(Error::usage("remote.bad_url", "invalid IPv6 host literal"));
        }
        let host = format!("[{}]", inner.to_ascii_lowercase());
        let tail = &authority[end + 1..];
        let port = if tail.is_empty() {
            None
        } else if let Some(port_str) = tail.strip_prefix(':') {
            Some(parse_nonzero_port(port_str)?)
        } else {
            return Err(Error::usage("remote.bad_url", "invalid host:port suffix"));
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(Error::usage(
                "remote.bad_url",
                "IPv6 host must be bracketed as [addr]",
            ));
        }
        (h.to_ascii_lowercase(), Some(parse_nonzero_port(p)?))
    } else {
        (authority.to_ascii_lowercase(), None)
    };
    validate_host(&host_raw)?;
    Ok((host_raw, port))
}

fn parse_nonzero_port(raw: &str) -> Result<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::usage("remote.bad_url", "invalid port number"));
    }
    let port = raw
        .parse::<u16>()
        .map_err(|_| Error::usage("remote.bad_url", "port number out of range"))?;
    if port == 0 {
        return Err(Error::usage("remote.bad_url", "port 0 is not allowed"));
    }
    Ok(port)
}

fn validate_host(host: &str) -> Result<()> {
    if host.is_empty() || host.len() > 253 {
        return Err(Error::usage("remote.bad_url", "invalid host length"));
    }
    if host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        inner
            .parse::<Ipv6Addr>()
            .map_err(|_| Error::usage("remote.bad_url", "invalid IPv6 host"))?;
        return Ok(());
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if host.starts_with(['-', '.']) || host.ends_with(['-', '.']) || host.contains("..") {
        return Err(Error::usage("remote.bad_url", "invalid hostname"));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::usage(
                "remote.bad_url",
                format!("invalid hostname label: {label}"),
            ));
        }
    }
    Ok(())
}

/// Validate and normalize an HTTP URL prefix (`""` or `"a/b"` with no leading/trailing slashes).
pub fn normalize_http_prefix(raw_path: &str) -> Result<String> {
    let trimmed = raw_path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.contains(['%', '\\', '?', '#']) || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::usage(
            "remote.bad_url",
            "URL prefix contains forbidden characters",
        ));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Error::usage(
                "remote.bad_url",
                "URL prefix contains empty, '.', or '..' segment",
            ));
        }
    }
    Ok(trimmed.to_string())
}

fn parse_s3_url(rest: &str) -> Result<RemoteUrl> {
    if rest.is_empty() || rest.contains('\\') {
        return Err(Error::usage("remote.bad_url", "invalid s3:// URL"));
    }
    let (bucket, raw_prefix) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx + 1..]),
        None => (rest, ""),
    };
    if bucket.contains('@') {
        return Err(Error::operational(
            "workspace.remote_token_forbidden",
            "embedded credentials are forbidden in s3:// URLs",
        ));
    }
    if !(3..=63).contains(&bucket.len())
        || bucket.contains("..")
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        || !bucket.as_bytes()[0].is_ascii_alphanumeric()
        || !bucket.as_bytes()[bucket.len() - 1].is_ascii_alphanumeric()
    {
        return Err(Error::usage(
            "remote.bad_url",
            format!("invalid S3 bucket name: {bucket}"),
        ));
    }
    let clean = normalize_http_prefix(raw_prefix)?;
    let prefix = if clean.is_empty() {
        String::new()
    } else {
        format!("{clean}/")
    };
    Ok(RemoteUrl::S3 {
        bucket: bucket.to_string(),
        prefix,
    })
}

fn parse_ssh_url(rest: &str) -> Result<RemoteUrl> {
    if rest.is_empty() || rest.contains('\\') {
        return Err(Error::usage("remote.bad_url", "invalid ssh:// URL"));
    }
    let (authority, path_rest) = rest
        .split_once('/')
        .ok_or_else(|| Error::usage("remote.bad_url", "ssh:// URL requires an absolute path"))?;
    let (user, host_port) = match authority.split_once('@') {
        Some((user_raw, hp)) => {
            if user_raw.contains(':') || hp.contains('@') {
                return Err(Error::operational(
                    "workspace.remote_token_forbidden",
                    "embedded passwords are forbidden in ssh:// URLs",
                ));
            }
            validate_ssh_user(user_raw)?;
            (Some(user_raw.to_string()), hp)
        }
        None => (None, authority),
    };
    let (host, port) = parse_host_port(host_port)?;
    let path = validate_ssh_path(path_rest)?;
    Ok(RemoteUrl::Ssh {
        user,
        host,
        port,
        path,
    })
}

fn validate_ssh_user(user: &str) -> Result<()> {
    let bytes = user.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(Error::usage(
            "remote.bad_url",
            "ssh user must be 1..=64 characters",
        ));
    }
    let first = bytes[0];
    if !(first.is_ascii_alphanumeric() || first == b'.' || first == b'_') {
        return Err(Error::usage(
            "remote.bad_url",
            "ssh user has invalid leading character",
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Error::usage(
            "remote.bad_url",
            "ssh user contains forbidden characters",
        ));
    }
    Ok(())
}

fn validate_ssh_path(path_after_slash: &str) -> Result<String> {
    let trimmed = path_after_slash.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(Error::usage(
            "remote.bad_url",
            "ssh:// remote path must be non-empty",
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'+' | b'-'))
    {
        return Err(Error::usage(
            "remote.bad_url",
            "ssh:// remote path contains forbidden characters",
        ));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Error::usage(
                "remote.bad_url",
                "ssh:// remote path must not contain empty, '.', or '..' segments",
            ));
        }
    }
    Ok(format!("/{trimmed}"))
}

fn parse_gha_url(rest: &str) -> Result<RemoteUrl> {
    if rest.contains('@') {
        return Err(Error::operational(
            "workspace.remote_token_forbidden",
            "embedded credentials are forbidden in gha:// URLs",
        ));
    }
    if rest.contains(['\\', '%', '?', '#', ',']) {
        return Err(Error::usage(
            "remote.bad_url",
            "gha:// prefix contains forbidden characters",
        ));
    }
    let trimmed = rest.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(RemoteUrl::Gha {
            prefix: "default".to_string(),
        });
    }
    if trimmed.len() > 128 {
        return Err(Error::usage(
            "remote.bad_url",
            "gha:// prefix must be at most 128 characters",
        ));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(Error::usage(
                "remote.bad_url",
                format!("invalid gha:// prefix segment: {seg}"),
            ));
        }
    }
    Ok(RemoteUrl::Gha {
        prefix: trimmed.to_string(),
    })
}
