//! Canonical origin keys.
//!
//! One remote repository has one key regardless of whether it was named with
//! `https`, `ssh`, `git`, or scp syntax. Local paths (and `file://` URLs) are
//! reported as local; their identity comes from git, not from a URL. Only the
//! four transports named in the spec are accepted, and every remote is rebuilt
//! from validated parts so the raw user string never reaches git.

use std::path::PathBuf;

use xqua_os::{Error, Result};

/// A source input classified as a remote URL or a local path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceInput {
    /// A remote URL reduced to its canonical origin key and a rebuilt fetch URL.
    Origin {
        /// Canonical `remote/<host>[#<port>]/<path>` string.
        origin_key: String,
        /// A URL rebuilt from the validated scheme, host, port, and path.
        fetch_url: String,
    },
    /// A local filesystem path.
    Local {
        /// The path exactly as written; the caller canonicalizes it.
        path: PathBuf,
    },
}

/// Classify a source input.
///
/// `scheme://[userinfo@]host[:port]/path` (https, ssh, git, file), scp
/// `[user@]host:path`, and local paths are accepted. `http`, `ext`, and any
/// other scheme are refused.
pub fn parse_source(input: &str) -> Result<SourceInput> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(Error::usage("repo.invalid_source", "a source is required"));
    }
    if let Some(rest) = trimmed.strip_prefix("file://") {
        let path = if rest.starts_with('/') {
            rest.to_string()
        } else {
            format!("/{rest}")
        };
        return Ok(SourceInput::Local {
            path: PathBuf::from(path),
        });
    }
    if trimmed.starts_with('/') || trimmed.starts_with('.') || is_windows_local_path(trimmed) {
        return Ok(SourceInput::Local {
            path: PathBuf::from(trimmed),
        });
    }
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let (origin_key, fetch_url) = origin_from_url(scheme, rest)?;
        return Ok(SourceInput::Origin {
            origin_key,
            fetch_url,
        });
    }
    if let Some((authority, path)) = split_scp(trimmed) {
        let (origin_key, fetch_url) = origin_from_scp(authority, path)?;
        return Ok(SourceInput::Origin {
            origin_key,
            fetch_url,
        });
    }
    Ok(SourceInput::Local {
        path: PathBuf::from(trimmed),
    })
}

/// The canonical origin key for a remote input, or `None` for a local path.
pub fn canonical_origin_key(input: &str) -> Result<Option<String>> {
    Ok(match parse_source(input)? {
        SourceInput::Origin { origin_key, .. } => Some(origin_key),
        SourceInput::Local { .. } => None,
    })
}

fn origin_from_url(scheme: &str, rest: &str) -> Result<(String, String)> {
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => 443,
        "ssh" => 22,
        "git" => 9418,
        "http" => {
            return Err(Error::usage(
                "repo.insecure_transport",
                "plain-text http is refused; use https, ssh, git, or file",
            ));
        }
        "ext" => {
            return Err(Error::usage(
                "repo.invalid_source",
                "the ext:: transport is refused",
            ));
        }
        _ => {
            return Err(Error::usage(
                "repo.invalid_source",
                format!("unsupported URL scheme {scheme}"),
            ));
        }
    };
    let (authority, path) = match rest.split_once('/') {
        Some((authority, tail)) => (authority, format!("/{tail}")),
        None => (rest, "/".to_string()),
    };
    let user = user_of(authority);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.is_empty() {
        return Err(Error::usage("repo.invalid_source", "the URL has no host"));
    }
    let (host, port) = split_host_port(host_port)?;
    reject_ext_host(&host)?;
    let port = match port {
        Some(port) if port != default_port => Some(port),
        _ => None,
    };
    let key = format_remote(&host, port, &canonical_path(&path));
    let fetch_path = fetch_path(&path)?;
    let fetch_url = format_remote_fetch(&scheme, user.as_deref(), &host, port, &fetch_path);
    Ok((key, fetch_url))
}

fn origin_from_scp(authority: &str, path: &str) -> Result<(String, String)> {
    let user = user_of(authority);
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if host.is_empty() || path.is_empty() {
        return Err(Error::usage(
            "repo.invalid_source",
            "an scp source needs both a host and a path",
        ));
    }
    if host.contains("::") {
        return Err(Error::usage(
            "repo.invalid_source",
            "the ext:: transport is refused",
        ));
    }
    let host = host.to_ascii_lowercase();
    reject_ext_host(&host)?;
    let key = format_remote(&host, None, &canonical_path(path));
    let fetch_path = fetch_path(path)?;
    let fetch_url = format_remote_fetch("ssh", user.as_deref(), &host, None, &fetch_path);
    Ok((key, fetch_url))
}

/// Reject the `ext` pseudo-host that git would run through a shell.
fn reject_ext_host(host: &str) -> Result<()> {
    if host.eq_ignore_ascii_case("ext") {
        return Err(Error::usage(
            "repo.invalid_source",
            "the ext:: transport is refused",
        ));
    }
    Ok(())
}

/// The user part of `[user[:password]@]host`, dropping any password.
fn user_of(authority: &str) -> Option<String> {
    let (userinfo, _host) = authority.rsplit_once('@')?;
    let user = userinfo.split(':').next().unwrap_or(userinfo);
    (!user.is_empty()).then(|| user.to_string())
}

/// Split `host[:port]`. Bracketed IPv6 hosts are supported.
fn split_host_port(authority: &str) -> Result<(String, Option<u16>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(Error::usage(
                "repo.invalid_source",
                "unterminated IPv6 host",
            ));
        };
        let port = match tail.strip_prefix(':') {
            Some(port) => Some(parse_port(port)?),
            None => None,
        };
        return Ok((format!("[{host}]"), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            Ok((host.to_ascii_lowercase(), Some(parse_port(port)?)))
        }
        _ => Ok((authority.to_ascii_lowercase(), None)),
    }
}

fn parse_port(text: &str) -> Result<u16> {
    text.parse::<u16>()
        .map_err(|_| Error::usage("repo.invalid_source", format!("{text} is not a port")))
}

/// Trim, strip one trailing slash, strip one trailing `.git`, collapse repeated
/// slashes, lowercase ASCII, then drop leading and trailing slashes.
fn canonical_path(path: &str) -> String {
    let mut text = path.trim().to_string();
    if let Some(stripped) = text.strip_suffix('/') {
        text = stripped.to_string();
    }
    if let Some(stripped) = text.strip_suffix(".git") {
        text = stripped.to_string();
    }
    let mut collapsed = String::with_capacity(text.len());
    let mut previous_slash = false;
    for ch in text.chars() {
        if ch == '/' {
            if previous_slash {
                continue;
            }
            previous_slash = true;
        } else {
            previous_slash = false;
        }
        collapsed.push(ch);
    }
    collapsed.to_ascii_lowercase().trim_matches('/').to_string()
}

/// The path used in the rebuilt fetch URL: leading slash kept, other slashes
/// collapsed, case preserved, no control characters.
fn fetch_path(path: &str) -> Result<String> {
    let text = path.trim();
    if text
        .chars()
        .any(|c| (c as u32) < 0x20 || (c as u32) == 0x7f)
    {
        return Err(Error::usage(
            "repo.invalid_source",
            "a source path must not contain control characters",
        ));
    }
    let mut collapsed = String::with_capacity(text.len() + 1);
    let mut previous_slash = false;
    for ch in text.chars() {
        if ch == '/' {
            if previous_slash {
                continue;
            }
            previous_slash = true;
        } else {
            previous_slash = false;
        }
        collapsed.push(ch);
    }
    let trimmed = collapsed.trim_matches('/');
    if trimmed.is_empty() {
        return Err(Error::usage(
            "repo.invalid_source",
            "a remote source needs a path",
        ));
    }
    Ok(format!("/{trimmed}"))
}

fn format_remote(host: &str, port: Option<u16>, path: &str) -> String {
    match port {
        Some(port) => format!("remote/{host}#{port}/{path}"),
        None => format!("remote/{host}/{path}"),
    }
}

fn format_remote_fetch(
    scheme: &str,
    user: Option<&str>,
    host: &str,
    port: Option<u16>,
    path: &str,
) -> String {
    let userinfo = user.map(|user| format!("{user}@")).unwrap_or_default();
    let host_port = match port {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    format!("{scheme}://{userinfo}{host_port}{path}")
}

/// Return `true` for Windows drive-letter (`C:\...`, `D:/...`) and UNC
/// (`\\server\share\...`) local paths so they are not misparsed as `scp` hosts.
fn is_windows_local_path(input: &str) -> bool {
    let bytes = input.as_bytes();
    let drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    let unc = input.starts_with("\\\\");
    drive || unc
}

/// Return `(authority, path)` for scp syntax `[user@]host:path`.
fn split_scp(input: &str) -> Option<(&str, &str)> {
    let (authority, path) = input.split_once(':')?;
    if authority.is_empty() || path.is_empty() {
        return None;
    }
    if authority.contains('/') || authority.contains('\\') || authority.contains(':') {
        return None;
    }
    Some((authority, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_drive_and_unc_paths_as_local() {
        for sample in [
            r"C:\Users\runneradmin\AppData\Local\xt\repo-a",
            "D:/work/repo",
            r"\\server\share\repo",
        ] {
            assert_eq!(
                parse_source(sample).expect("parse windows local path"),
                SourceInput::Local {
                    path: PathBuf::from(sample),
                }
            );
        }
    }

    #[test]
    fn preserves_scp_remotes_and_rejects_ext() {
        assert_eq!(
            parse_source("git@github.com:InTacht/xqua.git").expect("parse git@ scp"),
            SourceInput::Origin {
                origin_key: "remote/github.com/intacht/xqua".to_string(),
                fetch_url: "ssh://git@github.com/InTacht/xqua.git".to_string(),
            }
        );
        assert_eq!(
            parse_source("github.com:InTacht/xqua").expect("parse host scp"),
            SourceInput::Origin {
                origin_key: "remote/github.com/intacht/xqua".to_string(),
                fetch_url: "ssh://github.com/InTacht/xqua".to_string(),
            }
        );
        assert!(parse_source("ext::sh -c echo").is_err());
    }
}
