//! Our own parsed and validated registry URL. No `url` crate is added.

use std::fmt;

use xqua_os::{Error, Result};

/// A registry or download URL: scheme, host, optional port, and path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryUrl {
    scheme: String,
    host: String,
    port: Option<u16>,
    path: String,
}

impl RegistryUrl {
    /// Parse and validate a URL. `https` only, except a literal loopback host,
    /// which may use `http` because it is passed explicitly and never read
    /// from an environment variable. Userinfo, `file:` and `ext::` refuse.
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
            Error::operational(
                "registry.host_refused",
                format!("{input}: expected an absolute https URL"),
            )
        })?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            return Err(Error::operational(
                "registry.tls_required",
                format!("{input}: only https is allowed"),
            ));
        }
        if rest.is_empty() {
            return Err(Error::operational(
                "registry.host_refused",
                format!("{input}: missing host"),
            ));
        }
        let (authority, path) = match rest.find(['/', '?', '#']) {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return Err(Error::operational(
                "registry.host_refused",
                format!("{input}: userinfo is not allowed"),
            ));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                let port = port.parse::<u16>().map_err(|_| {
                    Error::operational("registry.host_refused", format!("{input}: bad port"))
                })?;
                (host, Some(port))
            }
            _ => (authority, None),
        };
        if host.is_empty() {
            return Err(Error::operational(
                "registry.host_refused",
                format!("{input}: missing host"),
            ));
        }
        if host.contains(['/', '\\', '#', '?']) || host.contains("..") {
            return Err(Error::operational(
                "registry.host_refused",
                format!("{input}: invalid host"),
            ));
        }
        let host = host.to_ascii_lowercase();
        let path = path.split(['?', '#']).next().unwrap_or("/");
        let path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        if scheme == "http" && !is_loopback(&host) {
            return Err(Error::operational(
                "registry.tls_required",
                format!("{input}: http is allowed only for a literal loopback host"),
            ));
        }
        Ok(RegistryUrl {
            scheme,
            host,
            port,
            path,
        })
    }

    /// The lowercased host.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The path, always starting with `/`.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The scheme.
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// The port when explicit.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// Join a relative path onto this URL, collapsing the boundary slash.
    pub fn join(&self, relative: &str) -> Result<Self> {
        let path = format!(
            "{}/{}",
            self.path.trim_end_matches('/'),
            relative.trim_start_matches('/')
        );
        let authority = match self.port {
            Some(port) => format!("{}:{port}", self.host),
            None => self.host.clone(),
        };
        Self::parse(&format!("{}://{authority}{path}", self.scheme))
    }
}

impl fmt::Display for RegistryUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            Some(port) => write!(f, "{}://{}:{}{}", self.scheme, self.host, port, self.path),
            None => write!(f, "{}://{}{}", self.scheme, self.host, self.path),
        }
    }
}

/// True for the loopback hosts a test registry may use.
pub fn is_loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1")
}

/// Percent-encode one URL path segment with RFC 3986 unreserved characters
/// kept and `+` encoded as `%2B`.
pub fn encode_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char);
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}
