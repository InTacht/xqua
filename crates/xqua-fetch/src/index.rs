//! Sparse index protocol: paths, entry parsing, and crate download URLs.

use serde_json::Value;
use xqua_os::{Error, Result};

use crate::registry_url::{RegistryUrl, encode_segment, is_loopback};

/// One parsed index entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    /// The crate name the line reports.
    pub name: String,
    /// The version the line reports.
    pub vers: String,
    /// The external SHA-256 checksum.
    pub checksum: String,
    /// Whether the version is yanked.
    pub yanked: bool,
}

/// The sparse index path for a crate name, lowercased.
pub fn index_path(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    match bytes.len() {
        0 => String::new(),
        1 => format!("1/{lower}"),
        2 => format!("2/{lower}"),
        3 => format!("3/{}/{lower}", &lower[..1]),
        _ => format!("{}/{}/{lower}", &lower[..2], &lower[2..4]),
    }
}

/// The `dl` prefix parts: `{prefix}` and `{lowerprefix}`.
pub fn prefix_parts(name: &str) -> (String, String) {
    let lower = name.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let prefix = match bytes.len() {
        0 => String::new(),
        1 => "1".to_string(),
        2 => "2".to_string(),
        3 => format!("3/{}", &lower[..1]),
        _ => format!("{}/{}", &lower[..2], &lower[2..4]),
    };
    (prefix.clone(), prefix)
}

/// Find the entry for one version in an index body. The line's name and
/// version must match the request, and the checksum must be 64 lowercase hex.
pub fn entry_for(body: &[u8], name: &str, version: &str) -> Result<IndexEntry> {
    let text = std::str::from_utf8(body)
        .map_err(|_| Error::operational("registry.malformed", "the index body is not UTF-8"))?;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|e| Error::operational("registry.malformed", e.to_string()))?;
        let vers = value
            .get("vers")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::operational("registry.malformed", "an index line has no vers"))?;
        if vers != version {
            continue;
        }
        let entry_name = value
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::operational("registry.malformed", "an index line has no name"))?;
        if entry_name != name {
            return Err(Error::operational(
                "registry.malformed",
                format!("index line names {entry_name}, not {name}"),
            ));
        }
        if let Some(v) = value.get("v").and_then(Value::as_i64)
            && v < 1
        {
            return Err(Error::operational(
                "registry.malformed",
                "an index line has v below 1",
            ));
        }
        let checksum = value.get("cksum").and_then(Value::as_str).ok_or_else(|| {
            Error::operational("registry.malformed", "an index line has no cksum")
        })?;
        if !xqua_cas::hash::is_hex64(checksum) {
            return Err(Error::operational(
                "registry.malformed",
                "an index cksum is not 64 lowercase hex",
            ));
        }
        let yanked = value
            .get("yanked")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        return Ok(IndexEntry {
            name: entry_name.to_string(),
            vers: vers.to_string(),
            checksum: checksum.to_string(),
            yanked,
        });
    }
    Err(Error::operational(
        "registry.index_missing",
        format!("{name} {version} is not in the index"),
    ))
}

/// The `dl` field of `config.json`.
pub fn download_base(config_json: &[u8]) -> Result<String> {
    let value: Value = serde_json::from_slice(config_json)
        .map_err(|e| Error::operational("registry.malformed", e.to_string()))?;
    if value
        .get("auth-required")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(Error::operational(
            "registry.auth_required",
            "the registry requires authentication",
        ));
    }
    value
        .get("dl")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| Error::operational("registry.malformed", "config.json has no dl"))
}

/// Build the crate download URL. The host must be the registry host,
/// `static.crates.io`, or the loopback host of a test registry, checked after
/// marker substitution.
pub fn download_url(
    dl: &str,
    registry_host: &str,
    name: &str,
    version: &str,
    checksum: &str,
) -> Result<RegistryUrl> {
    let (prefix, lowerprefix) = prefix_parts(name);
    let crate_segment = encode_segment(name);
    let version_segment = encode_segment(version);
    let mut substituted = dl.to_string();
    if substituted.contains('{') {
        let prefix_encoded = prefix
            .split('/')
            .map(encode_segment)
            .collect::<Vec<_>>()
            .join("/");
        let lowerprefix_encoded = lowerprefix
            .split('/')
            .map(encode_segment)
            .collect::<Vec<_>>()
            .join("/");
        substituted = substituted
            .replace("{crate}", &crate_segment)
            .replace("{version}", &version_segment)
            .replace("{lowerprefix}", &lowerprefix_encoded)
            .replace("{prefix}", &prefix_encoded)
            .replace("{sha256-checksum}", checksum);
    } else {
        substituted = format!(
            "{}/{crate_segment}/{version_segment}/download",
            substituted.trim_end_matches('/')
        );
    }
    let url = RegistryUrl::parse(&substituted)?;
    let host = url.host();
    // A loopback download host is a test-registry convenience and is allowed
    // only when the registry host itself is loopback.
    let loopback_allowed = is_loopback(registry_host) && is_loopback(host);
    if host != registry_host && host != "static.crates.io" && !loopback_allowed {
        return Err(Error::operational(
            "registry.host_refused",
            format!("{substituted}: the download host {host} is not allowed"),
        ));
    }
    Ok(url)
}
