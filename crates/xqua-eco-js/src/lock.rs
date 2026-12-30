//! `package-lock.json` (lockfileVersion 2 and 3), `pnpm-lock.yaml`
//! (lockfileVersion `'6.0'`, `'6.1'`, and `'9.0'`), and text `bun.lock`
//! (lockfileVersion 1) parser, canonicalizer, workspace validator, and
//! pure-safe-Rust W3C SRI integrity verifier.
//!
//! All three formats load into [`PackageLock`]. Discovery prefers
//! `package-lock.json`, then `pnpm-lock.yaml`, then `bun.lock`.

use std::{collections::BTreeMap, fmt, path::Path};

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use xqua_os::{Error, Host, Result};

use crate::manifest::JsWorkspace;

/// Maximum `package-lock.json` size accepted (`64 MiB`).
pub const MAX_PACKAGE_LOCK_BYTES: usize = 64 * 1024 * 1024;

/// Supported strong SRI hash algorithms (ordered from weakest to strongest).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NpmIntegrityAlgo {
    Sha256,
    Sha512,
}

/// Parsed W3C Subresource Integrity digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmIntegrity {
    pub algo: NpmIntegrityAlgo,
    pub digest_bytes: Vec<u8>,
    pub raw: String,
}

impl NpmIntegrity {
    /// Verify `bytes` against this pinned SRI digest.
    pub fn verify(&self, bytes: &[u8]) -> bool {
        match self.algo {
            NpmIntegrityAlgo::Sha512 => {
                Sha512::digest(bytes).as_slice() == self.digest_bytes.as_slice()
            }
            NpmIntegrityAlgo::Sha256 => {
                Sha256::digest(bytes).as_slice() == self.digest_bytes.as_slice()
            }
        }
    }
}

/// One entry in `package-lock.json` `"packages"` map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmLockPackage {
    /// `""` for root, `"node_modules/foo"`, `"node_modules/a/node_modules/b"`, or workspace dir.
    pub install_path: String,
    pub name: String,
    pub version: String,
    pub resolved: Option<String>,
    pub integrity: Option<NpmIntegrity>,
    pub dev: bool,
    pub optional: bool,
    pub link: bool,
    pub in_bundle: bool,
    pub has_install_script: bool,
    pub bin: BTreeMap<String, String>,
    pub os: Vec<String>,
    pub cpu: Vec<String>,
}

impl NpmLockPackage {
    /// True when this entry represents an external tarball inside `node_modules/`
    /// that is neither a workspace symlink (`link`) nor bundled (`inBundle`).
    pub fn is_external_tarball(&self) -> bool {
        is_node_modules_install_path(&self.install_path) && !self.link && !self.in_bundle
    }
}

/// Parsed npm or pnpm lock, in the `package-lock.json` package map shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageLock {
    pub name: String,
    pub version: Option<String>,
    pub lockfile_version: u32,
    pub packages: BTreeMap<String, NpmLockPackage>,
}

/// Shared install record for `package-lock.json` and `pnpm-lock.yaml`.
pub type JsLockfile = PackageLock;

/// One locked package inside a [`JsLockfile`].
pub type JsLockedPackage = NpmLockPackage;

impl PackageLock {
    /// Load and parse `package-lock.json` via `host.fs`.
    pub fn load(host: &Host<'_>, path: &Path) -> Result<Self> {
        let bytes = host.fs.read(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::operational(
                    "js.lock_invalid",
                    format!("{} does not exist", path.display()),
                )
            } else {
                Error::from_io("js.lock_invalid", e)
            }
        })?;
        Self::parse(&bytes, path)
    }

    /// Parse `package-lock.json` bytes, enforcing size, UTF-8, BOM, v2/v3, and SRI rules.
    pub fn parse(bytes: &[u8], path: &Path) -> Result<Self> {
        if bytes.len() > MAX_PACKAGE_LOCK_BYTES {
            return Err(Error::operational(
                "js.lock_invalid",
                format!(
                    "{} is {} bytes, exceeding MAX_PACKAGE_LOCK_BYTES ({})",
                    path.display(),
                    bytes.len(),
                    MAX_PACKAGE_LOCK_BYTES
                ),
            ));
        }
        if bytes.starts_with(b"\xef\xbb\xbf") {
            return Err(Error::operational(
                "js.lock_invalid",
                format!("{} starts with a byte order mark", path.display()),
            ));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| {
            Error::operational(
                "js.lock_invalid",
                format!("{} is not valid UTF-8", path.display()),
            )
        })?;
        if crate::pnpm_lock::is_pnpm_lock_input(path, text) {
            return crate::pnpm_lock::parse_pnpm_text(text, path);
        }
        if crate::bun_lock::is_bun_lock_input(path, text) {
            return crate::bun_lock::parse_bun_text(text, path);
        }
        if crate::yarn_lock::is_yarn_lock_input(path, text) {
            return crate::yarn_lock::parse_yarn_text(text, path);
        }
        if crate::deno_lock::is_deno_lock_input(path, text) {
            return crate::deno_lock::parse_deno_text(text, path);
        }
        let val: Value = serde_json::from_str(text).map_err(|e| {
            Error::operational("js.lock_invalid", format!("{}: {e}", path.display()))
        })?;
        let obj = val.as_object().ok_or_else(|| {
            Error::operational(
                "js.lock_invalid",
                format!("{} root must be a JSON object", path.display()),
            )
        })?;

        let lockfile_version = obj
            .get("lockfileVersion")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                Error::operational(
                    "js.lockfile_unsupported",
                    format!("{}: missing integer lockfileVersion", path.display()),
                )
            })?;
        if lockfile_version != 2 && lockfile_version != 3 {
            return Err(Error::operational(
                "js.lockfile_unsupported",
                format!(
                    "{}: unsupported lockfileVersion {lockfile_version} (expected 2 or 3)",
                    path.display()
                ),
            ));
        }

        let top_name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let top_version = obj
            .get("version")
            .and_then(Value::as_str)
            .map(str::to_string);

        let packages_obj = obj
            .get("packages")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                Error::operational(
                    "js.lock_invalid",
                    format!("{}: missing \"packages\" object", path.display()),
                )
            })?;

        let mut packages = BTreeMap::new();
        for (install_path, entry_val) in packages_obj {
            let entry = entry_val.as_object().ok_or_else(|| {
                Error::operational(
                    "js.lock_invalid",
                    format!(
                        "{}: packages[{install_path:?}] must be an object",
                        path.display()
                    ),
                )
            })?;

            let link = entry.get("link").and_then(Value::as_bool).unwrap_or(false);
            let in_bundle = entry
                .get("inBundle")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let dev = entry.get("dev").and_then(Value::as_bool).unwrap_or(false);
            let optional = entry
                .get("optional")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let has_install_script = entry
                .get("hasInstallScript")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let derived_name = derive_pkg_name(install_path, &top_name);
            let name = match entry.get("name").and_then(Value::as_str) {
                Some(n) => n.to_string(),
                None => derived_name,
            };
            let version = entry
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let resolved = entry
                .get("resolved")
                .and_then(Value::as_str)
                .map(str::to_string);

            let integrity = match entry.get("integrity") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(parse_sri_integrity(s)?),
                Some(_) => {
                    return Err(Error::operational(
                        "npm.integrity_invalid",
                        format!(
                            "{}: packages[{install_path:?}].integrity must be a string",
                            path.display()
                        ),
                    ));
                }
            };

            let is_external = is_node_modules_install_path(install_path) && !link && !in_bundle;
            if is_external {
                if version.is_empty() {
                    return Err(Error::operational(
                        "js.lock_invalid",
                        format!(
                            "{}: external package {install_path:?} is missing version",
                            path.display()
                        ),
                    ));
                }
                if integrity.is_none() {
                    return Err(Error::operational(
                        "npm.integrity_missing",
                        format!(
                            "{}: external package {install_path:?} ({name}@{version}) is missing integrity",
                            path.display()
                        ),
                    ));
                }
                if let Some(url) = resolved.as_deref() {
                    validate_resolved_url(url)?;
                }
            }

            let bin = parse_lock_bin(entry.get("bin"), &name)?;
            let os = parse_string_list(entry.get("os"))?;
            let cpu = parse_string_list(entry.get("cpu"))?;

            packages.insert(
                install_path.clone(),
                NpmLockPackage {
                    install_path: install_path.clone(),
                    name,
                    version,
                    resolved,
                    integrity,
                    dev,
                    optional,
                    link,
                    in_bundle,
                    has_install_script,
                    bin,
                    os,
                    cpu,
                },
            );
        }

        let root_pkg = packages.get("");
        let name = if !top_name.is_empty() {
            top_name
        } else {
            root_pkg.map(|p| p.name.clone()).unwrap_or_default()
        };
        let version = top_version.or_else(|| {
            root_pkg
                .filter(|p| !p.version.is_empty())
                .map(|p| p.version.clone())
        });

        Ok(PackageLock {
            name,
            version,
            lockfile_version: lockfile_version as u32,
            packages,
        })
    }

    /// Validate UTF-8, no BOM, supported lockfile versions, canonical key order,
    /// mandatory integrity on external packages, and `resolved` URLs.
    ///
    /// For `package-lock.json`, `"packages"` keys must be sorted. For `pnpm-lock.yaml`,
    /// `importers`, `packages`, `snapshots`, and dependency maps must be sorted.
    ///
    /// Returns `Ok(true)` when valid and canonical, `Ok(false)` when valid but unsorted,
    /// and `Err(_)` on parse, integrity, or URL errors.
    pub fn check_canonical(bytes: &[u8]) -> Result<bool> {
        Self::check_canonical_path(bytes, Path::new("package-lock.json"))
    }

    /// Dispatch canonical-order and integrity validation using `path` to choose
    /// the lockfile parser when content sniffing alone is ambiguous.
    pub fn check_canonical_path(bytes: &[u8], path: &Path) -> Result<bool> {
        let name = path.file_name().and_then(|n| n.to_str());
        if name == Some("pnpm-lock.yaml") || crate::pnpm_lock::looks_like_pnpm_lock(bytes) {
            return crate::pnpm_lock::check_pnpm_canonical(bytes);
        }
        if name == Some("bun.lock") || crate::bun_lock::looks_like_bun_lock(bytes) {
            return crate::bun_lock::check_bun_canonical(bytes);
        }
        if name == Some("yarn.lock") || crate::yarn_lock::looks_like_yarn_lock(bytes) {
            return crate::yarn_lock::check_yarn_canonical(bytes);
        }
        if name == Some("deno.lock") || crate::deno_lock::looks_like_deno_lock(bytes) {
            return crate::deno_lock::check_deno_canonical(bytes);
        }
        let _parsed = Self::parse(bytes, path)?;
        let text = std::str::from_utf8(bytes)
            .map_err(|e| Error::operational("js.lock_invalid", e.to_string()))?;
        let mut de = serde_json::Deserializer::from_str(text);
        let sorted = de
            .deserialize_map(PackagesOrderVisitor)
            .map_err(|e| Error::operational("js.lock_invalid", e.to_string()))?;
        Ok(sorted)
    }

    /// Validate that root name/version and workspace member links match `ws`.
    pub fn validate_workspace(&self, ws: &JsWorkspace) -> Result<()> {
        if !self.packages.contains_key("") {
            return Err(Error::operational(
                "js.lock_invalid",
                "package-lock.json is missing root \"\" entry in packages",
            ));
        }
        if let Some(ws_name) = &ws.root_manifest.name
            && !self.name.is_empty()
            && self.name != *ws_name
        {
            return Err(Error::operational(
                "js.lock_invalid",
                format!(
                    "package-lock.json root name {:?} does not match package.json {:?}",
                    self.name, ws_name
                ),
            ));
        }
        if let Some(ws_ver) = &ws.root_manifest.version
            && let Some(lock_ver) = &self.version
            && lock_ver != ws_ver
        {
            return Err(Error::operational(
                "js.lock_invalid",
                format!(
                    "package-lock.json root version {:?} does not match package.json {:?}",
                    lock_ver, ws_ver
                ),
            ));
        }

        for (dir, member) in &ws.members {
            if dir == "." {
                continue;
            }
            let member_entry = self.packages.get(dir).ok_or_else(|| {
                Error::operational(
                    "js.lock_invalid",
                    format!("package-lock.json is missing workspace member {dir:?}"),
                )
            })?;
            if !member_entry.name.is_empty() && member_entry.name != member.name {
                return Err(Error::operational(
                    "js.lock_invalid",
                    format!(
                        "package-lock.json member {dir:?} name {:?} does not match {:?}",
                        member_entry.name, member.name
                    ),
                ));
            }
            if let Some(m_ver) = &member.manifest.version
                && !member_entry.version.is_empty()
                && member_entry.version != *m_ver
            {
                return Err(Error::operational(
                    "js.lock_invalid",
                    format!(
                        "package-lock.json member {dir:?} version {:?} does not match {:?}",
                        member_entry.version, m_ver
                    ),
                ));
            }
            let link_path = format!("node_modules/{}", member.name);
            let link_entry = self.packages.get(&link_path).ok_or_else(|| {
                Error::operational(
                    "js.lock_invalid",
                    format!("package-lock.json is missing workspace link {link_path:?}"),
                )
            })?;
            if !link_entry.link || link_entry.resolved.as_deref() != Some(dir.as_str()) {
                return Err(Error::operational(
                    "js.lock_invalid",
                    format!(
                        "package-lock.json workspace link {link_path:?} must be link=true resolved={dir:?}"
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// Parse a W3C SRI integrity string (e.g. `"sha512-... sha1-..."`).
///
/// Selects the strongest supported digest (`sha512` over `sha256`).
/// Refuses `sha1`-only with `npm.integrity_weak` and malformed digests with
/// `npm.integrity_invalid`.
pub fn parse_sri_integrity(raw: &str) -> Result<NpmIntegrity> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::operational(
            "npm.integrity_missing",
            "empty SRI integrity string",
        ));
    }

    let mut best: Option<(NpmIntegrityAlgo, Vec<u8>)> = None;
    let mut saw_weak = false;

    for token in trimmed.split_ascii_whitespace() {
        let alg_and_digest = token.split('?').next().unwrap_or("");
        let Some((algo, b64)) = alg_and_digest.split_once('-') else {
            return Err(Error::operational(
                "npm.integrity_invalid",
                format!("malformed SRI token {token:?}"),
            ));
        };
        let decoded = decode_base64(b64).ok_or_else(|| {
            Error::operational(
                "npm.integrity_invalid",
                format!("invalid base64 in SRI token {token:?}"),
            )
        })?;
        match algo {
            "sha512" => {
                if decoded.len() != 64 {
                    return Err(Error::operational(
                        "npm.integrity_invalid",
                        format!(
                            "sha512 SRI digest must decode to 64 bytes, got {}",
                            decoded.len()
                        ),
                    ));
                }
                if best
                    .as_ref()
                    .is_none_or(|(prev, _)| *prev < NpmIntegrityAlgo::Sha512)
                {
                    best = Some((NpmIntegrityAlgo::Sha512, decoded));
                }
            }
            "sha256" => {
                if decoded.len() != 32 {
                    return Err(Error::operational(
                        "npm.integrity_invalid",
                        format!(
                            "sha256 SRI digest must decode to 32 bytes, got {}",
                            decoded.len()
                        ),
                    ));
                }
                if best
                    .as_ref()
                    .is_none_or(|(prev, _)| *prev < NpmIntegrityAlgo::Sha256)
                {
                    best = Some((NpmIntegrityAlgo::Sha256, decoded));
                }
            }
            "sha1" => {
                if decoded.len() != 20 {
                    return Err(Error::operational(
                        "npm.integrity_invalid",
                        format!(
                            "sha1 SRI digest must decode to 20 bytes, got {}",
                            decoded.len()
                        ),
                    ));
                }
                saw_weak = true;
            }
            "sha384" => {
                if decoded.len() != 48 {
                    return Err(Error::operational(
                        "npm.integrity_invalid",
                        format!(
                            "sha384 SRI digest must decode to 48 bytes, got {}",
                            decoded.len()
                        ),
                    ));
                }
                saw_weak = true;
            }
            other => {
                return Err(Error::operational(
                    "npm.integrity_invalid",
                    format!("unsupported SRI algorithm {other:?}"),
                ));
            }
        }
    }

    if let Some((algo, digest_bytes)) = best {
        Ok(NpmIntegrity {
            algo,
            digest_bytes,
            raw: trimmed.to_string(),
        })
    } else if saw_weak {
        Err(Error::operational(
            "npm.integrity_weak",
            "SRI integrity only provides weak digest (sha512 or sha256 required)",
        ))
    } else {
        Err(Error::operational(
            "npm.integrity_invalid",
            "no valid SRI digest found",
        ))
    }
}

pub(crate) fn validate_resolved_url(url: &str) -> Result<()> {
    let (is_http, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (false, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (true, rest)
    } else {
        return Err(Error::operational(
            "registry.tls_required",
            format!("resolved URL must use https:// or loopback http://: {url}"),
        ));
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(Error::operational(
            "registry.host_refused",
            format!("resolved URL has empty host: {url}"),
        ));
    }
    if authority.contains('@') {
        return Err(Error::operational(
            "registry.host_refused",
            format!("resolved URL must not contain userinfo: {url}"),
        ));
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((inner, _)) = bracketed.split_once(']') else {
            return Err(Error::operational(
                "registry.host_refused",
                format!("malformed IPv6 host in URL: {url}"),
            ));
        };
        inner
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if is_http && !is_loopback_host(host) {
        return Err(Error::operational(
            "registry.tls_required",
            format!("non-loopback http:// URL refused: {url}"),
        ));
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn is_node_modules_install_path(install_path: &str) -> bool {
    install_path.starts_with("node_modules/") || install_path.contains("/node_modules/")
}

fn derive_pkg_name(install_path: &str, root_name: &str) -> String {
    if install_path.is_empty() {
        return root_name.to_string();
    }
    if let Some((_, tail)) = install_path.rsplit_once("node_modules/") {
        return tail.to_string();
    }
    install_path.to_string()
}

pub(crate) fn parse_lock_bin(
    val: Option<&Value>,
    pkg_name: &str,
) -> Result<BTreeMap<String, String>> {
    let Some(val) = val else {
        return Ok(BTreeMap::new());
    };
    match val {
        Value::String(s) => {
            let mut out = BTreeMap::new();
            let cmd = pkg_name.rsplit('/').next().unwrap_or(pkg_name);
            if !cmd.is_empty() {
                out.insert(cmd.to_string(), s.clone());
            }
            Ok(out)
        }
        Value::Object(obj) => {
            let mut out = BTreeMap::new();
            for (k, v) in obj {
                let s = v.as_str().ok_or_else(|| {
                    Error::operational("js.lock_invalid", format!("bin.{k} must be a string"))
                })?;
                out.insert(k.clone(), s.to_string());
            }
            Ok(out)
        }
        _ => Err(Error::operational(
            "js.lock_invalid",
            "package bin must be a string or object",
        )),
    }
}

pub(crate) fn parse_string_list(val: Option<&Value>) -> Result<Vec<String>> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| Error::operational("js.lock_invalid", "expected string array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| Error::operational("js.lock_invalid", "expected string element"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

/// Pure safe-Rust RFC 4648 base64 decoder with strict alphabet and padding checks.
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == bytes.len() / 4;
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return None;
            }
            if (b & 0x0f) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else {
            let c = b64_val(chunk[2])?;
            if chunk[3] == b'=' {
                if !is_last || (c & 0x03) != 0 {
                    return None;
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            } else {
                let d = b64_val(chunk[3])?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

struct PackagesOrderVisitor;

impl<'de> Visitor<'de> for PackagesOrderVisitor {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("package-lock.json root object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<bool, A::Error> {
        let mut sorted = true;
        while let Some(key) = map.next_key::<String>()? {
            if key == "packages" {
                sorted = map.next_value_seed(InnerPackagesOrder)?;
            } else {
                let _: de::IgnoredAny = map.next_value()?;
            }
        }
        Ok(sorted)
    }
}

struct InnerPackagesOrder;

impl<'de> de::DeserializeSeed<'de> for InnerPackagesOrder {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<bool, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for InnerPackagesOrder {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("packages map")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<bool, A::Error> {
        let mut prev: Option<String> = None;
        let mut sorted = true;
        while let Some(key) = map.next_key::<String>()? {
            if let Some(p) = &prev
                && key <= *p
            {
                sorted = false;
            }
            prev = Some(key);
            let _: de::IgnoredAny = map.next_value()?;
        }
        Ok(sorted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn sri_sha512(data: &[u8]) -> String {
        format!("sha512-{}", b64_encode(&Sha512::digest(data)))
    }

    fn sri_sha256(data: &[u8]) -> String {
        format!("sha256-{}", b64_encode(&Sha256::digest(data)))
    }

    #[test]
    fn test_sri_parsing_and_verification() {
        let payload = b"hello npm tarball";
        let s512 = sri_sha512(payload);
        let s256 = sri_sha256(payload);
        let s1 = format!("sha1-{}", b64_encode(&[0u8; 20]));

        let multi = format!("{s1} {s256} {s512}");
        let parsed = parse_sri_integrity(&multi).expect("select sha512");
        assert_eq!(parsed.algo, NpmIntegrityAlgo::Sha512);
        assert!(parsed.verify(payload));
        assert!(!parsed.verify(b"tampered"));

        let only_256 = parse_sri_integrity(&s256).expect("sha256");
        assert_eq!(only_256.algo, NpmIntegrityAlgo::Sha256);
        assert!(only_256.verify(payload));

        assert_eq!(
            parse_sri_integrity(&s1).expect_err("sha1 only").code,
            "npm.integrity_weak"
        );
        assert_eq!(
            parse_sri_integrity("sha512-notvalid")
                .expect_err("bad len")
                .code,
            "npm.integrity_invalid"
        );
        assert_eq!(
            parse_sri_integrity("   ").expect_err("empty").code,
            "npm.integrity_missing"
        );
    }

    #[test]
    fn test_package_lock_v3_canonical_and_rejections() {
        let integrity = sri_sha512(b"pkg");
        let canonical = format!(
            r#"{{
  "name": "demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {{
    "": {{ "name": "demo", "version": "1.0.0" }},
    "node_modules/a": {{
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
      "integrity": "{integrity}"
    }},
    "node_modules/b": {{
      "version": "2.0.0",
      "resolved": "http://127.0.0.1:8080/b.tgz",
      "integrity": "{integrity}"
    }}
  }}
}}"#
        );
        let parsed =
            PackageLock::parse(canonical.as_bytes(), Path::new("package-lock.json")).expect("ok");
        assert_eq!(parsed.lockfile_version, 3);
        assert_eq!(parsed.packages.len(), 3);
        assert!(PackageLock::check_canonical(canonical.as_bytes()).expect("canonical"));

        let unsorted = format!(
            r#"{{
  "name": "demo",
  "lockfileVersion": 3,
  "packages": {{
    "": {{ "name": "demo" }},
    "node_modules/z": {{ "version": "1.0.0", "integrity": "{integrity}" }},
    "node_modules/a": {{ "version": "1.0.0", "integrity": "{integrity}" }}
  }}
}}"#
        );
        assert!(!PackageLock::check_canonical(unsorted.as_bytes()).expect("unsorted"));

        let v1 = br#"{"name":"demo","lockfileVersion":1,"dependencies":{}}"#;
        assert_eq!(
            PackageLock::parse(v1, Path::new("package-lock.json"))
                .expect_err("v1")
                .code,
            "js.lockfile_unsupported"
        );

        let missing_sri = br#"{
  "name": "demo",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "demo" },
    "node_modules/a": { "version": "1.0.0", "resolved": "https://registry.npmjs.org/a.tgz" }
  }
}"#;
        assert_eq!(
            PackageLock::parse(missing_sri, Path::new("package-lock.json"))
                .expect_err("missing sri")
                .code,
            "npm.integrity_missing"
        );

        let bad_http = format!(
            r#"{{"name":"demo","lockfileVersion":3,"packages":{{"":{{"name":"demo"}},"node_modules/a":{{"version":"1.0.0","resolved":"http://registry.npmjs.org/a.tgz","integrity":"{integrity}"}}}}}}"#
        );
        assert_eq!(
            PackageLock::parse(bad_http.as_bytes(), Path::new("package-lock.json"))
                .expect_err("non-loopback http")
                .code,
            "registry.tls_required"
        );
    }

    #[test]
    fn test_validate_workspace_links() {
        let dir = xqua_test_support::scratch("eco-js-lock-ws");
        std::fs::create_dir_all(dir.join("packages/ui")).expect("ui");
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"root","version":"1.0.0","workspaces":["packages/*"]}"#,
        )
        .expect("root");
        std::fs::write(
            dir.join("packages/ui/package.json"),
            r#"{"name":"@ex/ui","version":"0.2.0"}"#,
        )
        .expect("ui");

        let host = Host::real();
        let ws = JsWorkspace::load(&host, &dir).expect("ws");
        let ok_lock = br#"{
  "name": "root",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "root", "version": "1.0.0" },
    "node_modules/@ex/ui": { "resolved": "packages/ui", "link": true },
    "packages/ui": { "name": "@ex/ui", "version": "0.2.0" }
  }
}"#;
        let lock = PackageLock::parse(ok_lock, &dir.join("package-lock.json")).expect("lock");
        lock.validate_workspace(&ws).expect("valid ws lock");
    }
}
