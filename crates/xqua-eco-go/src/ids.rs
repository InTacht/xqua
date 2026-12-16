//! Domain-separated Go module identities, `!upper` path escaping, and RFC 4648 base64.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use xqua_cas::hash::{hash, hex_encode, hex_trunc};
use xqua_os::{Error, Result};

/// Hash domain for a Go module CAS identity (`64` lowercase hex).
pub const DOMAIN_GO_PKG: &str = "xqua/go-pkg/v1";
/// Hash domain for per-module proxy fetch lock stems (`32` lowercase hex).
pub const DOMAIN_GO_LOCK_NAME: &str = "xqua/go-lock-name/v1";
/// Hash domain for a read-only `GOMODCACHE` tree (`64` lowercase hex).
pub const DOMAIN_GO_MODCACHE: &str = "xqua/go-modcache/v1";
/// Hash domain for a Go toolchain pin (`64` lowercase hex).
pub const DOMAIN_GO_TOOLCHAIN: &str = "xqua/go-toolchain/v1";
/// Hash domain for Go shadow build directory keys (`64` lowercase hex).
pub const DOMAIN_GO_BUILDKEY: &str = "xqua/go-buildkey/v1";
/// Hash domain for a Go module fetch root (`32` lowercase hex).
pub const DOMAIN_GO_LOCK_ROOT: &str = "xqua/go-lock-root/v1";
/// Hash domain for directive-preserving non-test Go fingerprints.
pub const DOMAIN_GO_NONTEST: &str = "xqua/go-nontest/v1";

/// Maximum `go.mod` or `go.work` size (`4 MiB`).
pub const MAX_GO_MOD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum `go.sum` or `go.work.sum` size (`64 MiB`).
pub const MAX_GO_SUM_BYTES: usize = 64 * 1024 * 1024;
/// Maximum module zip download (`256 MiB`).
pub const MAX_GO_ZIP_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum unpacked module tree (`512 MiB`).
pub const MAX_GO_UNPACKED_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum entries in one module zip.
pub const MAX_GO_ZIP_ENTRIES: usize = 65_536;
/// Maximum modules in one `go.work` workspace.
pub const MAX_GO_WORKSPACE_MODULES: usize = 1_024;
/// Maximum Go packages indexed in one workspace.
pub const MAX_GO_PACKAGES: usize = 8_192;
/// Maximum nested brace depth in one `.go` file.
pub const MAX_GO_BRACE_DEPTH: usize = 256;
/// Streaming zip-bomb guard: unpacked bytes / compressed bytes.
pub const GO_ZIP_BOMB_RATIO: u64 = 100;

/// A module path that passed Go's ASCII path check. The inner string is unescaped.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct CanonicalGoModulePath(String);

impl CanonicalGoModulePath {
    /// Validate an unescaped module path (`example.com/Azure/mod`, not `!azure`).
    pub fn parse(raw: &str) -> Result<Self> {
        if !is_module_path(raw) {
            return Err(Error::operational(
                "go.mod_invalid",
                format!("invalid Go module path {raw:?}"),
            ));
        }
        Ok(Self(raw.to_string()))
    }

    /// Unescaped path (`github.com/Azure/go-autorest`).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Proxy and disk-cache spelling (`github.com/!azure/go-autorest`).
    pub fn escaped(&self) -> Result<String> {
        escape_module_path(&self.0)
    }
}

impl std::fmt::Display for CanonicalGoModulePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CanonicalGoModulePath {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        CanonicalGoModulePath::parse(&raw).map_err(serde::de::Error::custom)
    }
}

fn is_module_path(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 4_096 || raw.starts_with('/') || raw.ends_with('/') {
        return false;
    }
    if raw.contains("//") || raw.contains('\\') || raw.contains('!') {
        return false;
    }
    let mut first = true;
    for elem in raw.split('/') {
        if !is_path_elem(elem) {
            return false;
        }
        if first && !elem.contains('.') {
            return false;
        }
        first = false;
    }
    true
}

fn is_path_elem(elem: &str) -> bool {
    if elem.is_empty() || elem == "." || elem == ".." || elem.ends_with('.') {
        return false;
    }
    elem.chars().all(is_path_char)
}

fn is_path_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~')
}

/// `golang.org/x/mod/module.EscapePath`: ASCII `A-Z` becomes `!` + lowercase.
/// Rejects `!` and non-ASCII in the unescaped input.
pub fn escape_module_path(raw: &str) -> Result<String> {
    if raw.chars().any(|c| c == '!' || !c.is_ascii()) {
        return Err(Error::operational(
            "go.mod_invalid",
            format!("Go module path or version {raw:?} cannot be escaped"),
        ));
    }
    if !raw.chars().any(|c| c.is_ascii_uppercase()) {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len() + 4);
    for c in raw.chars() {
        if c.is_ascii_uppercase() {
            out.push('!');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// Inverse of [`escape_module_path`]. Rejects uppercase, a dangling `!`,
/// and any `!` not followed by `a-z`.
pub fn unescape_module_path(escaped: &str) -> Result<String> {
    if !escaped.is_ascii() {
        return Err(Error::operational(
            "go.mod_invalid",
            format!("escaped Go path {escaped:?} is not ASCII"),
        ));
    }
    let bytes = escaped.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_uppercase() {
            return Err(Error::operational(
                "go.mod_invalid",
                format!("escaped Go path {escaped:?} contains uppercase"),
            ));
        }
        if bytes[i] == b'!' {
            let Some(next) = bytes.get(i + 1).copied() else {
                return Err(Error::operational(
                    "go.mod_invalid",
                    format!("escaped Go path {escaped:?} ends with '!'"),
                ));
            };
            if !next.is_ascii_lowercase() {
                return Err(Error::operational(
                    "go.mod_invalid",
                    format!("escaped Go path {escaped:?} has an invalid '!' sequence"),
                ));
            }
            out.push(next.to_ascii_uppercase() as char);
            i += 2;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    Ok(out)
}

/// Deterministic 64-hex key for one `(module, version)` module tree.
pub fn go_package_key(module: &str, version: &str) -> String {
    hex_encode(&hash(
        DOMAIN_GO_PKG,
        &[module.as_bytes(), version.as_bytes()],
    ))
}

/// Deterministic 32-hex stem for `registry/locks/crate/go-<stem>.lock`.
pub fn go_lock_file_stem(module: &str, version: &str) -> String {
    hex_trunc(
        &hash(
            DOMAIN_GO_LOCK_NAME,
            &[module.as_bytes(), version.as_bytes()],
        ),
        16,
    )
}

/// Deterministic 64-hex `GOMODCACHE` key. Package keys are sorted before hashing.
pub fn go_modcache_key(pkg_keys: &[&str]) -> String {
    let sorted: BTreeSet<&str> = pkg_keys.iter().copied().collect();
    let fields: Vec<&[u8]> = sorted.iter().map(|key| key.as_bytes()).collect();
    hex_encode(&hash(DOMAIN_GO_MODCACHE, &fields))
}

/// Deterministic 64-hex toolchain identity.
pub fn go_toolchain_id(tool: &str, version: &str, host: &str, binary_hash: &str) -> String {
    hex_encode(&hash(
        DOMAIN_GO_TOOLCHAIN,
        &[
            tool.as_bytes(),
            version.as_bytes(),
            host.as_bytes(),
            binary_hash.as_bytes(),
        ],
    ))
}

/// Deterministic 64-hex Go build directory key (`gc.rs` `is_hex64` filter).
#[allow(clippy::too_many_arguments)]
pub fn go_build_key(
    mode: &str,
    worktree: &str,
    manifest_rel: &str,
    modcache_key: &str,
    go_id: &str,
    tool_id: &str,
    cgo_enabled: &str,
    goos: &str,
    goarch: &str,
    extra_args_hash: &str,
) -> String {
    hex_encode(&hash(
        DOMAIN_GO_BUILDKEY,
        &[
            mode.as_bytes(),
            worktree.as_bytes(),
            manifest_rel.as_bytes(),
            modcache_key.as_bytes(),
            go_id.as_bytes(),
            tool_id.as_bytes(),
            cgo_enabled.as_bytes(),
            goos.as_bytes(),
            goarch.as_bytes(),
            extra_args_hash.as_bytes(),
        ],
    ))
}

/// Deterministic 32-hex fetch-root id. Package keys are sorted before hashing.
pub fn go_lock_root_id(pkg_keys: &[&str]) -> String {
    let sorted: BTreeSet<&str> = pkg_keys.iter().copied().collect();
    let mut fields: Vec<&[u8]> = Vec::with_capacity(sorted.len());
    for key in &sorted {
        fields.push(key.as_bytes());
    }
    hex_trunc(&hash(DOMAIN_GO_LOCK_ROOT, &fields), 16)
}

/// RFC 4648 standard Base64 (alphabet `A-Za-z0-9+/`, `=` padding).
pub fn base64_encode(data: &[u8]) -> String {
    const ALPH: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = u32::from(data[i]) << 16 | u32::from(data[i + 1]) << 8 | u32::from(data[i + 2]);
        out.push(ALPH[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPH[((n >> 12) & 0x3f) as usize] as char);
        out.push(ALPH[((n >> 6) & 0x3f) as usize] as char);
        out.push(ALPH[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rest = data.len() - i;
    if rest == 1 {
        let n = u32::from(data[i]) << 16;
        out.push(ALPH[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPH[((n >> 12) & 0x3f) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rest == 2 {
        let n = u32::from(data[i]) << 16 | u32::from(data[i + 1]) << 8;
        out.push(ALPH[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPH[((n >> 12) & 0x3f) as usize] as char);
        out.push(ALPH[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}

/// Decode canonical RFC 4648 standard Base64. Rejects missing padding,
/// non-zero unused bits, and any character outside the standard alphabet.
pub fn base64_decode(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(4) {
        return Err(Error::operational(
            "go.sum_invalid",
            "base64 length is not a multiple of 4",
        ));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut i = 0;
    while i < bytes.len() {
        let chunk = &bytes[i..i + 4];
        let pad = chunk.iter().rev().take_while(|b| **b == b'=').count();
        if pad > 2 || chunk[..4 - pad].contains(&b'=') {
            return Err(Error::operational(
                "go.sum_invalid",
                "base64 padding is not canonical",
            ));
        }
        let mut n = 0u32;
        for (shift, byte) in chunk.iter().enumerate() {
            let val = if *byte == b'=' {
                0
            } else {
                decode_digit(*byte)?
            };
            n |= val << (18 - 6 * shift);
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
        if pad == 1 && (n & 0xff) != 0 {
            return Err(Error::operational(
                "go.sum_invalid",
                "base64 leftover bits are not zero",
            ));
        }
        if pad == 2 && (n & 0xffff) != 0 {
            return Err(Error::operational(
                "go.sum_invalid",
                "base64 leftover bits are not zero",
            ));
        }
        i += 4;
    }
    Ok(out)
}

fn decode_digit(byte: u8) -> Result<u32> {
    let val = match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => {
            return Err(Error::operational(
                "go.sum_invalid",
                "base64 alphabet is not standard",
            ));
        }
    };
    Ok(u32::from(val))
}

#[cfg(test)]
mod tests {
    use xqua_cas::hash::{is_hex32, is_hex64};

    use super::*;

    #[test]
    fn escape_is_a_bijection_and_rejects_bad_sequences() {
        let raw = "github.com/Azure/go-autorest";
        let escaped = escape_module_path(raw).expect("escape");
        assert_eq!(escaped, "github.com/!azure/go-autorest");
        assert_eq!(unescape_module_path(&escaped).expect("unescape"), raw);
        assert_eq!(
            escape_module_path("example.com/foo").expect("plain"),
            "example.com/foo"
        );
        assert!(escape_module_path("bad!path").is_err());
        assert!(unescape_module_path("github.com/Azure").is_err());
        assert!(unescape_module_path("tail!").is_err());
        assert!(unescape_module_path("bad!1").is_err());
        assert!(unescape_module_path("bad!!").is_err());
        let path = CanonicalGoModulePath::parse(raw).expect("path");
        assert_eq!(path.escaped().expect("escaped"), escaped);
        assert!(CanonicalGoModulePath::parse("example.com/has!bang").is_err());
        assert!(CanonicalGoModulePath::parse("not-a-domain/mod").is_err());
        assert!(CanonicalGoModulePath::parse("example.com/../x").is_err());
    }

    #[test]
    fn keys_are_domain_separated_hex() {
        let pkg = go_package_key("example.com/foo", "v1.2.3");
        assert!(is_hex64(&pkg));
        assert_ne!(pkg, go_package_key("example.com/foo", "v1.2.4"));
        let stem = go_lock_file_stem("example.com/foo", "v1.2.3");
        assert!(is_hex32(&stem));
        let cache = go_modcache_key(&["b", "a"]);
        assert_eq!(cache, go_modcache_key(&["a", "b"]));
        assert!(is_hex64(&cache));
        assert!(is_hex64(&go_toolchain_id(
            "go",
            "1.22.5",
            "x86_64-unknown-linux-gnu",
            &"a".repeat(64)
        )));
        assert!(is_hex64(&go_build_key(
            "check", "/w", "go.mod", &cache, "g", "t", "0", "linux", "amd64", "e"
        )));
        let root = go_lock_root_id(&["b", "a"]);
        assert!(is_hex32(&root));
        assert_eq!(root, go_lock_root_id(&["a", "b"]));
    }

    #[test]
    fn base64_roundtrip_is_canonical() {
        let raw = [0u8, 1, 2, 253, 254, 255];
        let enc = base64_encode(&raw);
        assert_eq!(base64_decode(&enc).expect("decode"), raw);
        assert!(base64_decode("@@@@").is_err());
        assert!(base64_decode("YQ===").is_err());
        let digest = vec![0x11; 32];
        let h1 = base64_encode(&digest);
        assert_eq!(h1.len(), 44);
        assert_eq!(base64_decode(&h1).expect("digest"), digest);
    }
}
