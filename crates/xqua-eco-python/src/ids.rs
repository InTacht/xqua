//! Domain-separated Python and PyPI identities.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use xqua_cas::hash::{hash, hex_encode, hex_trunc};
use xqua_os::{Error, Result};

/// Hash domain for a PyPI wheel CAS identity (`64` lowercase hex).
pub const DOMAIN_PYPI_PKG: &str = "xqua/pypi-pkg/v1";
/// Hash domain for per-wheel PyPI fetch lock stems (`32` lowercase hex).
pub const DOMAIN_PYPI_LOCK_NAME: &str = "xqua/pypi-lock-name/v1";
/// Hash domain for a virtual environment tree (`64` lowercase hex).
pub const DOMAIN_PY_ENV_TREE: &str = "xqua/py-env-tree/v1";
/// Hash domain for a Python toolchain pin (`64` lowercase hex).
pub const DOMAIN_PY_TOOLCHAIN: &str = "xqua/py-toolchain/v1";
/// Hash domain for Python shadow build directory keys (`64` lowercase hex).
pub const DOMAIN_PY_BUILDKEY: &str = "xqua/py-buildkey/v1";
/// Hash domain for a PyPI lock fetch root (`32` lowercase hex).
pub const DOMAIN_PYPI_LOCK_ROOT: &str = "xqua/pypi-lock-root/v1";

/// PEP 503 canonical project name. The inner string is already normalized.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct CanonicalPyName(String);

impl CanonicalPyName {
    /// Validate the raw ASCII name, then PEP 503-normalize it.
    pub fn parse(raw: &str) -> Result<Self> {
        if !is_strict_py_name(raw) {
            return Err(Error::operational(
                "pyproject.invalid",
                format!("invalid Python package name {raw:?}"),
            ));
        }
        Ok(Self(pep503(raw)))
    }

    /// Normalized name (`requests`, `typing-extensions`).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for CanonicalPyName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CanonicalPyName {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        CanonicalPyName::parse(&raw).map_err(serde::de::Error::custom)
    }
}

fn is_strict_py_name(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    if bytes.len() == 1 {
        return true;
    }
    if !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..bytes.len() - 1]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
}

fn pep503(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut dash = false;
    for ch in raw.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !dash && !out.is_empty() {
                out.push('-');
                dash = true;
            }
        } else {
            dash = false;
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

/// Deterministic 64-hex key for one pinned PyPI artifact.
pub fn pypi_package_key(
    normalized_name: &str,
    version: &str,
    filename: &str,
    sha256_bytes: &[u8; 32],
) -> String {
    hex_encode(&hash(
        DOMAIN_PYPI_PKG,
        &[
            normalized_name.as_bytes(),
            version.as_bytes(),
            filename.as_bytes(),
            sha256_bytes,
        ],
    ))
}

/// Deterministic 32-hex stem for `registry/locks/crate/pypi-<stem>.lock`.
pub fn pypi_lock_file_stem(normalized_name: &str, version: &str, filename: &str) -> String {
    hex_trunc(
        &hash(
            DOMAIN_PYPI_LOCK_NAME,
            &[
                normalized_name.as_bytes(),
                version.as_bytes(),
                filename.as_bytes(),
            ],
        ),
        16,
    )
}

/// Deterministic 64-hex virtualenv key. Wheel keys are sorted before hashing.
pub fn py_env_key(wheel_pkg_keys: &[&str], python_abi_tag: &str, host_triple: &str) -> String {
    let sorted: BTreeSet<&str> = wheel_pkg_keys.iter().copied().collect();
    let mut fields: Vec<&[u8]> = Vec::with_capacity(sorted.len() + 2);
    for key in &sorted {
        fields.push(key.as_bytes());
    }
    fields.push(python_abi_tag.as_bytes());
    fields.push(host_triple.as_bytes());
    hex_encode(&hash(DOMAIN_PY_ENV_TREE, &fields))
}

/// Deterministic 64-hex toolchain identity.
pub fn py_toolchain_id(tool: &str, version: &str, host: &str, binary_hash: &str) -> String {
    hex_encode(&hash(
        DOMAIN_PY_TOOLCHAIN,
        &[
            tool.as_bytes(),
            version.as_bytes(),
            host.as_bytes(),
            binary_hash.as_bytes(),
        ],
    ))
}

/// Deterministic 64-hex Python build directory key (`gc.rs` `is_hex64` filter).
pub fn py_build_key(
    mode: &str,
    workspace_root_norm: &str,
    manifest_rel: &str,
    env_key: &str,
    tool_id: &str,
    python_id: &str,
    extra_args_hash: &str,
) -> String {
    hex_encode(&hash(
        DOMAIN_PY_BUILDKEY,
        &[
            mode.as_bytes(),
            workspace_root_norm.as_bytes(),
            manifest_rel.as_bytes(),
            env_key.as_bytes(),
            tool_id.as_bytes(),
            python_id.as_bytes(),
            extra_args_hash.as_bytes(),
        ],
    ))
}

/// Deterministic 32-hex fetch-root id. Wheel keys are sorted before hashing.
pub fn py_lock_root_id(lock_kind: &str, wheel_pkg_keys: &[&str]) -> String {
    let sorted: BTreeSet<&str> = wheel_pkg_keys.iter().copied().collect();
    let mut fields: Vec<&[u8]> = Vec::with_capacity(sorted.len() + 1);
    fields.push(lock_kind.as_bytes());
    for key in &sorted {
        fields.push(key.as_bytes());
    }
    hex_trunc(&hash(DOMAIN_PYPI_LOCK_ROOT, &fields), 16)
}

#[cfg(test)]
mod tests {
    use xqua_cas::hash::{is_hex32, is_hex64};

    use super::*;

    #[test]
    fn canonical_name_normalizes_after_strict_check() {
        let name = CanonicalPyName::parse("Requests_HTML").expect("name");
        assert_eq!(name.as_str(), "requests-html");
        assert_eq!(
            CanonicalPyName::parse("A.B__C").expect("runs").as_str(),
            "a-b-c"
        );
        assert!(CanonicalPyName::parse("").is_err());
        assert!(CanonicalPyName::parse("-bad").is_err());
        assert!(CanonicalPyName::parse("bad-").is_err());
        assert!(CanonicalPyName::parse("a/b").is_err());
        assert!(CanonicalPyName::parse("a..").is_err());
    }

    #[test]
    fn keys_are_domain_separated_hex() {
        let sha = [0xab; 32];
        let pkg = pypi_package_key(
            "requests",
            "2.32.3",
            "requests-2.32.3-py3-none-any.whl",
            &sha,
        );
        assert!(is_hex64(&pkg));
        assert_ne!(
            pkg,
            pypi_package_key(
                "requests",
                "2.32.4",
                "requests-2.32.3-py3-none-any.whl",
                &sha
            )
        );
        let stem = pypi_lock_file_stem("requests", "2.32.3", "requests-2.32.3-py3-none-any.whl");
        assert!(is_hex32(&stem));
        let env = py_env_key(&["b", "a"], "cpython-312", "x86_64-unknown-linux-gnu");
        assert_eq!(
            env,
            py_env_key(&["a", "b"], "cpython-312", "x86_64-unknown-linux-gnu")
        );
        assert!(is_hex64(&env));
        assert!(is_hex64(&py_toolchain_id(
            "ruff",
            "0.8.4",
            "x86_64-unknown-linux-gnu",
            &"a".repeat(64)
        )));
        assert!(is_hex64(&py_build_key(
            "check",
            "/w",
            "pyproject.toml",
            &env,
            "t",
            "p",
            "e"
        )));
        let root = py_lock_root_id("uv", &["b", "a"]);
        assert!(is_hex32(&root));
        assert_eq!(root, py_lock_root_id("uv", &["a", "b"]));
    }
}
