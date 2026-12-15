//! Framed content-addressed identifiers and normalized POSIX path helpers
//! for the TypeScript/JavaScript ecosystem.

use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
};

use xqua_cas::hash::{hash, hex_encode, hex_trunc};

/// Hash domain for an npm package CAS identity (`64` lowercase hex).
pub const DOMAIN_NPM_PKG: &str = "xqua/npm-pkg/v1";
/// Hash domain for per-tarball npm fetch lock stems (`npm-<32hex>`).
pub const DOMAIN_NPM_LOCK_NAME: &str = "xqua/npm-lock-name/v1";
/// Hash domain for a JS/TS toolchain pin (`64` lowercase hex).
pub const DOMAIN_JS_TOOLCHAIN: &str = "xqua/js-toolchain/v1";
/// Hash domain for a virtual `node_modules` tree layout (`64` lowercase hex).
pub const DOMAIN_JS_NM_TREE: &str = "xqua/js-nm-tree/v1";
/// Hash domain for JS/TS shadow build directory keys (`64` lowercase hex).
pub const DOMAIN_JS_BUILDKEY: &str = "xqua/js-buildkey/v1";

/// Deterministic 64-hex key for one pinned npm package tarball.
pub fn npm_package_key(registry: &str, name: &str, version: &str, integrity: &str) -> String {
    hex_encode(&hash(
        DOMAIN_NPM_PKG,
        &[
            registry.as_bytes(),
            name.as_bytes(),
            version.as_bytes(),
            integrity.as_bytes(),
        ],
    ))
}

/// Deterministic lock stem `"npm-<32hex>"` for rank-15 per-tarball fetch locks.
pub fn npm_lock_file_stem(registry_host: &str, name: &str, version: &str) -> String {
    let digest = hash(
        DOMAIN_NPM_LOCK_NAME,
        &[
            registry_host.as_bytes(),
            name.as_bytes(),
            version.as_bytes(),
        ],
    );
    format!("npm-{}", hex_trunc(&digest, 16))
}

/// Deterministic 64-hex toolchain identity for an adopted JS/TS binary.
pub fn js_toolchain_id(tool: &str, host: &str, version: &str, binary_hash: &str) -> String {
    hex_encode(&hash(
        DOMAIN_JS_TOOLCHAIN,
        &[
            tool.as_bytes(),
            host.as_bytes(),
            version.as_bytes(),
            binary_hash.as_bytes(),
        ],
    ))
}

/// A `package-lock.json` fetch root id (`32` hex) from its canonical UTF-8 path.
pub fn lock_root_id(canonical_lock_path: &str) -> String {
    hex_trunc(&hash("xqua/lock/v1", &[canonical_lock_path.as_bytes()]), 16)
}

/// Deterministic 64-hex key for a virtual `node_modules` layout.
///
/// Sorts `(rel_link_path, target_pkg_key_or_ws_rel)` pairs by `rel_link_path`
/// before framing so caller ordering cannot perturb the hash.
pub fn nm_tree_key(entries: &[(&str, &str)]) -> String {
    let mut sorted = BTreeMap::new();
    for (link_path, target) in entries {
        sorted.insert(*link_path, *target);
    }
    let mut fields = Vec::with_capacity(sorted.len() * 2);
    for (link_path, target) in sorted {
        fields.push(link_path.as_bytes());
        fields.push(target.as_bytes());
    }
    hex_encode(&hash(DOMAIN_JS_NM_TREE, &fields))
}

/// Deterministic 64-hex key for a shadow JS build directory.
pub fn js_build_key(fields: &[&[u8]]) -> String {
    hex_encode(&hash(DOMAIN_JS_BUILDKEY, fields))
}

/// Convert a path relative to `base` into a normalized POSIX string (`"."` when equal).
pub(crate) fn to_rel_posix(base: &Path, target: &Path) -> Option<String> {
    let rel = target.strip_prefix(base).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => parts.push(seg.to_str()?.to_string()),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        Some(".".to_string())
    } else {
        Some(parts.join("/"))
    }
}

/// Normalize a relative path against a starting directory without filesystem I/O,
/// returning `None` if `..` escapes past the logical root.
pub(crate) fn lexical_join_norm(base: &Path, rel: &Path) -> Option<PathBuf> {
    let mut out = if rel.is_absolute() {
        PathBuf::new()
    } else {
        base.to_path_buf()
    };
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(seg) => out.push(seg),
            Component::RootDir | Component::Prefix(_) => out.push(comp.as_os_str()),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use xqua_cas::hash::{is_hex32, is_hex64};

    use super::*;

    #[test]
    fn test_ids_format_and_determinism() {
        let pkg1 = npm_package_key(
            "https://registry.npmjs.org/",
            "@typescript/typescript-linux-x64",
            "7.0.2",
            "sha512-abc",
        );
        let pkg2 = npm_package_key(
            "https://registry.npmjs.org/",
            "@typescript/typescript-linux-x64",
            "7.0.2",
            "sha512-abc",
        );
        assert!(is_hex64(&pkg1));
        assert_eq!(pkg1, pkg2);
        assert_ne!(
            pkg1,
            npm_package_key(
                "https://registry.npmjs.org/",
                "@typescript/typescript-linux-x64",
                "7.0.3",
                "sha512-abc",
            )
        );

        let stem = npm_lock_file_stem("registry.npmjs.org", "lodash", "4.17.21");
        let hex_part = stem.strip_prefix("npm-").expect("npm- prefix");
        assert!(is_hex32(hex_part));

        let tc = js_toolchain_id("tsgo", "x86_64-unknown-linux-gnu", "7.0.2", &"a".repeat(64));
        assert!(is_hex64(&tc));

        let root_id = lock_root_id("/work/repo/package-lock.json");
        assert!(is_hex32(&root_id));

        let nm1 = nm_tree_key(&[("node_modules/b", "key-b"), ("node_modules/a", "key-a")]);
        let nm2 = nm_tree_key(&[("node_modules/a", "key-a"), ("node_modules/b", "key-b")]);
        assert!(is_hex64(&nm1));
        assert_eq!(nm1, nm2);
    }
}
