//! Phase 1A framed ids for the Rust ecosystem records.

use xqua_cas::hash::{hash, hex_encode, hex_trunc};

/// A toolchain id, 64 hex, from host, release, commit hash, and cargo version
/// hash.
pub fn toolchain_id(
    host: &str,
    release: &str,
    commit_hash: &str,
    cargo_version_hash: &str,
) -> String {
    hex_encode(&hash(
        "xqua/toolchain/v1",
        &[
            host.as_bytes(),
            release.as_bytes(),
            commit_hash.as_bytes(),
            cargo_version_hash.as_bytes(),
        ],
    ))
}

/// The cargo version hash, 64 hex, from `cargo -V` stdout and stderr.
pub fn cargo_version_hash(stdout: &str, stderr: &str) -> String {
    hex_encode(&hash(
        "xqua/tool-version/v1",
        &[stdout.as_bytes(), stderr.as_bytes()],
    ))
}

/// A package key, 64 hex, from registry source, name, version, and the
/// external SHA-256 checksum framed as a field.
pub fn package_key(registry_source: &str, name: &str, version: &str, checksum: &str) -> String {
    hex_encode(&hash(
        "xqua/pkg/v1",
        &[
            registry_source.as_bytes(),
            name.as_bytes(),
            version.as_bytes(),
            checksum.as_bytes(),
        ],
    ))
}

/// A `Cargo.lock` root id, 32 hex, from its canonical UTF-8 path.
pub fn lock_root_id(canonical_path: &str) -> String {
    hex_trunc(&hash("xqua/lock/v1", &[canonical_path.as_bytes()]), 16)
}
