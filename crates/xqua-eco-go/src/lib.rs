#![forbid(unsafe_code)]
//! Go ecosystem identity, `go.mod` / `go.work`, `go.sum` `h1:` dirhash,
//! toolchain adoption, and a deterministic Go syntax outline.
//!
//! Reads and writes files strictly through [`xqua_os::Host`]. [`xqua_cas`] is
//! used only for domain-separated BLAKE3 hashing. Zero network clients.

pub mod ids;
pub mod lock;
pub mod manifest;
pub mod sum;
pub mod syntax;
pub mod toolchain;

pub use ids::{
    CanonicalGoModulePath, DOMAIN_GO_BUILDKEY, DOMAIN_GO_LOCK_NAME, DOMAIN_GO_LOCK_ROOT,
    DOMAIN_GO_MODCACHE, DOMAIN_GO_NONTEST, DOMAIN_GO_PKG, DOMAIN_GO_TOOLCHAIN, GO_ZIP_BOMB_RATIO,
    MAX_GO_BRACE_DEPTH, MAX_GO_MOD_BYTES, MAX_GO_PACKAGES, MAX_GO_SUM_BYTES, MAX_GO_UNPACKED_BYTES,
    MAX_GO_WORKSPACE_MODULES, MAX_GO_ZIP_BYTES, MAX_GO_ZIP_ENTRIES, base64_decode, base64_encode,
    escape_module_path, go_build_key, go_lock_file_stem, go_lock_root_id, go_modcache_key,
    go_package_key, go_toolchain_id, unescape_module_path,
};
pub use manifest::{
    GoModFile, GoModuleRef, GoReplace, GoRequire, GoRetract, GoWorkFile, SumTarget, load_go_mod,
    load_go_work, parse_go_mod, parse_go_work, resolve_sum_targets,
};
pub use sum::{
    GoSumEntry, GoSumFile, GoSumHash, compute_go_dirhash_h1, compute_go_mod_h1, load_go_sum,
    parse_go_sum, verify_remote_replaces, verify_sum_targets,
};
pub use syntax::{
    GoEmbed, GoFileOutline, GoImport, GoParseStatus, GoSymbol, GoSymbolKind, is_go_test_file,
    non_test_hash, parse_go_bytes,
};
pub use toolchain::{
    GoProbeInfo, GoToolKind, GoToolchainProbe, GoToolchainSpec, RealGoProbe, check_go_proxy_url,
    go_toolchain_dir, hash_tool_binary, resolve_locked_go_tool, windows_go_tool_file_names,
};
