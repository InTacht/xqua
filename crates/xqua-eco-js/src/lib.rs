#![forbid(unsafe_code)]
//! TypeScript and JavaScript ecosystem identity, discovery, manifests,
//! lockfiles, `tsconfig.json`, toolchain resolution, and deterministic syntax
//! outline parsing.
//!
//! Reads and writes files strictly through [`xqua_os::Host`]. [`xqua_cas`] is
//! used only for domain-separated BLAKE3 hashing. Zero network clients or
//! simulation dependencies are permitted here.

pub mod bun_lock;
mod deno_lock;
pub mod detect;
pub mod ids;
pub mod lock;
pub mod manifest;
pub mod npm_semver;
pub mod packument;
pub mod pnpm_lock;
pub mod resolve;
pub mod syntax;
pub mod toolchain;
pub mod tsconfig;
mod yarn_lock;

pub use detect::{
    DetectedWorkspace, EcosystemFilter, EcosystemKind, JsLockKind, check_js_lock_supported,
    discover_workspace,
};
pub use ids::{
    DOMAIN_JS_BUILDKEY, DOMAIN_JS_NM_TREE, DOMAIN_JS_TOOLCHAIN, DOMAIN_NPM_LOCK_NAME,
    DOMAIN_NPM_PKG, js_build_key, js_toolchain_id, lock_root_id, nm_tree_key, npm_lock_file_stem,
    npm_package_key,
};
pub use lock::{
    JsLockedPackage, JsLockfile, MAX_PACKAGE_LOCK_BYTES, NpmIntegrity, NpmIntegrityAlgo,
    NpmLockPackage, PackageLock, parse_sri_integrity,
};
pub use manifest::{JsMember, JsWorkspace, MAX_PACKAGE_JSON_BYTES, PackageJson};
pub use npm_semver::{DepSpec, NpmRange, cmp_precedence};
pub use packument::{Packument, PackumentVersion};
pub use resolve::{
    JsResolveOutcome, JsResolveRequest, MAX_RESOLVED_PACKAGES, PackumentSource, resolve_npm_lock,
};
pub use syntax::{
    DOMAIN_INTEL_NONTEST, JsImportKind, JsImportSpec, JsModuleOutline, JsParseStatus,
    JsParsedSymbol, JsParsedTest, JsSymbolKind, MAX_SYMBOL_REFS, is_js_test_file, parse_js_bytes,
};
pub use toolchain::{
    JsToolKind, JsToolchainProbe, JsToolchainSpec, RealJsProbe, hash_tool_binary, js_toolchain_dir,
    resolve_locked_js_tool, tsgo_npm_package_for_host,
};
pub use tsconfig::{MAX_TSCONFIG_EXTENDS_DEPTH, TsConfig};
