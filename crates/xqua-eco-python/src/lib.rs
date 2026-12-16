#![forbid(unsafe_code)]
//! Python ecosystem identity, `pyproject.toml`, `uv.lock`, PEP 751 `pylock.toml`,
//! toolchain adoption, and a deterministic indentation-aware syntax outline.
//!
//! Reads and writes files strictly through [`xqua_os::Host`]. [`xqua_cas`] is
//! used only for domain-separated BLAKE3 hashing. Zero network clients.

pub mod ids;
pub mod lock;
pub mod manifest;
pub mod syntax;
pub mod toolchain;

pub use ids::{
    CanonicalPyName, DOMAIN_PY_BUILDKEY, DOMAIN_PY_ENV_TREE, DOMAIN_PY_TOOLCHAIN,
    DOMAIN_PYPI_LOCK_NAME, DOMAIN_PYPI_LOCK_ROOT, DOMAIN_PYPI_PKG, py_build_key, py_env_key,
    py_lock_root_id, py_toolchain_id, pypi_lock_file_stem, pypi_package_key,
};
pub use lock::{
    MAX_PY_LOCK_BYTES, PyArtifact, PyHash, PyLockEntry, PyLockKey, PyLockKind, PyLockfile,
    PyMarkerEnv, PyWheel, PypiIntegrity, eval_marker, parse_pypi_integrity,
    select_wheel_for_target,
};
pub use manifest::{
    MAX_PY_WORKSPACE_PACKAGES, MAX_PYPROJECT_BYTES, PyProjectManifest, PyRequirement, PyWorkspace,
};
pub use syntax::{
    DOMAIN_PY_NONTEST, MAX_PY_INDENT_DEPTH, PyImport, PyModuleOutline, PyParseStatus, PySymbol,
    PySymbolKind, has_dynamic_import, is_py_test_file, non_test_hash, parse_py_bytes,
};
pub use toolchain::{
    PyProbeInfo, PyToolKind, PyToolchainProbe, PyToolchainSpec, RealPyProbe, hash_tool_binary,
    py_toolchain_dir, pypi_wheel_tool_for_host, resolve_locked_py_tool,
};
