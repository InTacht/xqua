#![forbid(unsafe_code)]
//! Sparse registry index client, verified crate download, safe tar
//! extraction into per-file CAS trees, package records, and fetch roots.
//!
//! This is the only crate allowed network access. It adds no async runtime:
//! blocking I/O with a bounded thread pool keeps the isolation the crate
//! boundary already gives us, and any later switch stays inside this crate.

pub mod cache;
pub mod extract;
pub mod fetch;
pub mod go;
pub mod index;
pub mod index_client;
pub mod npm;
pub mod pypi;
pub mod registry_url;
pub mod transport;
pub mod zip;

pub use extract::extract_npm_tarball;
pub use fetch::{
    FetchHooks, FetchOptions, FetchProgress, FetchReport, LockedTree, locked_registry_trees, run,
    run_tracked, run_tracked_with, source_wire,
};
pub use go::{
    GoFetchOptions, GoFetchReport, GoFetchedModule, GoModuleRequest, GoPackageRecord, fetch_go,
    fetch_go_with_transport, go_download_cache_rel, go_module_dir_rel, go_pkg_lock, go_record_path,
    go_store_dir,
};
pub use index_client::{
    IndexResolveOptions, SparseIndexClient, resolve_lock, resolve_lock_with_transport,
};
pub use npm::{
    LockedNpmPackage, MAX_NPM_PACKUMENT_BYTES, MAX_NPM_TARBALL_BYTES, NpmFetchReport,
    NpmPackageRecord, NpmPackumentClient, fetch_npm_and_js_tools,
    fetch_npm_and_js_tools_with_transport, fetch_tsgo_from_npm, fetch_tsgo_from_npm_with_transport,
    locked_npm_trees, npm_package_record_key, npm_record_path, open_npm_packument_client,
    open_npm_packument_client_with_transport, read_npm_record,
};
pub use pypi::{
    PypiFetchOptions, PypiFetchReport, PypiFetchedWheel, PypiPackageRecord, PypiWheelRequest,
    fetch_pypi, fetch_pypi_with_transport, pypi_pkg_lock, pypi_record_path, pypi_store_dir,
};
pub use registry_url::{RegistryUrl, is_allowed_npm_host};
pub use transport::{HttpResponse, Transport, UreqTransport};
