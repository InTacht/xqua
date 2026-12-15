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
pub mod index;
pub mod index_client;
pub mod registry_url;
pub mod transport;

pub use fetch::{
    FetchOptions, FetchProgress, FetchReport, LockedTree, locked_registry_trees, run, run_tracked,
    run_tracked_with_progress,
};
pub use index_client::{
    IndexResolveOptions, SparseIndexClient, resolve_lock, resolve_lock_with_transport,
};
pub use registry_url::RegistryUrl;
pub use transport::{HttpResponse, Transport, UreqTransport};
