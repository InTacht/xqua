#![forbid(unsafe_code)]
//! Sparse registry index client, verified crate download, safe tar
//! extraction into per-file CAS trees, package records, and fetch roots.
//!
//! This is the only crate allowed network access. It adds no async runtime:
//! blocking I/O with a bounded thread pool keeps the isolation the crate
//! boundary already gives us, and a later slice may switch inside this crate.

pub mod cache;
pub mod extract;
pub mod fetch;
pub mod index;
pub mod registry_url;
pub mod transport;

pub use fetch::{FetchOptions, FetchReport, LockedTree, locked_registry_trees, run, run_tracked};
pub use registry_url::RegistryUrl;
pub use transport::{HttpResponse, Transport, UreqTransport};
