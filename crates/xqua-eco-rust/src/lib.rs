#![forbid(unsafe_code)]
//! Rust ecosystem identity and file formats for xqua phase 2A.
//!
//! This crate owns workspace discovery, the `Cargo.toml` scope 2A consumes,
//! the `Cargo.lock` v3 and v4 model with a byte-identical writer, the strict
//! `xqua.lock` schema, toolchain adoption, and the build view of a manifest
//! (targets, features, platform-gated edges, lints, profiles) for phase 2D. It reads and writes files only
//! through the injected [`xqua_os::Host`] seams.
//!
//! [`xqua_cas`] is used for the shared hash function alone, the same
//! deliberate edge `xqua-git` already has; no CAS write is exposed here.

pub mod build_manifest;
pub mod cfg;
pub mod ids;
pub mod lock;
pub mod manifest;
pub mod toolchain;
pub mod toolchain_cache;
pub mod xqua_lock;

pub use lock::{CargoLock, GitRef, LockPackage, LockSource, LockVersion, PackageId, PatchUnused};
pub use manifest::{Dependency, Manifest, Member, Workspace};
pub use toolchain::{
    CargoVersion, RustcVersion, ToolchainIdentity, ToolchainInput, ToolchainProbe,
};
pub use xqua_lock::{ToolchainPin, XquaLock};

/// The host triple this binary was built for, fixed at build time.
pub const HOST_TRIPLE: &str = env!("XQUA_HOST_TRIPLE");
