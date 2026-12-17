#![forbid(unsafe_code)]
//! One bare object store per repository under the xqua home.
//!
//! Repository identity is protocol independent: an origin key folds every
//! spelling of one remote into a single canonical string, while a local path
//! without an origin gets a provisional id derived from its root commit or its
//! git common directory. Objects are mirrored with `git fetch` into a
//! per-source namespace; landing refs are created once and never forced. The
//! installed `git` binary is driven through plumbing with optional locks off,
//! and nothing is written into a user's `.git`.
//!
//! `ceiling: git binary dependency, revisit: when a host without git must be supported`.

mod git;
mod ids;
mod meta;
mod origin;

pub use git::{
    AddReport, DiffEntry, DiffStatus, Git, GitStore, HeadFile, MAX_RECONCILE_SCAN, PorcelainEntry,
    PorcelainStatus, RebaseOutcome, ResolvedSource,
};
pub use ids::{
    CheckoutId, GitRef, RepoId, safe_path_arg, validate_fetch_target, validate_oid,
    validate_oid_or_zero, validate_plain_arg, validate_ref_full,
};
pub use meta::{RepoKind, RepoMeta, SourceRef};
pub use origin::{SourceInput, canonical_origin_key, parse_source};
/// The crate's stable failure codes are constructed with [`xqua_os::Error`].
pub use xqua_os::{Error, Result};
