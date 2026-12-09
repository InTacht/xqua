#![forbid(unsafe_code)]
//! Sessions: one unit of work with per-repo worktrees and branches.
//!
//! A session record carries a total state machine; every transition writes its
//! pending target first and rewrites the record last, so a crash resumes from
//! an idempotent effect list. Landing is fast-forward only and binds each
//! required gate to chain-present evidence authored by the session plus an
//! approval by a different session. Terminal states are never resurrected.

mod gate;
mod model;
mod record;
mod session;

pub use gate::{GateEvidenceBody, repo_subject};
pub use model::{
    Alloc, AllocEntry, Effect, EvidenceId, Pending, ReconcileMode, RepoReconcile, RepoRecord,
    SessionId, SessionKind, SessionRecord, SessionState, effects_for, validate_slug,
};
pub use record::SessionFiles;
pub use session::{NewSession, Recovery, RepoStatus, SessionStatus, SessionSummary, Sessions};
/// The crate's stable failure codes are constructed with [`xqua_os::Error`].
pub use xqua_os::{Error, Result};
