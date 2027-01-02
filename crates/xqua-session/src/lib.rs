#![forbid(unsafe_code)]
//! Sessions: one unit of work with per-repo worktrees and branches.
//!
//! A session record carries a total state machine; every transition writes its
//! pending target first and rewrites the record last, so a crash resumes from
//! an idempotent effect list. Landing is fast-forward only and binds each
//! required gate to chain-present evidence authored by the session plus an
//! approval by a different session. Terminal states are never resurrected.

mod gate;
mod lease;
mod model;
mod queue;
mod record;
mod session;
mod snapshot;
mod stats;

pub use gate::{GateEvidenceBody, repo_subject};
pub use lease::{
    LEASE_SCHEMA, LeaseClaim, LeaseClaimOutcome, LeaseEntry, LeaseFilter, LeasePath,
    LeaseReleaseOutcome, LeaseView, MAX_LEASE_PATH_BYTES, MAX_LEASES_PER_REPO,
    MAX_LEASES_PER_SESSION_REPO, MAX_PATHS_PER_CLAIM,
};
pub use model::{
    Alloc, AllocEntry, ApprovalOrigin, BuildStats, DEFAULT_NAMESPACE, Effect, EventStats,
    EvidenceId, EvidenceStats, ForkOrigin, ForkRequest, Pending, ReconcileMode, RepoReconcile,
    RepoRecord, RepoSnapshot, SessionId, SessionKind, SessionNamespace, SessionRecord,
    SessionSnapshot, SessionState, SessionStats, SessionStatsSummary, SnapshotId, SnapshotStats,
    TestStats, effects_for, validate_session_label, validate_slug,
};
pub use queue::{
    GateFailure, HelpLand, MAX_EJECT_REASON_BYTES, MAX_INTENT_BYTES, MAX_QUEUE_GROUP_REPOS,
    MAX_QUEUE_PER_REPO, MAX_SPECULATIVE_DEPTH, QueueDrive, QueueEntry, QueueFilter, QueueGroup,
    QueuePhase, QueueStep, QueueView,
};
pub use record::SessionFiles;
pub use session::{NewSession, Recovery, RepoStatus, SessionStatus, SessionSummary, Sessions};
/// The crate's stable failure codes are constructed with [`xqua_os::Error`].
pub use xqua_os::{Error, Result};
pub use xqua_workspace::QueueApprovals;
