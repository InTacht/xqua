//! Session states, records, pending targets, and allocation.

use std::fmt;

use xqua_cas::{TreeHash, hash::is_hex32};
use xqua_os::{Error, Result};
use xqua_record::RepoSubject;
use xqua_workspace::{QueueApprovals, TrustedKey};

/// A session id: exactly 32 lowercase hex characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(String);

impl SessionId {
    /// Validate and wrap a session id.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !is_hex32(&value) {
            return Err(Error::usage(
                "session.bad_id",
                "a session id is 32 lowercase hex characters",
            ));
        }
        Ok(Self(value))
    }

    /// The id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The namespace every session belongs to unless one is requested.
pub const DEFAULT_NAMESPACE: &str = "default";

/// A swarm label on a session: `[a-z0-9][a-z0-9-]{0,39}` (the slug grammar).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionNamespace(String);

impl SessionNamespace {
    /// Validate and wrap a namespace.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !is_slug(&value) {
            return Err(Error::usage(
                "session.bad_namespace",
                "a namespace matches [a-z0-9][a-z0-9-]{0,39}",
            ));
        }
        Ok(Self(value))
    }

    /// The `default` namespace.
    pub fn default_ns() -> Self {
        Self(DEFAULT_NAMESPACE.to_string())
    }

    /// True for the `default` namespace.
    pub fn is_default(&self) -> bool {
        self.0 == DEFAULT_NAMESPACE
    }

    /// The namespace string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionNamespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The total session state set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// The record and worktrees exist but the session is not open.
    Created,
    /// The worktrees were verified and the session may run.
    Active,
    /// Every required gate has bound evidence and an approval.
    Gated,
    /// The session commit reached every landing branch.
    Landed,
    /// The session was cleaned up without landing.
    Abandoned,
    /// A transition stopped part way and left a pending target.
    Interrupted,
}

impl SessionState {
    /// The stable lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            SessionState::Created => "created",
            SessionState::Active => "active",
            SessionState::Gated => "gated",
            SessionState::Landed => "landed",
            SessionState::Abandoned => "abandoned",
            SessionState::Interrupted => "interrupted",
        }
    }

    /// Parse a stored spelling.
    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "created" => Ok(SessionState::Created),
            "active" => Ok(SessionState::Active),
            "gated" => Ok(SessionState::Gated),
            "landed" => Ok(SessionState::Landed),
            "abandoned" => Ok(SessionState::Abandoned),
            "interrupted" => Ok(SessionState::Interrupted),
            other => Err(Error::invariant(
                "session.record_corrupt",
                format!("unknown session state {other}"),
            )),
        }
    }

    /// True for states that are never resurrected.
    pub fn is_terminal(self) -> bool {
        matches!(self, SessionState::Landed | SessionState::Abandoned)
    }
}

/// What a session is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    /// Work with per-repo worktrees and branches.
    Work,
    /// A boundary that exists only to approve gates.
    Review,
}

impl SessionKind {
    /// The stable lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            SessionKind::Work => "work",
            SessionKind::Review => "review",
        }
    }

    /// Parse a stored spelling.
    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "work" => Ok(SessionKind::Work),
            "review" => Ok(SessionKind::Review),
            other => Err(Error::invariant(
                "session.record_corrupt",
                format!("unknown session kind {other}"),
            )),
        }
    }
}

/// One idempotent effect a transition performs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Ensure the record exists.
    Record,
    /// Ensure the allocation exists.
    Alloc,
    /// Ensure the worktrees and branches exist.
    Worktrees,
    /// Verify every worktree.
    VerifyWorktrees,
    /// Re-run the approval check.
    CheckApprovals,
    /// Fast-forward every landing branch.
    FastForward,
    /// Reconcile every landing branch against an already-merged upstream tip.
    Reconcile,
    /// Remove worktrees, branches, checkout records, and roots.
    Cleanup,
}

impl Effect {
    /// The stable lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Effect::Record => "record",
            Effect::Alloc => "alloc",
            Effect::Worktrees => "worktrees",
            Effect::VerifyWorktrees => "verify-worktrees",
            Effect::CheckApprovals => "check-approvals",
            Effect::FastForward => "fast-forward",
            Effect::Reconcile => "reconcile",
            Effect::Cleanup => "cleanup",
        }
    }

    /// Parse a stored spelling.
    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "record" => Ok(Effect::Record),
            "alloc" => Ok(Effect::Alloc),
            "worktrees" => Ok(Effect::Worktrees),
            "verify-worktrees" => Ok(Effect::VerifyWorktrees),
            "check-approvals" => Ok(Effect::CheckApprovals),
            "fast-forward" => Ok(Effect::FastForward),
            "reconcile" => Ok(Effect::Reconcile),
            "cleanup" => Ok(Effect::Cleanup),
            other => Err(Error::invariant(
                "session.record_corrupt",
                format!("unknown session effect {other}"),
            )),
        }
    }
}

/// Cryptographic proof mode used to verify a reconciled repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileMode {
    /// Exact commit OID lineage: `session_commit` is an ancestor of `target_commit`.
    Ancestry,
    /// Exact root tree OID match on the first-parent range `base_commit..target_commit`.
    RebasedTree,
}

impl ReconcileMode {
    /// Stable lowercase spelling for JSON and evidence bodies.
    pub fn as_str(self) -> &'static str {
        match self {
            ReconcileMode::Ancestry => "ancestry",
            ReconcileMode::RebasedTree => "rebased-tree",
        }
    }

    /// True only when commit OID ancestry was proven.
    pub fn commit_ancestry(self) -> bool {
        matches!(self, ReconcileMode::Ancestry)
    }
}

/// Verified reconciliation proof for one session repository.
///
/// Constructed solely after git object verification inside `xqua-session`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoReconcile {
    repo_id: String,
    pin: String,
    mode: ReconcileMode,
    session_commit: String,
    session_tree: String,
    matched_commit: String,
    target_commit: String,
}

impl RepoReconcile {
    pub(crate) fn new(
        repo_id: String,
        pin: String,
        mode: ReconcileMode,
        session_commit: String,
        session_tree: String,
        matched_commit: String,
        target_commit: String,
    ) -> Self {
        Self {
            repo_id,
            pin,
            mode,
            session_commit,
            session_tree,
            matched_commit,
            target_commit,
        }
    }

    /// Repository id.
    pub fn repo_id(&self) -> &str {
        &self.repo_id
    }

    /// Branch pin that was reconciled.
    pub fn pin(&self) -> &str {
        &self.pin
    }

    /// Verification mode (`Ancestry` or `RebasedTree`).
    pub fn mode(&self) -> ReconcileMode {
        self.mode
    }

    /// True only when commit OID ancestry was proven.
    pub fn commit_ancestry(&self) -> bool {
        self.mode.commit_ancestry()
    }

    /// Gated session HEAD commit OID.
    pub fn session_commit(&self) -> &str {
        &self.session_commit
    }

    /// Gated session HEAD root tree OID.
    pub fn session_tree(&self) -> &str {
        &self.session_tree
    }

    /// Commit OID on the target pin that matched (`session_commit` for
    /// `Ancestry`, or the rebased commit with identical root tree for
    /// `RebasedTree`).
    pub fn matched_commit(&self) -> &str {
        &self.matched_commit
    }

    /// Target commit OID of the reconciled pin.
    pub fn target_commit(&self) -> &str {
        &self.target_commit
    }
}

/// The intended target and effects of a transition in progress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// The state the transition is moving to.
    pub target: SessionState,
    /// The effects to re-run on recovery.
    pub effects: Vec<Effect>,
    /// Wall time in Unix milliseconds, as a decimal string.
    pub started_at: String,
}

/// One session repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoRecord {
    /// Target repository id.
    pub repo_id: String,
    /// Checkout record id for the worktree.
    pub checkout_id: String,
    /// The requested base: a branch pin or `commit:<hex>`.
    pub base_ref: String,
    /// The resolved base commit.
    pub base_commit: String,
    /// The current HEAD commit.
    pub commit: String,
    /// `session/<id>/<slug>`.
    pub branch: String,
    /// Absolute worktree path.
    pub worktree: String,
    /// The current HEAD tree.
    pub tree: String,
    /// Repo-relative paths in `base_commit..commit` that matched `high_risk`.
    /// Empty until `session gate` classifies the diff.
    pub high_risk_paths: Vec<String>,
    /// The subject approvals were collected over before the queue first
    /// rebased this repo. When set, landing requires `base_commit` to have
    /// landed already (`land.base_not_landed`).
    pub approval_origin: Option<ApprovalOrigin>,
}

/// A pre-rebase subject (`origin_base`, `origin_commit`, `origin_tree` in the
/// repo table: all three or none).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalOrigin {
    /// The base commit at the origin.
    pub base_commit: String,
    /// The origin HEAD commit.
    pub commit: String,
    /// The origin HEAD tree.
    pub tree: String,
}

/// Lineage recorded on a forked session (`[forked_from]` in `session.toml`, omitted when `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkOrigin {
    /// Parent session id.
    pub session_id: String,
    /// Snapshot id when forked from a snapshot.
    pub snapshot_id: Option<String>,
}

/// One session record, persisted as `session.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    /// Record schema version, always 1.
    pub schema: u32,
    /// Thirty-two lowercase hex characters.
    pub id: String,
    /// Validated slug.
    pub slug: String,
    /// Work or review.
    pub kind: SessionKind,
    /// Current state.
    pub state: SessionState,
    /// Wall time in Unix milliseconds, as a decimal string.
    pub created_at: String,
    /// Wall time in Unix milliseconds, as a decimal string.
    pub updated_at: String,
    /// Workspace name, empty for review sessions.
    pub workspace: String,
    /// Gates that must be satisfied before landing.
    pub required_gates: Vec<String>,
    /// `protected` globs copied from the workspace at creation. Empty for review.
    pub protected_globs: Vec<String>,
    /// `high_risk` globs copied from the workspace at creation. Empty for review.
    pub high_risk_globs: Vec<String>,
    /// Read-only `[laws].paths` globs frozen from the workspace at creation. Empty for review.
    pub law_globs: Vec<String>,
    /// True when required gate approvals must carry trusted Ed25519 signatures.
    pub signing_required: bool,
    /// Trusted public keys frozen from `[gates.signing]` at creation. Empty for review.
    pub trusted_keys: Vec<TrustedKey>,
    /// One entry per repository.
    pub repos: Vec<RepoRecord>,
    /// Repositories whose landing ref already moved.
    pub landed_repos: Vec<String>,
    /// Exact commits a review session reviewed. Empty for work sessions.
    pub reviewed: Vec<RepoSubject>,
    /// Parent lineage when created via `fork`.
    pub forked_from: Option<ForkOrigin>,
    /// Swarm label; omitted from `session.toml` when default.
    pub namespace: SessionNamespace,
    /// Optional human-readable label; omitted from `session.toml` when `None`.
    pub label: Option<String>,
    /// Queue approval carry policy frozen at creation; omitted when `Fresh`.
    pub queue_approvals: QueueApprovals,
}

impl SessionRecord {
    /// The subject naming every repository at its current commit.
    pub fn subject_repos(&self) -> Vec<xqua_record::RepoSubject> {
        self.repos
            .iter()
            .map(|repo| xqua_record::RepoSubject {
                repo_id: repo.repo_id.clone(),
                commit: repo.commit.clone(),
                tree: repo.tree.clone(),
            })
            .collect()
    }

    /// High-risk paths for events and errors. Multi-repo sessions prefix `repo_id:`.
    pub fn listed_high_risk_paths(&self) -> Vec<String> {
        let multi = self.repos.len() > 1;
        let mut paths = Vec::new();
        for repo in &self.repos {
            for path in &repo.high_risk_paths {
                if multi {
                    paths.push(format!("{}:{path}", repo.repo_id));
                } else {
                    paths.push(path.clone());
                }
            }
        }
        paths.sort();
        paths.dedup();
        paths
    }

    /// True when landing must collect two distinct review approvals.
    pub fn extra_approval_required(&self) -> bool {
        self.repos
            .iter()
            .any(|repo| !repo.high_risk_paths.is_empty())
    }
}

/// The reserved allocation for one session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alloc {
    /// Wall time in Unix milliseconds, as a decimal string.
    pub created_at: String,
    /// Planned worktrees.
    pub worktrees: Vec<AllocEntry>,
}

/// One planned worktree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocEntry {
    /// Target repository id.
    pub repo_id: String,
    /// Checkout record id.
    pub checkout_id: String,
    /// Absolute worktree path.
    pub path: String,
    /// Branch name.
    pub branch: String,
    /// Requested base reference.
    pub base_ref: String,
    /// Resolved base commit.
    pub base_commit: String,
    /// Optional start commit used when forking from a snapshot or dirty session.
    pub start_commit: Option<String>,
    /// Optional CAS overlay tree hash to apply after worktree checkout.
    pub overlay_tree: Option<String>,
    /// Repo-relative paths to delete after worktree checkout.
    pub deleted: Vec<String>,
}

/// An evidence record id (64 lowercase hex characters).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceId(String);

impl EvidenceId {
    /// Validate and wrap an evidence id.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.len() != 64
            || !value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::usage(
                "session.bad_evidence_id",
                "an evidence id is 64 lowercase hex characters",
            ));
        }
        Ok(Self(value))
    }

    /// The id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The effects a fresh transition to `target` performs.
pub fn effects_for(target: SessionState) -> Vec<Effect> {
    match target {
        SessionState::Created => vec![Effect::Record, Effect::Alloc, Effect::Worktrees],
        SessionState::Active => vec![Effect::VerifyWorktrees],
        SessionState::Gated => vec![Effect::CheckApprovals],
        SessionState::Landed => vec![Effect::FastForward, Effect::Cleanup],
        SessionState::Abandoned => vec![Effect::Cleanup],
        SessionState::Interrupted => Vec::new(),
    }
}

/// Validate a slug: `[a-z0-9][a-z0-9-]{0,39}`.
pub fn validate_slug(slug: &str) -> Result<()> {
    if !is_slug(slug) {
        return Err(Error::usage(
            "session.bad_slug",
            "a slug matches [a-z0-9][a-z0-9-]{0,39}",
        ));
    }
    Ok(())
}

fn is_slug(text: &str) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 40
        && matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        && bytes
            .iter()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// Maximum byte length for a snapshot identifier.
pub const MAX_SNAPSHOT_ID_LEN: usize = 64;
/// Maximum UTF-8 byte length for a snapshot label.
pub const MAX_SNAPSHOT_LABEL_LEN: usize = 256;

/// Validated snapshot identifier: `^[a-z0-9][a-z0-9_-]{0,63}$`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SnapshotId(String);

impl SnapshotId {
    /// Validate and wrap a snapshot identifier.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        let bytes = value.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.len() <= MAX_SNAPSHOT_ID_LEN
            && matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
            && bytes
                .iter()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
        if !valid {
            return Err(Error::usage(
                "session.bad_snapshot_id",
                "a snapshot id matches [a-z0-9][a-z0-9_-]{0,63}",
            ));
        }
        Ok(Self(value))
    }

    /// Generate a deterministic-format snapshot identifier (`s-<wall_ms>-<hex8>`).
    pub fn generate(clock_wall_ms: u64) -> Result<Self> {
        let hex =
            xqua_os::random_16_hex().map_err(|error| Error::from_io("session.snap_id", error))?;
        Self::parse(format!("s-{clock_wall_ms}-{}", &hex[..8]))
    }

    /// The snapshot id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SnapshotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Maximum UTF-8 byte length for a session label.
pub const MAX_SESSION_LABEL_LEN: usize = 256;

/// Validate an optional session label (1..=256 UTF-8 bytes, no NUL or ASCII control chars).
pub fn validate_session_label(label: &str) -> Result<()> {
    if label.is_empty()
        || label.len() > MAX_SESSION_LABEL_LEN
        || label.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(Error::usage(
            "session.bad_label",
            "a session label must be 1..=256 bytes without control characters",
        ));
    }
    Ok(())
}

/// Validate an optional snapshot label (<= 256 UTF-8 bytes, no NUL or ASCII control chars).
pub fn validate_snapshot_label(label: &str) -> Result<()> {
    if label.len() > MAX_SNAPSHOT_LABEL_LEN || label.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::usage(
            "session.bad_snapshot_label",
            "a snapshot label must be <= 256 bytes without control characters",
        ));
    }
    Ok(())
}

/// Per-repository state captured in a session snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoSnapshot {
    /// Repository id.
    pub repo_id: String,
    /// Worktree HEAD commit OID at capture time.
    pub head_commit: String,
    /// Worktree HEAD root tree OID at capture time.
    pub head_tree: String,
    /// Optional CAS overlay tree hash covering dirty/untracked files and symlinks.
    pub overlay_tree: Option<TreeHash>,
    /// Tracked paths removed from the working tree relative to `head_commit`.
    pub deleted: Vec<String>,
    /// Count of dirty entries (`overlay_entries.len() + deleted.len()`).
    pub dirty_files: usize,
    /// Total regular-file bytes in the overlay.
    pub overlay_bytes: u64,
}

/// Immutable snapshot of a work session across all member repositories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionSnapshot {
    /// Snapshot schema version, always 1.
    pub schema: u32,
    /// Snapshot id.
    pub id: String,
    /// Owning session id.
    pub session_id: String,
    /// Optional human label.
    pub label: Option<String>,
    /// Wall time in Unix milliseconds, as a decimal string.
    pub created_at: String,
    /// Per-repository snapshot records sorted by `repo_id`.
    pub repos: Vec<RepoSnapshot>,
}

/// Request parameters for `Sessions::fork`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkRequest {
    /// Slug for the forked session (`[a-z0-9][a-z0-9-]{0,39}`).
    pub slug: String,
    /// Optional parent snapshot id; `None` forks the live dirty worktrees.
    pub from_snapshot: Option<String>,
    /// When true, transition the forked child from `Created` to `Active`.
    pub open: bool,
}

/// Read-only aggregate telemetry for a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionStats {
    /// Session metadata summary.
    pub session: SessionStatsSummary,
    /// Snapshot storage summary.
    pub snapshots: SnapshotStats,
    /// Engine build and cache summary.
    pub builds: BuildStats,
    /// Test run summary.
    pub tests: TestStats,
    /// Evidence chain summary.
    pub evidence: EvidenceStats,
    /// Event log summary.
    pub events: EventStats,
}

/// Session summary fields in `SessionStats`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionStatsSummary {
    /// Session id.
    pub id: String,
    /// Slug.
    pub slug: String,
    /// Work or review.
    pub kind: SessionKind,
    /// Current state.
    pub state: SessionState,
    /// Workspace name.
    pub workspace: String,
    /// Repository count.
    pub repos: usize,
    /// Creation timestamp (ms decimal string).
    pub created_at: String,
    /// Last update timestamp (ms decimal string).
    pub updated_at: String,
    /// Parent origin when forked.
    pub forked_from: Option<ForkOrigin>,
}

/// Snapshot metrics in `SessionStats`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotStats {
    /// Number of snapshots recorded for the session.
    pub count: u64,
    /// Count of distinct overlay blobs referenced across snapshots.
    pub unique_overlay_blobs: u64,
    /// Deduplicated overlay byte count across snapshots.
    pub overlay_bytes: u64,
}

/// Build metrics in `SessionStats`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildStats {
    /// Total build receipts for this session.
    pub total_runs: u64,
    /// Runs with exit 0.
    pub succeeded: u64,
    /// Runs with non-zero exit.
    pub failed: u64,
    /// Total compilation/run units across receipts.
    pub units_total: u64,
    /// Units executed.
    pub units_executed: u64,
    /// Local cache hits.
    pub units_fresh: u64,
    /// Shared cache hits.
    pub units_shared_hits: u64,
    /// Racy units.
    pub units_racy: u64,
    /// Cache hit rate in integer parts per million (`0..=1_000_000`).
    pub cache_hit_rate_ppm: u32,
    /// Sum of run durations in milliseconds.
    pub total_duration_ms: u64,
    /// Units with verified ReadPatch traces.
    pub read_patch_verified: u64,
    /// Units with untraced ReadPatch status.
    pub read_patch_untraced: u64,
    /// Units with truncated ReadPatch traces.
    pub read_patch_truncated: u64,
}

/// Test execution metrics in `SessionStats`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TestStats {
    /// Executed test runs (excluding `--no-run` and compile-only failures).
    pub runs: u64,
    /// Total test suites across runs.
    pub suites: u64,
    /// Passed tests.
    pub passed: u64,
    /// Failed tests.
    pub failed: u64,
    /// Ignored tests.
    pub ignored: u64,
    /// Passed doctests.
    pub doctests_passed: u64,
    /// Failed doctests.
    pub doctests_failed: u64,
    /// Test suites executed live.
    pub suites_executed: u64,
    /// Test suites replayed from verified cache records.
    pub suites_replayed_verified: u64,
    /// Test suites pruned by filter or affected selection.
    pub suites_pruned: u64,
    /// Quarantined test suites executed uncached.
    pub suites_quarantined: u64,
    /// Test cache hit rate in integer parts per million (`0..=1_000_000`).
    pub test_cache_hit_rate_ppm: u32,
}

/// Evidence metrics in `SessionStats`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceStats {
    /// Total evidence records referencing this session as actor or subject.
    pub total: u64,
    /// Action evidence authored by this session.
    pub actions: u64,
    /// Gate evidence authored by this session.
    pub gates: u64,
    /// Approvals targeting this work session or authored by this review session.
    pub approvals: u64,
    /// Subset of counted approvals carrying a structured signature object.
    pub signed_approvals: u64,
}

/// Event metrics in `SessionStats`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventStats {
    /// Total durable events referencing this session as actor or subject.
    pub total: u64,
}
