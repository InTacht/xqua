//! Session states, records, pending targets, and allocation.

use std::fmt;

use xqua_cas::hash::is_hex32;
use xqua_os::{Error, Result};
use xqua_record::RepoSubject;
use xqua_workspace::TrustedKey;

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
    let bytes = slug.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 40
        && matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        && bytes
            .iter()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'));
    if !valid {
        return Err(Error::usage(
            "session.bad_slug",
            "a slug matches [a-z0-9][a-z0-9-]{0,39}",
        ));
    }
    Ok(())
}
