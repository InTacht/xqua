//! Session transitions, gate binding, landing, abandonment, and recovery.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use serde_json::{Value, json};
use xqua_cas::{Cas, RootId, TreeHash, hash::checkout_id};
use xqua_git::{CheckoutId, Git, GitStore, MAX_RECONCILE_SCAN, RepoId, RepoMeta};
use xqua_home::Home;
use xqua_os::{Error, Host, LockMode, Result, lock_with};
use xqua_record::{
    Actor, CarriedGate, CommandSpec, EventLog, EvidenceBody, EvidenceLog, GateExpectation,
    RepoSubject, Subject, TrustedPublicKey, VerifiedApprovals,
};
use xqua_workspace::{
    CheckoutKind, CheckoutRecord, Member, QueueApprovals, ScopePolicy, TrustedKey, Workspace,
    Workspaces, classify_paths,
};

use crate::{
    gate::legacy_gate,
    model::{
        Alloc, AllocEntry, Effect, ForkOrigin, ForkRequest, Pending, ReconcileMode, RepoReconcile,
        RepoRecord, RepoSnapshot, SessionId, SessionKind, SessionNamespace, SessionRecord,
        SessionSnapshot, SessionState, SessionStats, SnapshotId, effects_for,
        validate_session_label, validate_slug, validate_snapshot_label,
    },
    record::{CreationRequest, SessionFiles},
    snapshot::{
        MAX_SNAPSHOTS_PER_SESSION, OverlayEntry, apply_repo_overlay, capture_repo_overlay,
        check_ignored_conflicts, parse_overlay_manifest, verify_repo_snapshot_preflight,
    },
    stats::compute_stats,
};

/// `(repo_id, repo-relative paths changed in base_commit..commit)` per repo.
pub(crate) type RepoDiffs = Vec<(String, Vec<String>)>;

/// A request to create a session.
#[derive(Clone, Debug)]
pub struct NewSession {
    /// Workspace name; required for work and absent for review.
    pub workspace: Option<String>,
    /// Slug, `[a-z0-9][a-z0-9-]{0,39}`.
    pub slug: String,
    /// Member labels to include; empty means every member.
    pub repos: Vec<String>,
    /// Work or review.
    pub kind: SessionKind,
    /// Uniform base branch or `commit:<hex>`; absent uses the workspace pin.
    pub base: Option<String>,
    /// Per-repo base overrides (`<repo_label> -> <ref>`).
    pub repo_bases: BTreeMap<String, String>,
    /// Swarm label for the new session.
    pub namespace: SessionNamespace,
    /// Optional human-readable label.
    pub label: Option<String>,
}

impl NewSession {
    /// A work session request with defaults.
    pub fn work(slug: impl Into<String>) -> Self {
        Self {
            workspace: None,
            slug: slug.into(),
            repos: Vec::new(),
            kind: SessionKind::Work,
            base: None,
            repo_bases: BTreeMap::new(),
            namespace: SessionNamespace::default_ns(),
            label: None,
        }
    }

    /// A review session request.
    pub fn review(slug: impl Into<String>) -> Self {
        Self {
            workspace: None,
            slug: slug.into(),
            repos: Vec::new(),
            kind: SessionKind::Review,
            base: None,
            repo_bases: BTreeMap::new(),
            namespace: SessionNamespace::default_ns(),
            label: None,
        }
    }
}

/// The outcome of `recover`.
#[derive(Clone, Debug)]
// SessionRecord crossed the clippy size threshold once scope globs and
// per-repo high_risk paths were added. Boxing would change the public match
// shape. ceiling: keep Recovery unboxed, revisit: if SessionRecord grows again.
#[allow(clippy::large_enum_variant)]
pub enum Recovery {
    /// The session is at a settled state.
    Completed(SessionRecord),
    /// A directory with a pending target and no record was removed.
    RemovedPendingNew {
        /// The removed session id.
        id: String,
    },
}

/// One session summary for `session ls`.
#[derive(Clone, Debug)]
pub struct SessionSummary {
    /// Session id.
    pub id: String,
    /// Slug.
    pub slug: String,
    /// Work or review.
    pub kind: SessionKind,
    /// Display state, including `pending-new` and `alloc-orphan`.
    pub state: String,
    /// Pending target, when a transition is in progress.
    pub pending: Option<String>,
    /// Workspace name.
    pub workspace: String,
    /// Repository count.
    pub repos: usize,
    /// Swarm label; default for orphans without a record.
    pub namespace: SessionNamespace,
    /// Optional human-readable label.
    pub label: Option<String>,
}

/// One repository's live state for `session status`.
#[derive(Clone, Debug)]
pub struct RepoStatus {
    /// Repository id.
    pub repo_id: String,
    /// Worktree path.
    pub worktree: String,
    /// True when the worktree is clean.
    pub clean: bool,
}

/// The live state of one session.
#[derive(Clone, Debug)]
pub struct SessionStatus {
    /// The stored record.
    pub record: SessionRecord,
    /// The pending target, when a transition is in progress.
    pub pending: Option<Pending>,
    /// Per-repository dirtiness.
    pub repos: Vec<RepoStatus>,
    /// True when a terminal cleanup is still outstanding.
    pub cleanup_pending: bool,
}

/// Session operations bound to one home.
pub struct Sessions<'a> {
    pub(crate) home: &'a Home,
    pub(crate) host: &'a Host<'a>,
    pub(crate) files: SessionFiles<'a>,
}

impl<'a> Sessions<'a> {
    /// Bind the service to a home and its seams.
    pub fn new(home: &'a Home, host: &'a Host<'a>) -> Self {
        Self {
            home,
            host,
            files: SessionFiles::new(home, host),
        }
    }

    /// Create a session. Crash steps are `session.new.1` to `session.new.4`.
    pub fn create(&self, request: &NewSession) -> Result<SessionRecord> {
        validate_slug(&request.slug)?;
        if let Some(label) = &request.label {
            validate_session_label(label)?;
        }
        match request.kind {
            SessionKind::Review => {
                if request.workspace.is_none() && !request.repos.is_empty() {
                    return Err(Error::usage(
                        "session.review_subject",
                        "a review session needs --workspace to select a subject",
                    ));
                }
                if let Some(workspace) = request.workspace.as_deref() {
                    self.workspaces().load(workspace)?;
                }
            }
            SessionKind::Work => {
                let workspace = request.workspace.as_deref().unwrap_or("");
                if workspace.is_empty() {
                    return Err(Error::usage(
                        "session.workspace_required",
                        "a work session needs --workspace",
                    ));
                }
                self.workspaces().load(workspace)?;
            }
        }
        let id = SessionId::parse(
            xqua_os::random_16_hex().map_err(|error| Error::from_io("session.id", error))?,
        )?;
        self.files.ensure_dir(&id)?;
        let actor = self.actor(id.as_str());
        let subject = Subject {
            session: id.as_str().to_string(),
            repos: Vec::new(),
        };
        let mut requested_data = json!({"slug": request.slug, "kind": request.kind.as_str()});
        if let Some(label) = &request.label {
            requested_data["label"] = json!(label);
        }
        self.events()
            .append(
                "session.new.requested",
                actor.clone(),
                subject.clone(),
                requested_data,
            )
            .map_err(|error| {
                Error::operational(
                    "event.append_failed",
                    format!(
                        "creation aborted, requested event failed: {}",
                        error.message
                    ),
                )
            })?;
        match self.create_inner(&id, request) {
            Ok(record) => {
                let mut completed_data = json!({"id": id.as_str()});
                if let Some(label) = &record.label {
                    completed_data["label"] = json!(label);
                }
                self.events()
                    .append("session.new.completed", actor, subject, completed_data)
                    .map_err(|error| {
                        Error::invariant(
                            "event.append_failed",
                            format!("session kept, event failed: {}", error.message),
                        )
                    })?;
                Ok(record)
            }
            Err(error) => {
                if !is_crash(&error) {
                    let _ = self.sweep_pending_new_orphans(&id);
                    let _ = self.files.trash_dir(&id);
                }
                let _ = self
                    .events()
                    .append("session.new.failed", actor, subject, json!({}));
                Err(error)
            }
        }
    }

    /// created -> active after verifying every worktree.
    pub fn open(&self, id: &str) -> Result<SessionRecord> {
        let id = SessionId::parse(id.to_string())?;
        let record = self.load_sid(&id)?;
        if record.state != SessionState::Created {
            return Err(invalid_transition(&record, "open"));
        }
        self.begin("session.open", &record)?;
        let result: Result<()> = (|| {
            self.prologue(&id, SessionState::Active)?;
            self.step("session.open.1")?;
            self.verify_worktrees(&record)?;
            self.step("session.open.2")?;
            self.epilogue(&id, SessionState::Active, "session.open")?;
            Ok(())
        })();
        self.finish("session.open", &id, &record, result)?;
        self.load_sid(&id)
    }

    /// active -> gated after checking every required gate.
    pub fn gate(&self, id: &str) -> Result<SessionRecord> {
        let id = SessionId::parse(id.to_string())?;
        let record = self.load_sid(&id)?;
        if !matches!(record.state, SessionState::Active | SessionState::Gated) {
            return Err(invalid_transition(&record, "gate"));
        }
        if record.kind != SessionKind::Work {
            return Err(Error::invariant(
                "session.invalid_transition",
                "a review session is approved, not gated",
            ));
        }
        self.begin("session.gate", &record)?;
        let result: Result<()> = (|| {
            self.prologue(&id, SessionState::Gated)?;
            self.step("session.gate.1")?;
            let workspace = self.workspaces().load(&record.workspace)?;
            let mut current = self.files.read(&id)?.ok_or_else(|| not_found(&id))?;
            self.refresh_heads(&mut current)?;
            if record.state == SessionState::Gated
                && current
                    .repos
                    .iter()
                    .zip(record.repos.iter())
                    .all(|(a, b)| a.commit == b.commit && a.tree == b.tree)
            {
                return Err(invalid_transition(&record, "gate"));
            }
            let changed = self.verify_scope_inner(&mut current, &workspace, false)?;
            self.verify_leases(&current, &changed, false)?;
            self.verify_gates(&current, &workspace, 1, true)?;
            {
                let _lock = self.files.lock(&id)?;
                let mut stored = self.files.read(&id)?.ok_or_else(|| not_found(&id))?;
                // Clear landed_repos for any repo whose commit or tree moved
                // since an earlier partial landing so the next `land` updates it.
                for repo in &current.repos {
                    if let Some(prev) = stored.repos.iter().find(|r| r.repo_id == repo.repo_id)
                        && (prev.commit != repo.commit || prev.tree != repo.tree)
                    {
                        stored.landed_repos.retain(|id| id != &repo.repo_id);
                    }
                }
                stored.repos = current.repos.clone();
                stored.updated_at = self.now();
                self.files.write(&stored)?;
            }
            self.step("session.gate.2")?;
            self.epilogue(&id, SessionState::Gated, "session.gate")?;
            Ok(())
        })();
        self.finish("session.gate", &id, &record, result)?;
        self.load_sid(&id)
    }

    /// gated -> landed after fast-forwarding every landing branch.
    ///
    /// Landing is bound to the commit and tree frozen into the record at gate
    /// time. A commit or tree change after gating returns the session to
    /// `active` with `land.stale_gate` and moves no ref.
    pub fn land(&self, id: &str) -> Result<SessionRecord> {
        self.land_inner(id, false)
    }

    /// `via_queue` skips the enqueued guard and refuses a missing registry.
    pub(crate) fn land_inner(&self, id: &str, via_queue: bool) -> Result<SessionRecord> {
        let id = SessionId::parse(id.to_string())?;
        let record = self.load_sid(&id)?;
        if record.state != SessionState::Gated {
            return Err(invalid_transition(&record, "land"));
        }
        let workspace = self.workspaces().load(&record.workspace)?;
        if let Err(error) = self.check_gated_heads(&record) {
            if is_change(&error) {
                self.detect_change(&id, &record, &error)?;
            }
            return Err(error);
        }
        let mut checked = record.clone();
        let (min_approvals, changed) = self.approval_floor(&mut checked, &workspace)?;
        if let Err(error) = self.verify_gates(&checked, &workspace, min_approvals, true) {
            if is_change(&error) {
                self.detect_change(&id, &record, &error)?;
            }
            return Err(error);
        }
        self.verify_leases(&checked, &changed, !via_queue)?;
        self.begin("session.land", &record)?;
        let result: Result<()> = (|| {
            self.prologue(&id, SessionState::Landed)?;
            self.step("session.land.1")?;
            let mut current = self.files.read(&id)?.ok_or_else(|| not_found(&id))?;
            self.check_gated_heads(&current)?;
            let (min_approvals, changed) = self.approval_floor(&mut current, &workspace)?;
            self.verify_gates(&current, &workspace, min_approvals, true)?;
            if !via_queue && self.enqueued_anywhere(&current) {
                let _lock = self.files.lock(&id)?;
                self.files.remove_pending(&id)?;
                return Err(crate::lease::enqueued_error(&id));
            }
            self.intend_landing(&current, &changed, via_queue)?;
            self.step("session.land.intent.1")?;
            self.land_repos(&id, current, &workspace)?;
            self.step("session.land.2")?;
            self.epilogue(&id, SessionState::Landed, "session.land")?;
            Ok(())
        })();
        match &result {
            Ok(()) => {
                self.finish_ok("session.land", &id)?;
                if self.files.has_cleanup_pending(&id) {
                    return Err(cleanup_pending_error());
                }
            }
            Err(error) => {
                let stored = self.files.read(&id)?.unwrap_or_else(|| record.clone());
                if !is_crash(error) {
                    if !stored.landed_repos.is_empty()
                        && stored.landed_repos.len() < stored.repos.len()
                    {
                        let _ = self.events().append(
                            "session.land_partial",
                            self.actor(stored.id.as_str()),
                            self.subject(&stored),
                            json!({"exit": error.exit, "landed": stored.landed_repos}),
                        );
                    }
                    if is_change(error) {
                        self.detect_change(&id, &stored, error)?;
                    } else if stored.state != SessionState::Landed {
                        let _lock = self.files.lock(&id)?;
                        self.files.remove_pending(&id)?;
                    }
                    self.finish_failed("session.land", &stored);
                }
                return Err(error.clone());
            }
        }
        self.load_sid(&id)
    }

    /// gated -> landed after cryptographically verifying that each repository's
    /// gated commit (via exact ancestry) or exact gated root tree (via first-parent
    /// scan on `base_commit..target`) already reached its branch pin upstream.
    pub fn reconcile(&self, id: &str, fetch: bool) -> Result<(SessionRecord, Vec<RepoReconcile>)> {
        let id = SessionId::parse(id.to_string())?;
        let record = self.load_sid(&id)?;
        if record.state != SessionState::Gated || record.kind != SessionKind::Work {
            return Err(invalid_transition(&record, "reconcile"));
        }
        let workspace = self.workspaces().load(&record.workspace)?;
        if fetch {
            let git = self.git();
            for repo in &record.repos {
                if record.landed_repos.contains(&repo.repo_id) {
                    continue;
                }
                let repo_id = RepoId::parse(repo.repo_id.clone())?;
                let meta = git.open_meta(&repo_id)?;
                git.fetch_primary_source(&meta)?;
            }
        }
        if let Err(error) = self.check_gated_heads_unlanded(&record) {
            if is_change(&error) {
                self.detect_change(&id, &record, &error)?;
            }
            return Err(error);
        }
        let mut checked = record.clone();
        let (min_approvals, _) = self.approval_floor(&mut checked, &workspace)?;
        if let Err(error) = self.verify_gates(&checked, &workspace, min_approvals, true) {
            if is_change(&error) {
                self.detect_change(&id, &record, &error)?;
            }
            return Err(error);
        }
        for repo in &checked.repos {
            if checked.landed_repos.contains(&repo.repo_id) {
                continue;
            }
            if let Err(error) = self.verify_reconciled_repo(&checked, repo, &workspace) {
                if is_change(&error) {
                    self.detect_change(&id, &record, &error)?;
                }
                return Err(error);
            }
        }
        self.begin("session.reconcile", &record)?;
        let result: Result<Vec<RepoReconcile>> = (|| {
            self.prologue_with(
                &id,
                SessionState::Landed,
                vec![Effect::Reconcile, Effect::Cleanup],
            )?;
            self.step("session.reconcile.1")?;
            let mut current = self.files.read(&id)?.ok_or_else(|| not_found(&id))?;
            self.check_gated_heads_unlanded(&current)?;
            let (min_approvals, _) = self.approval_floor(&mut current, &workspace)?;
            self.verify_gates(&current, &workspace, min_approvals, true)?;
            let (_updated, reconciled) = self.reconcile_repos(&id, current, &workspace)?;
            self.step("session.reconcile.2")?;
            self.epilogue(&id, SessionState::Landed, "session.reconcile")?;
            Ok(reconciled)
        })();
        match result {
            Ok(reconciled) => {
                self.finish_ok("session.reconcile", &id)?;
                if self.files.has_cleanup_pending(&id) {
                    return Err(cleanup_pending_error());
                }
                Ok((self.load_sid(&id)?, reconciled))
            }
            Err(error) => {
                let stored = self.files.read(&id)?.unwrap_or_else(|| record.clone());
                if !is_crash(&error) {
                    if !stored.landed_repos.is_empty()
                        && stored.landed_repos.len() < stored.repos.len()
                    {
                        let _ = self.events().append(
                            "session.reconcile_partial",
                            self.actor(stored.id.as_str()),
                            self.subject(&stored),
                            json!({"exit": error.exit, "landed": stored.landed_repos}),
                        );
                    }
                    if is_change(&error) {
                        self.detect_change(&id, &stored, &error)?;
                    } else if stored.state != SessionState::Landed {
                        let _lock = self.files.lock(&id)?;
                        self.files.remove_pending(&id)?;
                    }
                    self.finish_failed("session.reconcile", &stored);
                }
                Err(error)
            }
        }
    }

    /// Abandon a session, cleaning up without moving refs.
    pub fn abandon(&self, id: &str) -> Result<SessionRecord> {
        self.abandon_with(id, false)
    }

    /// Abandon a session, optionally preserving session branches with unlanded commits.
    pub fn abandon_with(&self, id: &str, keep_branch: bool) -> Result<SessionRecord> {
        let id = SessionId::parse(id.to_string())?;
        let record = self.load_sid(&id)?;
        if !matches!(
            record.state,
            SessionState::Created
                | SessionState::Active
                | SessionState::Gated
                | SessionState::Interrupted
        ) {
            return Err(invalid_transition(&record, "abandon"));
        }
        self.begin("session.abandon", &record)?;
        let mut current = record.clone();
        if matches!(record.state, SessionState::Active | SessionState::Gated) {
            let _ = self.refresh_heads(&mut current);
        }
        let result: Result<()> = (|| {
            self.prologue(&id, SessionState::Abandoned)?;
            self.step("session.abandon.1")?;
            let drive = if self.enqueued_anywhere(&current) {
                match self.queue_drive(id.as_str())? {
                    Some(drive) => Some(drive),
                    None => {
                        let _lock = self.files.lock(&id)?;
                        self.files.remove_pending(&id)?;
                        return Err(Error::operational(
                            "queue.busy",
                            format!("session {id} queue drive is held"),
                        ));
                    }
                }
            } else {
                None
            };
            self.seal("abandon", &current, 0, json!({"keep_branch": keep_branch}))?;
            self.cleanup_inner(&current, keep_branch)?;
            drop(drive);
            self.step("session.abandon.2")?;
            self.epilogue(&id, SessionState::Abandoned, "session.abandon")?;
            Ok(())
        })();
        match &result {
            Ok(()) => {
                self.finish_ok("session.abandon", &id)?;
                if self.files.has_cleanup_pending(&id) {
                    return Err(cleanup_pending_error());
                }
            }
            Err(error) => {
                let stored = self.files.read(&id)?.unwrap_or_else(|| record.clone());
                if !is_crash(error) {
                    if stored.state != SessionState::Abandoned {
                        let _lock = self.files.lock(&id)?;
                        self.files.remove_pending(&id)?;
                    }
                    self.finish_failed("session.abandon", &stored);
                }
                return Err(error.clone());
            }
        }
        let mut out = self.load_sid(&id)?;
        out.repos = current.repos;
        Ok(out)
    }

    /// Capture an immutable O(dirty) CAS snapshot of a work session.
    pub fn snapshot(
        &self,
        id: &str,
        snapshot_id: Option<&str>,
        label: Option<&str>,
    ) -> Result<SessionSnapshot> {
        let id = SessionId::parse(id.to_string())?;
        let snap_id = match snapshot_id {
            Some(value) => SnapshotId::parse(value.to_string())?,
            None => SnapshotId::generate(self.host.clock.wall_ms())?,
        };
        let label = match label {
            Some(text) => {
                validate_snapshot_label(text)?;
                Some(text.to_string())
            }
            None => None,
        };
        let record = self.load_sid(&id)?;
        if record.kind != SessionKind::Work
            || !matches!(
                record.state,
                SessionState::Created | SessionState::Active | SessionState::Gated
            )
        {
            return Err(invalid_transition(&record, "snapshot"));
        }
        if self.files.read_pending(&id)?.is_some() {
            return Err(Error::operational(
                "session.interrupted",
                format!(
                    "session {} has a pending transition; run session recover",
                    id.as_str()
                ),
            ));
        }
        if self.files.snapshot_count(&id)? >= MAX_SNAPSHOTS_PER_SESSION {
            return Err(Error::operational(
                "session.snapshot_limit",
                format!(
                    "session {} reached the {MAX_SNAPSHOTS_PER_SESSION} snapshot limit",
                    id.as_str()
                ),
            ));
        }
        if self.files.snapshot_exists(&id, &snap_id) {
            return Err(Error::usage(
                "session.snapshot_exists",
                format!(
                    "snapshot {} already exists for session {}",
                    snap_id.as_str(),
                    id.as_str()
                ),
            ));
        }
        let _inflight = self
            .files
            .try_lock_snapshot_inflight(&id, &snap_id)?
            .ok_or_else(|| {
                Error::usage(
                    "session.snapshot_exists",
                    format!(
                        "snapshot {} already exists for session {}",
                        snap_id.as_str(),
                        id.as_str()
                    ),
                )
            })?;
        if self.files.snapshot_exists(&id, &snap_id) {
            return Err(Error::usage(
                "session.snapshot_exists",
                format!(
                    "snapshot {} already exists for session {}",
                    snap_id.as_str(),
                    id.as_str()
                ),
            ));
        }

        self.events()
            .append(
                "session.snapshot.requested",
                self.actor(id.as_str()),
                self.subject(&record),
                json!({"snapshot_id": snap_id.as_str()}),
            )
            .map_err(|error| {
                Error::operational(
                    "event.append_failed",
                    format!(
                        "snapshot aborted, requested event failed: {}",
                        error.message
                    ),
                )
            })?;

        let cas = self.cas();
        let git = self.git();
        let mut pinned_refs: Vec<(RepoMeta, String)> = Vec::new();
        let mut cas_root: Option<RootId> = None;

        let outcome: Result<SessionSnapshot> = (|| {
            let mut repos = record.repos.clone();
            repos.sort_by(|a, b| a.repo_id.cmp(&b.repo_id));
            let mut repo_snaps = Vec::with_capacity(repos.len());
            let mut metas = Vec::with_capacity(repos.len());
            let mut tree_hashes = Vec::new();
            for repo in &repos {
                let repo_id = RepoId::parse(repo.repo_id.clone())?;
                let meta = git.open_meta(&repo_id)?;
                let snap = capture_repo_overlay(&cas, &git, self.host.fs, repo)?;
                if let Some(tree) = &snap.overlay_tree {
                    tree_hashes.push(tree.clone());
                }
                repo_snaps.push(snap);
                metas.push(meta);
            }
            self.step("session.snapshot.1")?;

            if !tree_hashes.is_empty() {
                let root =
                    RootId::parse(format!("session-snap-{}-{}", id.as_str(), snap_id.as_str()))?;
                cas.retain_trees(&root, &tree_hashes)?;
                cas_root = Some(root);
            }
            self.step("session.snapshot.2")?;

            let ref_name = format!("refs/xqua/snapshots/{}/{}", id.as_str(), snap_id.as_str());
            for (meta, repo_snap) in metas.iter().zip(&repo_snaps) {
                git.pin_ref(meta, &ref_name, &repo_snap.head_commit)?;
                pinned_refs.push((meta.clone(), ref_name.clone()));
            }
            self.step("session.snapshot.3")?;

            let snap = {
                let _lock = self.files.lock(&id)?;
                let stored = self.load_sid(&id)?;
                if stored.kind != SessionKind::Work
                    || !matches!(
                        stored.state,
                        SessionState::Created | SessionState::Active | SessionState::Gated
                    )
                {
                    return Err(invalid_transition(&stored, "snapshot"));
                }
                if self.files.read_pending(&id)?.is_some() {
                    return Err(Error::operational(
                        "session.interrupted",
                        format!(
                            "session {} has a pending transition; run session recover",
                            id.as_str()
                        ),
                    ));
                }
                if self.files.snapshot_exists(&id, &snap_id) {
                    return Err(Error::usage(
                        "session.snapshot_exists",
                        format!(
                            "snapshot {} already exists for session {}",
                            snap_id.as_str(),
                            id.as_str()
                        ),
                    ));
                }
                let snap = SessionSnapshot {
                    schema: 1,
                    id: snap_id.as_str().to_string(),
                    session_id: id.as_str().to_string(),
                    label: label.clone(),
                    created_at: self.now(),
                    repos: repo_snaps,
                };
                self.files.write_snapshot(&id, &snap)?;
                snap
            };
            Ok(snap)
        })();

        match outcome {
            Ok(snap) => {
                self.events()
                    .append(
                        "session.snapshot.completed",
                        self.actor(id.as_str()),
                        self.subject(&record),
                        json!({"snapshot_id": snap.id}),
                    )
                    .map_err(|error| {
                        Error::invariant(
                            "event.append_failed",
                            format!("snapshot kept, event failed: {}", error.message),
                        )
                    })?;
                Ok(snap)
            }
            Err(error) => {
                if !is_crash(&error)
                    && error.code != "session.snapshot_exists"
                    && !self.files.snapshot_exists(&id, &snap_id)
                {
                    for (meta, ref_name) in &pinned_refs {
                        let _ = git.delete_ref(meta, ref_name);
                    }
                    if let Some(root) = &cas_root {
                        let _ = cas.release(root);
                    }
                    let _ = self.events().append(
                        "session.snapshot.failed",
                        self.actor(id.as_str()),
                        self.subject(&record),
                        json!({"snapshot_id": snap_id.as_str(), "error": error.code}),
                    );
                }
                Err(error)
            }
        }
    }

    /// List all snapshots recorded for a session, sorted chronologically ascending.
    pub fn snapshots(&self, id: &str) -> Result<Vec<SessionSnapshot>> {
        let id = SessionId::parse(id.to_string())?;
        let _ = self.load_sid(&id)?;
        self.files.list_snapshots(&id)
    }

    /// Delete one snapshot for a session, freeing a slot below `MAX_SNAPSHOTS_PER_SESSION`.
    pub fn remove_snapshot(&self, id: &str, snapshot_id: &str) -> Result<()> {
        let id = SessionId::parse(id.to_string())?;
        let snap_id = SnapshotId::parse(snapshot_id.to_string())?;
        let record = self.load_sid(&id)?;
        if record.kind != SessionKind::Work
            || !matches!(
                record.state,
                SessionState::Created | SessionState::Active | SessionState::Gated
            )
        {
            return Err(invalid_transition(&record, "snapshot"));
        }
        if self.files.read_pending(&id)?.is_some() {
            return Err(Error::operational(
                "session.interrupted",
                format!(
                    "session {} has a pending transition; run session recover",
                    id.as_str()
                ),
            ));
        }
        let _lock = self.files.lock(&id)?;
        self.files.delete_snapshot(&id, &snap_id)?;
        let _ = self.events().append(
            "session.snapshot.removed",
            self.actor(id.as_str()),
            self.subject(&record),
            json!({"snapshot_id": snap_id.as_str()}),
        );
        Ok(())
    }

    /// Prune oldest snapshots for a session, keeping at most `keep` most recent ones.
    pub fn prune_snapshots(&self, id: &str, keep: usize) -> Result<Vec<String>> {
        let id = SessionId::parse(id.to_string())?;
        let record = self.load_sid(&id)?;
        if record.kind != SessionKind::Work
            || !matches!(
                record.state,
                SessionState::Created | SessionState::Active | SessionState::Gated
            )
        {
            return Err(invalid_transition(&record, "snapshot"));
        }
        if self.files.read_pending(&id)?.is_some() {
            return Err(Error::operational(
                "session.interrupted",
                format!(
                    "session {} has a pending transition; run session recover",
                    id.as_str()
                ),
            ));
        }
        let _lock = self.files.lock(&id)?;
        let snaps = self.files.list_snapshots(&id)?;
        let remove_count = snaps.len().saturating_sub(keep);
        let mut removed = Vec::with_capacity(remove_count);
        for snap in snaps.into_iter().take(remove_count) {
            let snap_id = SnapshotId::parse(snap.id.clone())?;
            self.files.delete_snapshot(&id, &snap_id)?;
            removed.push(snap.id);
        }
        if !removed.is_empty() {
            let _ = self.events().append(
                "session.snapshot.pruned",
                self.actor(id.as_str()),
                self.subject(&record),
                json!({"removed": removed, "keep": keep}),
            );
        }
        Ok(removed)
    }

    /// Restore an `Active` or `Gated` work session's worktrees to a recorded snapshot while preserving gitignored caches.
    pub fn restore(&self, id: &str, snapshot_id: &str) -> Result<SessionRecord> {
        let id = SessionId::parse(id.to_string())?;
        let snap_id = SnapshotId::parse(snapshot_id.to_string())?;
        let record = self.load_sid(&id)?;
        if record.kind != SessionKind::Work
            || !matches!(record.state, SessionState::Active | SessionState::Gated)
        {
            return Err(invalid_transition(&record, "restore"));
        }
        if self.files.read_pending(&id)?.is_some() {
            return Err(Error::operational(
                "session.interrupted",
                format!(
                    "session {} has a pending transition; run session recover",
                    id.as_str()
                ),
            ));
        }
        let snap = self.files.read_snapshot(&id, &snap_id)?;
        if snap.session_id != record.id {
            return Err(Error::invariant(
                "session.snapshot_corrupt",
                format!(
                    "snapshot {} belongs to session {}, not {}",
                    snap_id.as_str(),
                    snap.session_id,
                    record.id
                ),
            ));
        }
        let cas = self.cas();
        let git = self.git();
        let plan = build_restore_plan(&cas, &git, &record, &snap)?;
        let mut pre_ignored_by_repo = std::collections::BTreeMap::new();
        for (repo_snap, entries) in &plan {
            let repo_rec = record
                .repos
                .iter()
                .find(|repo| repo.repo_id == repo_snap.repo_id)
                .ok_or_else(|| {
                    Error::invariant(
                        "session.snapshot_corrupt",
                        format!("repo {} missing from session record", repo_snap.repo_id),
                    )
                })?;
            let wt = PathBuf::from(&repo_rec.worktree);
            let pre_ignored = git.list_ignored_untracked(&wt)?;
            let commit_paths = git.list_commit_paths(&wt, &repo_snap.head_commit)?;
            check_ignored_conflicts(&pre_ignored, &commit_paths, &repo_snap.deleted, entries)?;
            pre_ignored_by_repo.insert(repo_snap.repo_id.clone(), pre_ignored);
        }

        self.events()
            .append(
                "session.restore.requested",
                self.actor(id.as_str()),
                self.subject(&record),
                json!({"snapshot_id": snap_id.as_str()}),
            )
            .map_err(|error| {
                Error::operational(
                    "event.append_failed",
                    format!("restore aborted, requested event failed: {}", error.message),
                )
            })?;

        self.step("session.restore.1")?;

        let phase_b: Result<SessionRecord> = (|| {
            let _lock = self.files.lock(&id)?;
            let mut stored = self.load_sid(&id)?;
            if stored.kind != SessionKind::Work
                || !matches!(stored.state, SessionState::Active | SessionState::Gated)
            {
                return Err(invalid_transition(&stored, "restore"));
            }
            if self.files.read_pending(&id)?.is_some() {
                return Err(Error::operational(
                    "session.interrupted",
                    format!(
                        "session {} has a pending transition; run session recover",
                        id.as_str()
                    ),
                ));
            }
            self.files.write_pending(
                &id,
                &Pending {
                    target: SessionState::Active,
                    effects: effects_for(SessionState::Active),
                    started_at: self.now(),
                },
            )?;
            if self.enqueued_anywhere(&stored) {
                self.files.remove_pending(&id)?;
                return Err(crate::lease::enqueued_error(&id));
            }
            for (repo_snap, entries) in &plan {
                let repo_rec = stored
                    .repos
                    .iter_mut()
                    .find(|repo| repo.repo_id == repo_snap.repo_id)
                    .ok_or_else(|| {
                        Error::invariant(
                            "session.snapshot_corrupt",
                            format!("repo {} missing from session record", repo_snap.repo_id),
                        )
                    })?;
                let wt = PathBuf::from(&repo_rec.worktree);
                let empty_ignored = std::collections::BTreeSet::new();
                let pre_ignored = pre_ignored_by_repo
                    .get(&repo_snap.repo_id)
                    .unwrap_or(&empty_ignored);
                apply_repo_overlay(
                    self.host,
                    &cas,
                    &git,
                    &wt,
                    &repo_rec.branch,
                    &repo_snap.head_commit,
                    &repo_snap.deleted,
                    entries,
                    pre_ignored,
                )?;
                let (commit, tree) = git.head(&wt)?;
                if commit != repo_snap.head_commit || tree != repo_snap.head_tree {
                    return Err(Error::invariant(
                        "session.snapshot_missing_commit",
                        format!(
                            "restored HEAD ({commit}, {tree}) does not match snapshot ({}, {})",
                            repo_snap.head_commit, repo_snap.head_tree
                        ),
                    ));
                }
                repo_rec.commit = commit;
                repo_rec.tree = tree;
                repo_rec.high_risk_paths.clear();
            }
            self.step("session.restore.2")?;
            stored.state = SessionState::Active;
            stored.updated_at = self.now();
            self.files.write(&stored)?;
            self.files.remove_pending(&id)?;
            Ok(stored)
        })();

        match phase_b {
            Ok(updated) => {
                self.events()
                    .append(
                        "session.restore.completed",
                        self.actor(id.as_str()),
                        self.subject(&updated),
                        json!({"snapshot_id": snap_id.as_str()}),
                    )
                    .map_err(|error| {
                        Error::invariant(
                            "event.append_failed",
                            format!("restore kept, event failed: {}", error.message),
                        )
                    })?;
                Ok(updated)
            }
            Err(error) => {
                let _ = self.files.remove_pending(&id);
                if !is_crash(&error) {
                    let _ = self.events().append(
                        "session.restore.failed",
                        self.actor(id.as_str()),
                        self.subject(&record),
                        json!({"snapshot_id": snap_id.as_str(), "error": error.code}),
                    );
                }
                Err(error)
            }
        }
    }

    /// Fork a work session from its live dirty worktrees or from a snapshot, preserving
    /// workspace pin lineage (`base_ref`, `base_commit`) with zero parent mutation.
    pub fn fork(&self, id: &str, request: ForkRequest) -> Result<SessionRecord> {
        let parent_id = SessionId::parse(id.to_string())?;
        validate_slug(&request.slug)?;
        let from_snap_id = match request.from_snapshot.as_deref() {
            Some(value) => Some(SnapshotId::parse(value.to_string())?),
            None => None,
        };
        let parent = self.load_sid(&parent_id)?;
        if parent.kind != SessionKind::Work
            || !matches!(
                parent.state,
                SessionState::Created | SessionState::Active | SessionState::Gated
            )
        {
            return Err(invalid_transition(&parent, "fork"));
        }
        if self.files.read_pending(&parent_id)?.is_some() {
            return Err(Error::operational(
                "session.interrupted",
                format!(
                    "session {} has a pending transition; run session recover",
                    parent_id.as_str()
                ),
            ));
        }

        let cas = self.cas();
        let git = self.git();
        let sources = self.capture_fork_sources(&cas, &git, &parent, from_snap_id.as_ref())?;

        let new_id = SessionId::parse(
            xqua_os::random_16_hex().map_err(|error| Error::from_io("session.id", error))?,
        )?;
        self.files.ensure_dir(&new_id)?;
        let actor = self.actor(new_id.as_str());
        let subject = Subject {
            session: new_id.as_str().to_string(),
            repos: Vec::new(),
        };
        self.events()
            .append(
                "session.fork.requested",
                actor.clone(),
                subject.clone(),
                json!({
                    "parent_id": parent.id,
                    "snapshot_id": request.from_snapshot,
                    "slug": request.slug,
                }),
            )
            .map_err(|error| {
                Error::operational(
                    "event.append_failed",
                    format!("fork aborted, requested event failed: {}", error.message),
                )
            })?;

        match self.fork_inner(&new_id, &parent, &request, &sources) {
            Ok(record) => {
                self.events()
                    .append(
                        "session.fork.completed",
                        self.actor(new_id.as_str()),
                        self.subject(&record),
                        json!({
                            "id": record.id,
                            "parent_id": parent.id,
                            "snapshot_id": request.from_snapshot,
                        }),
                    )
                    .map_err(|error| {
                        Error::invariant(
                            "event.append_failed",
                            format!("fork kept, event failed: {}", error.message),
                        )
                    })?;
                if request.open {
                    return self.open(new_id.as_str());
                }
                Ok(record)
            }
            Err(error) => {
                if !is_crash(&error) {
                    let _ = self.rollback_failed_fork(&new_id, &sources);
                    let _ = self.events().append(
                        "session.fork.failed",
                        actor,
                        subject,
                        json!({"parent_id": parent.id, "error": error.code}),
                    );
                }
                Err(error)
            }
        }
    }

    /// Compute pure read-only, lock-free, integer-only telemetry for a session.
    pub fn stats(&self, id: &str) -> Result<SessionStats> {
        let id = SessionId::parse(id.to_string())?;
        let record = self.load_sid(&id)?;
        compute_stats(self.home, self.host, &self.files, &id, &record)
    }

    /// Resume a transition from its pending target.
    pub fn recover(&self, id: &str) -> Result<Recovery> {
        let id = SessionId::parse(id.to_string())?;
        let Some(record) = self.files.read(&id)? else {
            // Only a directory carrying a pending target or creation request is a
            // pending-new session. An alloc-only orphan or an empty directory is
            // left in place and surfaced by `session ls`.
            if self.files.read_pending(&id)?.is_some() || self.files.read_request(&id)?.is_some() {
                self.sweep_pending_new_orphans(&id)?;
                self.files.trash_dir(&id)?;
                return Ok(Recovery::RemovedPendingNew {
                    id: id.as_str().to_string(),
                });
            }
            return Err(not_found(&id));
        };
        // A terminal session whose cleanup did not finish retries it now.
        // `cleanup` clears the marker only when every registration is gone.
        if record.state.is_terminal() && self.files.has_cleanup_pending(&id) {
            self.cleanup(&record)?;
            if self.files.has_cleanup_pending(&id) {
                return Err(cleanup_pending_error());
            }
        }
        let pending = self.files.read_pending(&id)?;
        if pending.is_none() {
            self.sweep_session_orphans(&id, &record)?;
            return Ok(Recovery::Completed(record));
        }
        self.begin("session.recover", &record)?;
        let target = pending
            .as_ref()
            .map(|pending| pending.target)
            .unwrap_or(record.state);
        let result: Result<()> = (|| {
            match target {
                SessionState::Created => {
                    self.recover_created(&id)?;
                }
                SessionState::Active => {
                    self.verify_worktrees(&record)?;
                    let _lock = self.files.lock(&id)?;
                    let mut stored = self.files.read(&id)?.ok_or_else(|| not_found(&id))?;
                    stored.state = SessionState::Active;
                    stored.updated_at = self.now();
                    self.files.write(&stored)?;
                }
                SessionState::Gated => {
                    let mut current = self.files.read(&id)?.ok_or_else(|| not_found(&id))?;
                    let workspace = self.workspaces().load(&current.workspace)?;
                    self.refresh_heads(&mut current)?;
                    let verified =
                        self.verify_scope(&mut current, &workspace)
                            .and_then(|changed| {
                                self.verify_gates(&current, &workspace, 1, true)?;
                                self.verify_leases(&current, &changed, false)
                            });
                    let next = match verified {
                        Ok(()) => SessionState::Gated,
                        Err(_) => {
                            clear_high_risk(&mut current);
                            SessionState::Active
                        }
                    };
                    let _lock = self.files.lock(&id)?;
                    let mut stored = self.files.read(&id)?.ok_or_else(|| not_found(&id))?;
                    stored.repos = current.repos.clone();
                    stored.state = next;
                    stored.updated_at = self.now();
                    self.files.write(&stored)?;
                }
                SessionState::Landed => {
                    let mut current = self.files.read(&id)?.ok_or_else(|| not_found(&id))?;
                    let workspace = self.workspaces().load(&current.workspace)?;
                    let is_reconcile = pending
                        .as_ref()
                        .is_some_and(|pending| pending.effects.contains(&Effect::Reconcile));
                    let all_landed = !current.repos.is_empty()
                        && current
                            .repos
                            .iter()
                            .all(|repo| current.landed_repos.contains(&repo.repo_id));
                    if current.landed_repos.is_empty() && !all_landed {
                        if is_reconcile {
                            self.check_gated_heads_unlanded(&current)?;
                        }
                        let (min_approvals, changed) =
                            self.approval_floor(&mut current, &workspace)?;
                        self.verify_gates(&current, &workspace, min_approvals, true)?;
                        if !is_reconcile {
                            self.intend_landing(&current, &changed, false)?;
                            self.step("session.land.intent.1")?;
                        }
                    }
                    if is_reconcile {
                        self.reconcile_repos(&id, current, &workspace)?;
                    } else {
                        self.land_repos(&id, current, &workspace)?;
                    }
                    let _lock = self.files.lock(&id)?;
                    let mut stored = self.files.read(&id)?.ok_or_else(|| not_found(&id))?;
                    stored.state = SessionState::Landed;
                    stored.updated_at = self.now();
                    self.files.write(&stored)?;
                }
                SessionState::Abandoned => {
                    let current = self.files.read(&id)?.ok_or_else(|| not_found(&id))?;
                    self.cleanup(&current)?;
                    let _lock = self.files.lock(&id)?;
                    let mut stored = self.files.read(&id)?.ok_or_else(|| not_found(&id))?;
                    stored.state = SessionState::Abandoned;
                    stored.updated_at = self.now();
                    self.files.write(&stored)?;
                }
                SessionState::Interrupted => {}
            }
            let current = self.files.read(&id)?.ok_or_else(|| not_found(&id))?;
            if current.state == target || target.is_terminal() {
                {
                    let _lock = self.files.lock(&id)?;
                    self.files.remove_pending(&id)?;
                    if current.forked_from.is_some() {
                        let _ = self.files.remove_alloc(&id);
                    }
                }
                self.sweep_session_orphans(&id, &current)?;
            }
            Ok(())
        })();
        self.finish("session.recover", &id, &record, result)?;
        Ok(Recovery::Completed(self.load_sid(&id)?))
    }

    /// Load and validate one record.
    pub fn load(&self, id: &str) -> Result<SessionRecord> {
        let id = SessionId::parse(id.to_string())?;
        self.load_sid(&id)
    }

    pub(crate) fn load_sid(&self, id: &SessionId) -> Result<SessionRecord> {
        let record = self.files.read(id)?.ok_or_else(|| not_found(id))?;
        self.validate_record(&record)?;
        Ok(record)
    }

    /// Every session directory, including pending-new and alloc-only orphans.
    pub fn list(&self) -> Result<Vec<SessionSummary>> {
        let mut out = Vec::new();
        for id in self.files.dirs()? {
            match self.files.read(&id)? {
                Some(record) => {
                    let pending = self.files.read_pending(&id)?;
                    let state = if pending.is_some() && !record.state.is_terminal() {
                        let free = self.files.try_lock(&id)?.is_some();
                        if free {
                            SessionState::Interrupted.as_str().to_string()
                        } else {
                            record.state.as_str().to_string()
                        }
                    } else {
                        record.state.as_str().to_string()
                    };
                    out.push(SessionSummary {
                        id: record.id.clone(),
                        slug: record.slug.clone(),
                        kind: record.kind,
                        state,
                        pending: pending.map(|pending| pending.target.as_str().to_string()),
                        workspace: record.workspace.clone(),
                        repos: record.repos.len(),
                        namespace: record.namespace.clone(),
                        label: record.label.clone(),
                    });
                }
                None => {
                    let pending = self.files.read_pending(&id)?;
                    let alloc = self.files.read_alloc(&id)?;
                    let state = if pending.is_some() {
                        Some("pending-new")
                    } else if alloc.is_some() {
                        Some("alloc-orphan")
                    } else {
                        None
                    };
                    if let Some(state) = state {
                        out.push(SessionSummary {
                            id: id.as_str().to_string(),
                            slug: String::new(),
                            kind: SessionKind::Work,
                            state: state.to_string(),
                            pending: pending.map(|pending| pending.target.as_str().to_string()),
                            workspace: String::new(),
                            repos: 0,
                            namespace: SessionNamespace::default_ns(),
                            label: None,
                        });
                    }
                }
            }
        }
        Ok(out)
    }

    /// Live status for one session.
    pub fn status(&self, id: &str) -> Result<SessionStatus> {
        let id = SessionId::parse(id.to_string())?;
        let record = self.load_sid(&id)?;
        let pending = self.files.read_pending(&id)?;
        let git = self.git();
        let mut repos = Vec::new();
        for repo in &record.repos {
            let path = PathBuf::from(&repo.worktree);
            repos.push(RepoStatus {
                repo_id: repo.repo_id.clone(),
                worktree: repo.worktree.clone(),
                clean: git.is_clean(&path).unwrap_or(false),
            });
        }
        Ok(SessionStatus {
            record,
            pending,
            repos,
            cleanup_pending: self.files.has_cleanup_pending(&id),
        })
    }

    fn create_inner(&self, id: &SessionId, request: &NewSession) -> Result<SessionRecord> {
        {
            let _lock = self.files.lock(id)?;
            self.files.write_pending(
                id,
                &Pending {
                    target: SessionState::Created,
                    effects: effects_for(SessionState::Created),
                    started_at: self.now(),
                },
            )?;
        }
        let creation = CreationRequest {
            repos: request.repos.clone(),
            base: request.base.clone(),
            repo_bases: request.repo_bases.clone(),
        };
        {
            let _lock = self.files.lock(id)?;
            self.files.write_request(id, &creation)?;
        }
        self.step("session.new.1")?;
        let workspace = request.workspace.clone().unwrap_or_default();
        let (
            required_gates,
            protected_globs,
            high_risk_globs,
            law_globs,
            signing_required,
            trusted_keys,
            queue_approvals,
        ) = if request.kind == SessionKind::Work {
            let loaded = self.workspaces().load(&workspace)?;
            (
                loaded.required,
                loaded.scope.protected.clone(),
                loaded.scope.high_risk.clone(),
                loaded.laws.paths.clone(),
                loaded.signing.required,
                loaded.signing.trusted_keys.clone(),
                loaded.queue_approvals,
            )
        } else {
            (
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                false,
                Vec::new(),
                QueueApprovals::Fresh,
            )
        };
        let mut record = SessionRecord {
            schema: 1,
            id: id.as_str().to_string(),
            slug: request.slug.clone(),
            kind: request.kind,
            state: SessionState::Created,
            created_at: self.now(),
            updated_at: self.now(),
            workspace,
            required_gates,
            protected_globs,
            high_risk_globs,
            law_globs,
            signing_required,
            trusted_keys,
            repos: Vec::new(),
            landed_repos: Vec::new(),
            reviewed: Vec::new(),
            forked_from: None,
            namespace: request.namespace.clone(),
            label: request.label.clone(),
            queue_approvals,
        };
        {
            let _lock = self.files.lock(id)?;
            self.files.write(&record)?;
        }
        self.step("session.new.2")?;
        let alloc = self.plan(id, request)?;
        {
            let _lock = self.files.lock(id)?;
            self.files.write_alloc(id, &alloc)?;
        }
        record.repos = self.materialize(&alloc)?;
        if request.kind == SessionKind::Review
            && let Some(workspace) = request.workspace.as_deref()
        {
            record.reviewed = self.review_subject(
                id,
                workspace,
                &request.slug,
                &request.repos,
                request.base.as_deref(),
                &request.repo_bases,
            )?;
        }
        {
            let _lock = self.files.lock(id)?;
            self.files.write(&record)?;
        }
        self.step("session.new.3")?;
        let root = RootId::parse(format!("session-{id}"))?;
        self.cas().retain(&root, &[])?;
        self.step("session.new.4")?;
        {
            let _lock = self.files.lock(id)?;
            self.files.remove_pending(id)?;
        }
        let _ = self.files.remove_request(id);
        Ok(record)
    }

    fn recover_created(&self, id: &SessionId) -> Result<()> {
        let mut record = self.files.read(id)?.ok_or_else(|| not_found(id))?;
        if record.kind == SessionKind::Review {
            let request = self.files.read_request(id)?.unwrap_or_default();
            let _lock = self.files.lock(id)?;
            record.repos = Vec::new();
            record.reviewed = if record.workspace.is_empty() {
                Vec::new()
            } else {
                self.review_subject(
                    id,
                    &record.workspace,
                    &record.slug,
                    &request.repos,
                    request.base.as_deref(),
                    &request.repo_bases,
                )?
            };
            record.updated_at = self.now();
            self.files.write(&record)?;
            self.files.remove_request(id)?;
            return Ok(());
        }
        let alloc = match self.files.read_alloc(id)? {
            Some(alloc) => alloc,
            None => {
                let request = self.files.read_request(id)?.unwrap_or_default();
                self.plan_request(id, &record, &request)?
            }
        };
        {
            let _lock = self.files.lock(id)?;
            self.files.write_alloc(id, &alloc)?;
        }
        record.repos = self.materialize(&alloc)?;
        {
            let _lock = self.files.lock(id)?;
            record.updated_at = self.now();
            self.files.write(&record)?;
        }
        let root = RootId::parse(format!("session-{id}"))?;
        let _ = self.cas().retain(&root, &[]);
        let _ = self.files.remove_request(id);
        Ok(())
    }

    fn plan(&self, id: &SessionId, request: &NewSession) -> Result<Alloc> {
        if request.kind == SessionKind::Review {
            return Ok(Alloc {
                created_at: self.now(),
                worktrees: Vec::new(),
            });
        }
        let workspace = self.workspaces().load(
            request
                .workspace
                .as_deref()
                .ok_or_else(|| Error::usage("session.workspace_required", "need --workspace"))?,
        )?;
        let entries = self.plan_members(
            id,
            &request.slug,
            &workspace,
            &request.repos,
            request.base.as_deref(),
            &request.repo_bases,
        )?;
        Ok(Alloc {
            created_at: self.now(),
            worktrees: entries,
        })
    }

    fn plan_request(
        &self,
        id: &SessionId,
        record: &SessionRecord,
        request: &CreationRequest,
    ) -> Result<Alloc> {
        let workspace = self.workspaces().load(&record.workspace)?;
        let entries = self.plan_members(
            id,
            &record.slug,
            &workspace,
            &request.repos,
            request.base.as_deref(),
            &request.repo_bases,
        )?;
        Ok(Alloc {
            created_at: self.now(),
            worktrees: entries,
        })
    }

    fn plan_members(
        &self,
        id: &SessionId,
        slug: &str,
        workspace: &Workspace,
        labels: &[String],
        base: Option<&str>,
        repo_bases: &BTreeMap<String, String>,
    ) -> Result<Vec<AllocEntry>> {
        if workspace.members.is_empty() {
            return Err(Error::usage(
                "session.workspace_empty",
                format!(
                    "workspace {} has no members; run `xqua workspace add <path or URL> --pin <pin>`",
                    workspace.name
                ),
            ));
        }
        let git = self.git();
        let mut labelled: Vec<(Member, RepoMeta, String)> = Vec::new();
        let mut used: BTreeSet<String> = BTreeSet::new();
        for member in &workspace.members {
            let member_id = RepoId::parse(member.repo.clone())?;
            let meta = git.open_meta(&member_id).map_err(|mut error| {
                if error.code == "repo.not_found" {
                    error.message = format!(
                        "{}, but it is a member of workspace {}; run \
                         `xqua workspace add <path or URL> --pin <pin>` in {} (its pin is {:?})",
                        error.message,
                        workspace.name,
                        workspace.root.display(),
                        member.pin
                    );
                }
                error
            })?;
            let label = repo_label(&meta, &used);
            used.insert(label.clone());
            labelled.push((member.clone(), meta, label));
        }
        let selected: Vec<(Member, RepoMeta, String)> = if labels.is_empty() {
            labelled
        } else {
            let mut chosen = Vec::new();
            for label in labels {
                let found = labelled
                    .iter()
                    .find(|(_, _, candidate)| candidate == label)
                    .cloned()
                    .ok_or_else(|| {
                        Error::usage(
                            "session.repo_unknown",
                            format!("no workspace member has label {label}"),
                        )
                    })?;
                chosen.push(found);
            }
            chosen
        };
        for key in repo_bases.keys() {
            if !selected.iter().any(|(_, _, label)| label == key) {
                return Err(Error::usage(
                    "session.repo_unknown",
                    format!("no selected workspace member has label {key}"),
                ));
            }
        }
        let mut entries = Vec::new();
        for (member, meta, label) in selected {
            git.refresh_local_primary(&meta)?;
            let branch = format!("session/{id}/{slug}");
            let worktree = self.files.dir(id).join(&label);
            let path = worktree.to_string_lossy().into_owned();
            let base = repo_bases
                .get(&label)
                .map(String::as_str)
                .or(base)
                .unwrap_or(&member.pin);
            let (base_ref, base_commit) = self.resolve_base(&meta, base)?;
            entries.push(AllocEntry {
                checkout_id: checkout_id(&member.repo, &path),
                repo_id: member.repo,
                path,
                branch,
                base_ref,
                base_commit,
                start_commit: None,
                overlay_tree: None,
                deleted: Vec::new(),
            });
        }
        Ok(entries)
    }

    /// Resolve the exact commits a review session attests to: the selected
    /// workspace members at the requested base. No worktree is created, so a
    /// review session carries a subject without materializing anything.
    fn review_subject(
        &self,
        id: &SessionId,
        workspace_name: &str,
        slug: &str,
        labels: &[String],
        base: Option<&str>,
        repo_bases: &BTreeMap<String, String>,
    ) -> Result<Vec<RepoSubject>> {
        let workspace = self.workspaces().load(workspace_name)?;
        let entries = self.plan_members(id, slug, &workspace, labels, base, repo_bases)?;
        let git = self.git();
        let mut reviewed = Vec::new();
        for entry in entries {
            let repo_id = RepoId::parse(entry.repo_id.clone())?;
            let meta = git.open_meta(&repo_id)?;
            let tree = git.commit_tree(&meta, &entry.base_commit)?;
            reviewed.push(RepoSubject {
                repo_id: entry.repo_id,
                commit: entry.base_commit,
                tree,
            });
        }
        Ok(reviewed)
    }

    fn resolve_base(&self, meta: &RepoMeta, base: &str) -> Result<(String, String)> {
        if let Some(hex) = base.strip_prefix("commit:") {
            let oid = self.git().resolve_commit(meta, hex)?.ok_or_else(|| {
                Error::operational(
                    "repo.pin_unresolved",
                    format!("commit {hex} is not in repository {}", meta.repo_id),
                )
            })?;
            Ok((base.to_string(), oid))
        } else {
            let oid = self.git().resolve(meta, base)?;
            Ok((base.to_string(), oid))
        }
    }

    fn materialize(&self, alloc: &Alloc) -> Result<Vec<RepoRecord>> {
        let git = self.git();
        let cas = self.cas();
        let checkouts = self.workspaces().checkouts();
        let mut repos = Vec::new();
        for entry in &alloc.worktrees {
            let entry_id = RepoId::parse(entry.repo_id.clone())?;
            let meta = git.open_meta(&entry_id)?;
            let path = PathBuf::from(&entry.path);
            let initial_commit = entry.start_commit.as_deref().unwrap_or(&entry.base_commit);
            if self.host.fs.metadata(&path).is_err() || git.head(&path).is_err() {
                git.worktree_add(&meta, &path, &entry.branch, initial_commit)?;
            }
            if entry.start_commit.is_some()
                || entry.overlay_tree.is_some()
                || !entry.deleted.is_empty()
            {
                let overlay_entries = if let Some(tree_str) = entry.overlay_tree.as_deref() {
                    let tree_hash = TreeHash::parse(tree_str.to_string())?;
                    let manifest = cas.get_tree(&tree_hash)?;
                    parse_overlay_manifest(&manifest)?
                } else {
                    Vec::new()
                };
                let empty_ignored = std::collections::BTreeSet::new();
                apply_repo_overlay(
                    self.host,
                    &cas,
                    &git,
                    &path,
                    &entry.branch,
                    initial_commit,
                    &entry.deleted,
                    &overlay_entries,
                    &empty_ignored,
                )?;
            }
            let (commit, tree) = git.head(&path)?;
            checkouts.register(&CheckoutRecord {
                checkout_id: entry.checkout_id.clone(),
                repo_id: entry.repo_id.clone(),
                path: path.clone(),
                kind: CheckoutKind::SessionWorktree,
                added_at: self.now(),
            })?;
            repos.push(RepoRecord {
                repo_id: entry.repo_id.clone(),
                checkout_id: entry.checkout_id.clone(),
                base_ref: entry.base_ref.clone(),
                base_commit: entry.base_commit.clone(),
                commit,
                branch: entry.branch.clone(),
                worktree: entry.path.clone(),
                tree,
                high_risk_paths: Vec::new(),
                approval_origin: None,
            });
        }
        Ok(repos)
    }

    fn verify_worktrees(&self, record: &SessionRecord) -> Result<()> {
        let git = self.git();
        for repo in &record.repos {
            let path = PathBuf::from(&repo.worktree);
            if self.host.fs.metadata(&path).is_err() {
                return Err(Error::operational(
                    "session.worktree_missing",
                    format!("worktree {} is missing", repo.worktree),
                ));
            }
            let (commit, _tree) = git.head(&path)?;
            if commit.is_empty() {
                return Err(Error::invariant(
                    "session.worktree_empty",
                    format!("worktree {} has no HEAD", repo.worktree),
                ));
            }
        }
        Ok(())
    }

    fn refresh_heads(&self, record: &mut SessionRecord) -> Result<()> {
        let git = self.git();
        for repo in &mut record.repos {
            let path = PathBuf::from(&repo.worktree);
            // During crash recovery after `cleanup`, an already-landed repo's
            // worktree may already be removed.
            if record.landed_repos.contains(&repo.repo_id) && self.host.fs.metadata(&path).is_err()
            {
                continue;
            }
            if !git.is_clean(&path)? {
                return Err(Error::invariant(
                    "session.dirty_worktree",
                    format!("worktree {} has uncommitted changes", repo.worktree),
                ));
            }
            let (commit, tree) = git.head(&path)?;
            repo.commit = commit;
            repo.tree = tree;
        }
        Ok(())
    }

    /// Scope check over each repo diff. Returns the diffs for the lease check.
    fn verify_scope(&self, record: &mut SessionRecord, workspace: &Workspace) -> Result<RepoDiffs> {
        self.verify_scope_inner(record, workspace, record.state == SessionState::Gated)
    }

    fn verify_scope_inner(
        &self,
        record: &mut SessionRecord,
        workspace: &Workspace,
        enforce_frozen_high_risk: bool,
    ) -> Result<RepoDiffs> {
        if glob_set(&record.protected_globs) != glob_set(&workspace.scope.protected)
            || glob_set(&record.high_risk_globs) != glob_set(&workspace.scope.high_risk)
            || (record.kind == SessionKind::Work
                && glob_set(&record.law_globs) != glob_set(&workspace.laws.paths))
        {
            return Err(Error::usage(
                "land.scope_changed",
                "the workspace scope changed after the session was created",
            ));
        }
        let policy = ScopePolicy {
            protected: record.protected_globs.clone(),
            high_risk: record.high_risk_globs.clone(),
        };
        let law_policy = ScopePolicy {
            protected: record.law_globs.clone(),
            high_risk: Vec::new(),
        };
        let git = self.git();
        let multi = record.repos.len() > 1;
        let mut law_modified = Vec::new();
        let mut protected = Vec::new();
        let mut computed = Vec::with_capacity(record.repos.len());
        let mut changed_by_repo = Vec::with_capacity(record.repos.len());
        for repo in &record.repos {
            let repo_id = RepoId::parse(repo.repo_id.clone())?;
            let meta = git.open_meta(&repo_id)?;
            let changed = git.diff_paths(&meta, &repo.base_commit, &repo.commit)?;
            let law_class = classify_paths(&law_policy, &changed);
            let class = classify_paths(&policy, &changed);
            let target_changed_opt = if (!law_class.protected_hits.is_empty()
                || !class.protected_hits.is_empty())
                && !repo.base_ref.starts_with("commit:")
                && let Ok(target_tip) = git.resolve(&meta, &repo.base_ref)
                && let Ok(compare_base) = git.merge_base(&meta, &target_tip, &repo.commit)
                && compare_base != repo.base_commit
            {
                Some(git.diff_paths(&meta, &compare_base, &repo.commit)?)
            } else {
                None
            };
            let law_hits = match &target_changed_opt {
                Some(target_changed) if !law_class.protected_hits.is_empty() => {
                    classify_paths(&law_policy, target_changed).protected_hits
                }
                _ => law_class.protected_hits,
            };
            let protected_hits = match &target_changed_opt {
                Some(target_changed) if !class.protected_hits.is_empty() => {
                    classify_paths(&policy, target_changed).protected_hits
                }
                _ => class.protected_hits,
            };
            changed_by_repo.push((repo.repo_id.clone(), changed));
            for path in law_hits {
                if multi {
                    law_modified.push(format!("{}:{path}", repo.repo_id));
                } else {
                    law_modified.push(path);
                }
            }
            for path in protected_hits {
                if multi {
                    protected.push(format!("{}:{path}", repo.repo_id));
                } else {
                    protected.push(path);
                }
            }
            computed.push(class.high_risk_hits);
        }
        law_modified.sort();
        law_modified.dedup();
        if !law_modified.is_empty() {
            return Err(Error::invariant(
                "session.law_protected",
                format!(
                    "read-only law paths were modified: {}",
                    law_modified.join(", ")
                ),
            )
            .with_detail_list("paths", law_modified));
        }
        protected.sort();
        protected.dedup();
        if !protected.is_empty() {
            return Err(Error::invariant(
                "session.protected_path_modified",
                format!("protected paths were modified: {}", protected.join(", ")),
            )
            .with_detail_list("paths", protected));
        }
        if enforce_frozen_high_risk {
            for (repo, hits) in record.repos.iter().zip(computed.iter()) {
                let mut stored = repo.high_risk_paths.clone();
                let mut hits = hits.clone();
                stored.sort();
                hits.sort();
                stored.dedup();
                hits.dedup();
                if stored != hits {
                    return Err(Error::invariant(
                        "session.record_corrupt",
                        format!(
                            "high_risk_paths for {} drifted from the gated diff",
                            repo.repo_id
                        ),
                    ));
                }
            }
        } else {
            for (repo, hits) in record.repos.iter_mut().zip(computed) {
                repo.high_risk_paths = hits;
            }
        }
        Ok(changed_by_repo)
    }

    /// Scope check plus the approval floor it implies. `2` when any repo diff
    /// touched a high_risk path, otherwise `1`. Also returns the scope diff.
    fn approval_floor(
        &self,
        record: &mut SessionRecord,
        workspace: &Workspace,
    ) -> Result<(usize, RepoDiffs)> {
        let changed = self.verify_scope(record, workspace)?;
        let floor = if record.extra_approval_required() {
            2
        } else {
            1
        };
        Ok((floor, changed))
    }

    pub(crate) fn verify_gates(
        &self,
        record: &SessionRecord,
        workspace: &Workspace,
        min_approvals: usize,
        allow_carry: bool,
    ) -> Result<VerifiedApprovals> {
        // The frozen required set governs landing, not the live xqua.toml: an
        // edit that empties or adds gates after gating is refused.
        let mut frozen = record.required_gates.clone();
        frozen.sort();
        let mut live = workspace.required.clone();
        live.sort();
        if frozen != live {
            return Err(Error::usage(
                "land.gates_changed",
                "the workspace required gates changed after the session was created",
            ));
        }
        if record.signing_required != workspace.signing.required
            || canonical_trusted_keys(&record.trusted_keys)
                != canonical_trusted_keys(&workspace.signing.trusted_keys)
        {
            return Err(Error::usage(
                "land.signing_changed",
                "the workspace gate signing policy changed after the session was created",
            ));
        }
        if record.queue_approvals != workspace.queue_approvals {
            return Err(Error::usage(
                "land.queue_policy_changed",
                "the workspace queue approval policy changed after the session was created",
            ));
        }
        let carried = if allow_carry && record.queue_approvals == QueueApprovals::CarryDisjoint {
            let git = self.git();
            let mut out = Vec::with_capacity(record.repos.len());
            for repo in &record.repos {
                out.push(self.carry_origin(&git, record, repo)?);
            }
            out
        } else {
            record.repos.iter().map(|_| None).collect()
        };
        let mut subjects: Vec<Subject> = Vec::new();
        for repo in &record.repos {
            subjects.push(Subject {
                session: record.id.clone(),
                repos: vec![RepoSubject {
                    repo_id: repo.repo_id.clone(),
                    commit: repo.commit.clone(),
                    tree: repo.tree.clone(),
                }],
            });
        }
        let mut digests = Vec::with_capacity(record.required_gates.len());
        for gate_name in &record.required_gates {
            let gate = workspace
                .gate(gate_name)
                .ok_or_else(|| gates_changed(gate_name))?;
            digests.push((
                gate,
                workspace.gate_argv_digest(gate_name)?,
                workspace.gate_digest(gate_name)?,
            ));
        }
        let git = self.git();
        let any_repo_changed = if record.repos.len() > 1 {
            let mut changed = false;
            for repo in &record.repos {
                if repo.commit != repo.base_commit {
                    changed = true;
                    break;
                }
                let repo_id = RepoId::parse(repo.repo_id.clone())?;
                let meta = git.open_meta(&repo_id)?;
                if repo.tree != git.commit_tree(&meta, &repo.base_commit)? {
                    changed = true;
                    break;
                }
            }
            changed
        } else {
            true
        };
        let mut expectations: Vec<GateExpectation<'_>> = Vec::new();
        for (gate, argv_digest, digest) in &digests {
            for (index, repo) in record.repos.iter().enumerate() {
                if record.repos.len() > 1 && any_repo_changed && repo.commit == repo.base_commit {
                    let repo_id = RepoId::parse(repo.repo_id.clone())?;
                    let meta = git.open_meta(&repo_id)?;
                    if repo.tree == git.commit_tree(&meta, &repo.base_commit)? {
                        continue;
                    }
                }
                let legacy =
                    |commit: &str| legacy_gate(&git, workspace, gate, &repo.repo_id, commit);
                let carried = match &carried[index] {
                    Some((subject, tree)) => Some(CarriedGate {
                        subject,
                        commit_tree: tree.as_str(),
                        legacy: legacy(&subject.repos[0].commit)?,
                    }),
                    None => None,
                };
                expectations.push(GateExpectation {
                    gate_name: gate.name.as_str(),
                    argv_digest: argv_digest.as_str(),
                    gate_digest: digest.as_str(),
                    legacy: legacy(&repo.commit)?,
                    commit_tree: repo.tree.as_str(),
                    session: record.id.as_str(),
                    subject: &subjects[index],
                    carried,
                });
            }
        }
        // Evidence checks take rank 80 shared and release: one consistent
        // snapshot, no writer mid-read.
        let _lock = lock_with(
            self.host.fs,
            &self.home.path("evidence/log.lock"),
            LockMode::Shared,
            self.home.lock_deadline_ns(),
            self.host.clock,
        )?;
        let evidence = self.evidence();
        // Once gated, every gate has a pass. If none of them matches the live
        // settings, xqua.toml changed after gating and the change is refused.
        // During the active -> gated transition such a pass falls through to the
        // normal `record.gate_missing` refusal.
        if record.state == SessionState::Gated
            && let Some(gate_name) = evidence.superseded_gate(&expectations)?
        {
            return Err(gates_changed(gate_name));
        }
        let trusted_public: Vec<TrustedPublicKey> = record
            .trusted_keys
            .iter()
            .map(|key| TrustedPublicKey {
                id: key.id.clone(),
                public: key.public.clone(),
            })
            .collect();
        let trusted = if record.signing_required {
            Some(trusted_public.as_slice())
        } else {
            None
        };
        match evidence.verify_gate_bindings_with_signing(&expectations, min_approvals, trusted) {
            Ok(verified) => Ok(verified),
            Err(error) if min_approvals > 1 && error.code == "record.approvals_insufficient" => {
                Err(
                    Error::invariant("session.high_risk_approval_missing", error.message)
                        .with_detail_list("paths", record.listed_high_risk_paths()),
                )
            }
            Err(error) => Err(error),
        }
    }

    /// Four diffs plus an ancestry check. `None` disables carry for this repo.
    fn carry_origin(
        &self,
        git: &Git<'_>,
        record: &SessionRecord,
        repo: &RepoRecord,
    ) -> Result<Option<(Subject, String)>> {
        let Some(origin) = &repo.approval_origin else {
            return Ok(None);
        };
        crate::queue::assert_no_ranked_lock();
        let repo_id = RepoId::parse(repo.repo_id.clone())?;
        let meta = git.open_meta(&repo_id)?;
        if !git.is_ancestor(&meta, &origin.base_commit, &repo.base_commit)? {
            return Ok(None);
        }
        let session_paths = git.diff_paths(&meta, &origin.base_commit, &origin.commit)?;
        let upstream = git.diff_paths(&meta, &origin.base_commit, &repo.base_commit)?;
        let carried = git.diff_paths(&meta, &origin.commit, &repo.commit)?;
        let replayed = git.diff_paths(&meta, &repo.base_commit, &repo.commit)?;
        let session_fold: BTreeSet<String> = session_paths
            .iter()
            .map(|path| path.to_ascii_lowercase())
            .collect();
        let upstream_fold: BTreeSet<String> = upstream
            .iter()
            .map(|path| path.to_ascii_lowercase())
            .collect();
        let same = |paths: &[String]| -> BTreeSet<String> { paths.iter().cloned().collect() };
        if !session_fold.is_disjoint(&upstream_fold)
            || same(&carried) != same(&upstream)
            || same(&replayed) != same(&session_paths)
        {
            return Ok(None);
        }
        Ok(Some((
            Subject {
                session: record.id.clone(),
                repos: vec![RepoSubject {
                    repo_id: repo.repo_id.clone(),
                    commit: origin.commit.clone(),
                    tree: origin.tree.clone(),
                }],
            },
            origin.tree.clone(),
        )))
    }

    /// Compare each un-landed worktree HEAD with the commit and tree frozen at
    /// gate time.
    fn check_gated_heads_unlanded(&self, record: &SessionRecord) -> Result<()> {
        let git = self.git();
        for repo in &record.repos {
            if record.landed_repos.contains(&repo.repo_id) {
                continue;
            }
            let path = PathBuf::from(&repo.worktree);
            // During crash recovery after `cleanup`, an already-landed repo's
            // worktree may already be removed.
            if record.landed_repos.contains(&repo.repo_id) && self.host.fs.metadata(&path).is_err()
            {
                continue;
            }
            if !git.is_clean(&path)? {
                return Err(Error::invariant(
                    "session.dirty_worktree",
                    format!("worktree {} has uncommitted changes", repo.worktree),
                ));
            }
            let (commit, tree) = git.head(&path)?;
            if commit != repo.commit || tree != repo.tree {
                return Err(Error::usage(
                    "land.stale_gate",
                    format!(
                        "worktree {} moved after gating; re-gate the session",
                        repo.worktree
                    ),
                ));
            }
        }
        Ok(())
    }

    fn verify_reconciled_repo(
        &self,
        _record: &SessionRecord,
        repo: &RepoRecord,
        workspace: &Workspace,
    ) -> Result<(RepoReconcile, RepoMeta, Option<String>)> {
        let member = workspace.member(&repo.repo_id).ok_or_else(|| {
            Error::invariant(
                "session.repo_not_member",
                format!(
                    "{} is no longer a member of {}",
                    repo.repo_id, workspace.name
                ),
            )
        })?;
        if member.pin.starts_with("commit:") {
            return Err(Error::invariant(
                "land.pin_not_branch",
                format!("member {} is pinned to a commit, not a branch", member.repo),
            ));
        }
        let git = self.git();
        let path = PathBuf::from(&repo.worktree);
        if !git.is_clean(&path)? {
            return Err(Error::invariant(
                "session.dirty_worktree",
                format!("worktree {} has uncommitted changes", repo.worktree),
            ));
        }
        let (commit, tree) = git.head(&path)?;
        if commit != repo.commit || tree != repo.tree {
            return Err(stale_gate(&repo.worktree));
        }
        let repo_id = RepoId::parse(repo.repo_id.clone())?;
        let meta = git.open_meta(&repo_id)?;
        let pin = &member.pin;
        let target_commit = git.resolve(&meta, pin)?;
        if !git.is_ancestor(&meta, &repo.base_commit, &target_commit)? {
            return Err(Error::invariant(
                "reconcile.base_not_ancestor",
                format!(
                    "session base {} is not an ancestor of {pin} tip {target_commit}",
                    repo.base_commit
                ),
            ));
        }
        let local_tip = git.branch_tip(&meta, pin)?;
        if let Some(tip) = local_tip.as_deref()
            && tip != target_commit
            && !git.is_ancestor(&meta, tip, &target_commit)?
        {
            return Err(Error::invariant(
                "reconcile.local_diverged",
                format!(
                    "local landing branch {pin} at {tip} diverged from target tip {target_commit}"
                ),
            ));
        }
        let (mode, matched_commit) = if git.is_ancestor(&meta, &commit, &target_commit)? {
            (ReconcileMode::Ancestry, commit.clone())
        } else if repo.base_commit != target_commit
            && let Some(matched) =
                git.find_commit_with_tree(&meta, &repo.base_commit, &target_commit, &tree)?
        {
            (ReconcileMode::RebasedTree, matched)
        } else {
            return Err(Error::invariant(
                "reconcile.unverified",
                format!(
                    "pin {pin} ({target_commit}) has neither ancestry of {commit} \
                     nor exact gated tree {tree} within {MAX_RECONCILE_SCAN} commits"
                ),
            ));
        };
        let verified = RepoReconcile::new(
            repo.repo_id.clone(),
            pin.clone(),
            mode,
            commit,
            tree,
            matched_commit,
            target_commit,
        );
        Ok((verified, meta, local_tip))
    }

    fn reconcile_repos(
        &self,
        id: &SessionId,
        mut record: SessionRecord,
        workspace: &Workspace,
    ) -> Result<(SessionRecord, Vec<RepoReconcile>)> {
        let already_all_landed = !record.repos.is_empty()
            && record
                .repos
                .iter()
                .all(|repo| record.landed_repos.contains(&repo.repo_id));
        let git = self.git();
        let mut reconciled = Vec::new();
        for repo in record.repos.clone() {
            if record.landed_repos.contains(&repo.repo_id) {
                continue;
            }
            let (verified, meta, local_tip) =
                self.verify_reconciled_repo(&record, &repo, workspace)?;
            // Bind to the gated commit and tree under the session lock
            // immediately before any local landing ref moves.
            {
                let _lock = self.files.lock(id)?;
                let stored = self.files.read(id)?.ok_or_else(|| not_found(id))?;
                let gated = stored
                    .repos
                    .iter()
                    .find(|entry| entry.repo_id == repo.repo_id)
                    .ok_or_else(|| {
                        Error::invariant(
                            "session.record_corrupt",
                            format!("{} is missing from the session record", repo.repo_id),
                        )
                    })?;
                if verified.session_commit() != gated.commit
                    || verified.session_tree() != gated.tree
                {
                    return Err(stale_gate(&repo.worktree));
                }
            }
            let pin_ref = format!("refs/heads/{}", verified.pin());
            match local_tip.as_deref() {
                Some(tip) if tip != verified.target_commit() => {
                    git.update_ref(&meta, &pin_ref, verified.target_commit(), tip)?;
                }
                None => {
                    let zeros = "0".repeat(verified.target_commit().len());
                    git.update_ref(&meta, &pin_ref, verified.target_commit(), &zeros)?;
                }
                Some(_) => {}
            }
            {
                let _lock = self.files.lock(id)?;
                let mut stored = self.files.read(id)?.ok_or_else(|| not_found(id))?;
                if !stored.landed_repos.contains(&repo.repo_id) {
                    stored.landed_repos.push(repo.repo_id.clone());
                }
                stored.updated_at = self.now();
                self.files.write(&stored)?;
                record = stored;
            }
            reconciled.push(verified);
        }
        if !already_all_landed {
            let reconciled_json: Vec<Value> = reconciled
                .iter()
                .map(|entry| {
                    json!({
                        "repo_id": entry.repo_id(),
                        "pin": entry.pin(),
                        "verification": entry.mode().as_str(),
                        "commit_ancestry": entry.commit_ancestry(),
                        "session_commit": entry.session_commit(),
                        "session_tree": entry.session_tree(),
                        "matched_commit": entry.matched_commit(),
                        "matched_tree": entry.session_tree(),
                        "target_commit": entry.target_commit(),
                    })
                })
                .collect();
            self.seal(
                "land",
                &record,
                0,
                json!({
                    "mode": "reconcile",
                    "repos": record.landed_repos,
                    "reconciled": reconciled_json,
                }),
            )?;
        }
        self.cleanup(&record)?;
        Ok((record, reconciled))
    }

    /// Compare each worktree HEAD with the commit and tree frozen at gate time.
    fn check_gated_heads(&self, record: &SessionRecord) -> Result<()> {
        let git = self.git();
        for repo in &record.repos {
            let path = PathBuf::from(&repo.worktree);
            // During crash recovery after `cleanup`, an already-landed repo's
            // worktree may already be removed.
            if record.landed_repos.contains(&repo.repo_id) && self.host.fs.metadata(&path).is_err()
            {
                continue;
            }
            if !git.is_clean(&path)? {
                return Err(Error::invariant(
                    "session.dirty_worktree",
                    format!("worktree {} has uncommitted changes", repo.worktree),
                ));
            }
            let (commit, tree) = git.head(&path)?;
            if commit != repo.commit || tree != repo.tree {
                return Err(Error::usage(
                    "land.stale_gate",
                    format!(
                        "worktree {} moved after gating; re-gate the session",
                        repo.worktree
                    ),
                ));
            }
        }
        Ok(())
    }

    fn land_repos(
        &self,
        id: &SessionId,
        mut record: SessionRecord,
        workspace: &Workspace,
    ) -> Result<SessionRecord> {
        struct LandPlan {
            repo_id: String,
            commit: String,
            tree: String,
            meta: xqua_git::RepoMeta,
            pin: String,
            tip: String,
        }

        let git = self.git();
        let stored = {
            let _lock = self.files.lock(id)?;
            self.files.read(id)?.ok_or_else(|| not_found(id))?
        };
        let remaining_repos: Vec<String> = record
            .repos
            .iter()
            .filter(|r| !record.landed_repos.contains(&r.repo_id))
            .map(|r| r.repo_id.clone())
            .collect();
        let with_partial_context = |mut err: Error| {
            if !record.landed_repos.is_empty() {
                err.message = format!(
                    "{}; landed repos: {}; open repos: {}",
                    err.message,
                    record.landed_repos.join(", "),
                    remaining_repos.join(", ")
                );
            }
            err
        };

        let mut plans = Vec::new();
        for repo in &record.repos {
            let member = workspace.member(&repo.repo_id).ok_or_else(|| {
                Error::invariant(
                    "session.repo_not_member",
                    format!(
                        "{} is no longer a member of {}",
                        repo.repo_id, workspace.name
                    ),
                )
            })?;
            if member.pin.starts_with("commit:") {
                return Err(Error::invariant(
                    "land.pin_not_branch",
                    format!("member {} is pinned to a commit, not a branch", member.repo),
                ));
            }
            let path = PathBuf::from(&repo.worktree);
            // During crash recovery after `cleanup`, an already-landed repo's
            // worktree may already be removed.
            if record.landed_repos.contains(&repo.repo_id) && self.host.fs.metadata(&path).is_err()
            {
                continue;
            }
            if !git.is_clean(&path)? {
                return Err(Error::invariant(
                    "session.dirty_worktree",
                    format!("worktree {} has uncommitted changes", repo.worktree),
                ));
            }
            let (commit, tree) = git.head(&path)?;
            let repo_id = RepoId::parse(repo.repo_id.clone())?;
            let meta = git.open_meta(&repo_id)?;
            git.refresh_local_primary(&meta)?;
            let pin = &member.pin;
            let tip = git.branch_tip(&meta, pin)?.ok_or_else(|| {
                Error::invariant(
                    "land.pin_missing",
                    format!("landing branch {pin} does not exist for {}", repo.repo_id),
                )
            })?;
            let base_matches_pin = repo.base_ref == *pin
                || repo.base_ref == format!("refs/heads/{pin}")
                || (repo.base_ref.starts_with("commit:")
                    && git.is_ancestor(&meta, &repo.base_commit, &tip)?);
            if !base_matches_pin {
                return Err(with_partial_context(Error::invariant(
                    "land.base_mismatch",
                    format!(
                        "session started from base `{}` rather than landing branch `{pin}`; rebase onto `{pin}` or land manually",
                        repo.base_ref
                    ),
                )));
            }
            // Bind to the gated commit and tree under the session lock
            // before any ref moves, so a commit added after gating can never
            // land ungated.
            let gated = stored
                .repos
                .iter()
                .find(|entry| entry.repo_id == repo.repo_id)
                .ok_or_else(|| {
                    Error::invariant(
                        "session.record_corrupt",
                        format!("{} is missing from the session record", repo.repo_id),
                    )
                })?;
            if commit != gated.commit || tree != gated.tree {
                return Err(stale_gate(&repo.worktree));
            }
            if record.repos.len() > 1
                && commit == repo.base_commit
                && tree == git.commit_tree(&meta, &repo.base_commit)?
                && record.repos.iter().any(|r| r.commit != r.base_commit)
            {
                continue;
            }
            if record.landed_repos.contains(&repo.repo_id)
                && git.is_ancestor(&meta, &commit, &tip)?
            {
                continue;
            }
            if repo.approval_origin.is_some() && !git.is_ancestor(&meta, &repo.base_commit, &tip)? {
                return Err(with_partial_context(Error::operational(
                    "land.base_not_landed",
                    format!(
                        "session base {} is not an ancestor of {pin} tip {tip}",
                        repo.base_commit
                    ),
                )));
            }
            if tip != commit && !git.is_ancestor(&meta, &tip, &commit)? {
                return Err(with_partial_context(Error::invariant(
                    "land.not_fast_forward",
                    format!("session commit {commit} does not descend from {tip} on {pin}"),
                )));
            }
            if let Some(source_tip) = git.primary_source_branch_tip(&meta, pin)?
                && source_tip != tip
                && source_tip != commit
                && !git.is_ancestor(&meta, &source_tip, &commit)?
            {
                return Err(with_partial_context(Error::invariant(
                    "land.not_fast_forward",
                    format!(
                        "local checkout moved {pin} to {source_tip}, which is not an ancestor of session commit {commit}"
                    ),
                )));
            }
            plans.push(LandPlan {
                repo_id: repo.repo_id.clone(),
                commit,
                tree,
                meta,
                pin: pin.clone(),
                tip,
            });
        }

        for plan in plans {
            if plan.tip != plan.commit {
                git.update_ref(
                    &plan.meta,
                    &format!("refs/heads/{}", plan.pin),
                    &plan.commit,
                    &plan.tip,
                )?;
            }
            let _lock = self.files.lock(id)?;
            let mut stored = self.files.read(id)?.ok_or_else(|| not_found(id))?;
            if let Some(entry) = stored
                .repos
                .iter_mut()
                .find(|entry| entry.repo_id == plan.repo_id)
            {
                entry.commit = plan.commit;
                entry.tree = plan.tree;
            }
            if !stored.landed_repos.contains(&plan.repo_id) {
                stored.landed_repos.push(plan.repo_id);
            }
            stored.updated_at = self.now();
            self.files.write(&stored)?;
            record = stored;
        }
        self.seal("land", &record, 0, json!({"repos": record.landed_repos}))?;
        self.cleanup(&record)?;
        Ok(record)
    }

    /// Remove every registration and root for a terminal session. Errors are
    /// collected into a `cleanup_pending` marker instead of being swallowed, so
    /// a later `recover` retries and a terminal state is never reported clean.
    pub(crate) fn cleanup(&self, record: &SessionRecord) -> Result<()> {
        self.cleanup_inner(record, false)
    }

    fn cleanup_inner(&self, record: &SessionRecord, keep_branch: bool) -> Result<()> {
        let id = SessionId::parse(record.id.clone())?;
        let mut failed: Option<Error> = None;
        match self.cas().lock_roots() {
            Ok(guard) => {
                if let Ok(root) = RootId::parse(format!("session-{}", record.id))
                    && let Err(error) = guard.release(&root)
                {
                    failed.get_or_insert(error);
                }
                if let Ok(fork_root) = RootId::parse(format!("session-fork-{}", record.id))
                    && let Err(error) = guard.release(&fork_root)
                {
                    failed.get_or_insert(error);
                }
                let snap_prefix = format!("session-snap-{}-", record.id);
                match guard.list_with_prefix(&snap_prefix) {
                    Ok(snap_roots) => {
                        for snap_root in snap_roots {
                            if let Err(error) = guard.release(&snap_root) {
                                failed.get_or_insert(error);
                            }
                        }
                    }
                    Err(error) => {
                        failed.get_or_insert(error);
                    }
                }
            }
            Err(error) => {
                failed.get_or_insert(error);
            }
        }
        let lease_repos: BTreeSet<&str> = record
            .repos
            .iter()
            .map(|repo| repo.repo_id.as_str())
            .collect();
        for repo_id in lease_repos {
            if let Err(error) = self.release_session_entries(&id, repo_id) {
                failed.get_or_insert(error);
            }
        }
        let git = self.git();
        let checkouts = self.workspaces().checkouts();
        let trash = self.home.path("state/trash");
        let snap_ref_prefix = format!("refs/xqua/snapshots/{}/", record.id);
        let fork_ref_prefix = format!("refs/xqua/forks/{}/", record.id);
        for repo in &record.repos {
            match CheckoutId::parse(repo.checkout_id.clone()) {
                Ok(checkout_id) => {
                    if let Err(error) = checkouts.remove(&checkout_id) {
                        failed.get_or_insert(error);
                    }
                }
                Err(error) => {
                    failed.get_or_insert(error);
                }
            }
            let path = PathBuf::from(&repo.worktree);
            if self.host.fs.metadata(&path).is_ok()
                && let Err(error) = xqua_os::trash(self.host.fs, &path, &trash)
            {
                failed.get_or_insert(error);
            }
            match RepoId::parse(repo.repo_id.clone()) {
                Ok(repo_id) => {
                    if let Ok(Some(meta)) = git.load_meta(&repo_id) {
                        if let Err(error) = git.delete_refs_with_prefix(&meta, &snap_ref_prefix) {
                            failed.get_or_insert(error);
                        }
                        if let Err(error) = git.delete_refs_with_prefix(&meta, &fork_ref_prefix) {
                            failed.get_or_insert(error);
                        }
                        if let Err(error) = git.prune(&meta) {
                            failed.get_or_insert(error);
                        }
                        if (!keep_branch || repo.commit == repo.base_commit)
                            && let Err(error) = git.delete_branch(&meta, &repo.branch)
                        {
                            failed.get_or_insert(error);
                        }
                    }
                }
                Err(error) => {
                    failed.get_or_insert(error);
                }
            }
        }
        if let Err(error) = self.files.remove_alloc(&id) {
            failed.get_or_insert(error);
        }
        let _ = self.files.remove_request(&id);
        match failed {
            Some(_error) => {
                self.files.write_cleanup_pending(&id)?;
                Ok(())
            }
            None => {
                let _ = self.files.remove_cleanup_pending(&id);
                Ok(())
            }
        }
    }

    fn detect_change(&self, id: &SessionId, record: &SessionRecord, error: &Error) -> Result<()> {
        self.prologue(id, SessionState::Active)?;
        self.epilogue(id, SessionState::Active, "session.change_detected")?;
        let _ = self.events().append(
            "session.change_detected",
            self.actor(id.as_str()),
            self.subject(record),
            json!({"reason": error.code}),
        );
        Ok(())
    }

    fn seal(&self, kind: &str, record: &SessionRecord, exit: i32, body: Value) -> Result<()> {
        let now = self.host.clock.wall_ms();
        let evidence = EvidenceBody {
            v: 1,
            kind: kind.to_string(),
            actor: self.actor(&record.id),
            subject: self.subject(record),
            command: CommandSpec {
                tool: "xqua".to_string(),
                argv: vec![format!("xqua session {kind}"), record.id.clone()],
                cwd: self.home.root().to_string_lossy().into_owned(),
            },
            inputs: json!({}),
            outputs: json!({}),
            exit,
            started_at: now,
            ended_at: now,
            body,
            proof: None,
        };
        self.evidence().append(evidence).map(|_| ())
    }

    fn validate_record(&self, record: &SessionRecord) -> Result<()> {
        if record.schema != 1 {
            return Err(Error::invariant(
                "session.record_corrupt",
                "unsupported session schema",
            ));
        }
        let id = SessionId::parse(record.id.clone()).map_err(|_| {
            Error::invariant(
                "session.record_corrupt",
                "session id is not 32 lowercase hex characters",
            )
        })?;
        if record.signing_required && record.trusted_keys.is_empty() {
            return Err(Error::invariant(
                "session.record_corrupt",
                "signing_required is true but trusted_keys is empty",
            ));
        }
        if let Some(forked) = &record.forked_from {
            SessionId::parse(forked.session_id.clone())
                .map_err(|error| Error::invariant("session.record_corrupt", error.message))?;
            if let Some(snap_id) = &forked.snapshot_id {
                SnapshotId::parse(snap_id.clone())
                    .map_err(|error| Error::invariant("session.record_corrupt", error.message))?;
            }
        }
        let prefix = format!("session/{}/{}", record.id, record.slug);
        for repo in &record.repos {
            if repo.branch != prefix {
                return Err(Error::invariant(
                    "session.record_corrupt",
                    format!("branch {} is not the session branch", repo.branch),
                ));
            }
            let path = PathBuf::from(&repo.worktree);
            if !path.starts_with(self.files.dir(&id)) {
                return Err(Error::invariant(
                    "session.record_corrupt",
                    format!(
                        "worktree {} is outside the session directory",
                        repo.worktree
                    ),
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn prologue(&self, id: &SessionId, target: SessionState) -> Result<()> {
        self.prologue_with(id, target, effects_for(target))
    }

    fn prologue_with(
        &self,
        id: &SessionId,
        target: SessionState,
        effects: Vec<Effect>,
    ) -> Result<()> {
        let _lock = self.files.lock(id)?;
        let record = self.files.read(id)?.ok_or_else(|| not_found(id))?;
        self.validate_record(&record)?;
        self.files.write_pending(
            id,
            &Pending {
                target,
                effects,
                started_at: self.now(),
            },
        )
    }

    pub(crate) fn epilogue(&self, id: &SessionId, target: SessionState, op: &str) -> Result<()> {
        let _lock = self.files.lock(id)?;
        let mut record = self.files.read(id)?.ok_or_else(|| not_found(id))?;
        record.state = target;
        record.updated_at = self.now();
        self.files.write(&record)?;
        self.step(&format!("{op}.3"))?;
        self.files.remove_pending(id)
    }

    fn begin(&self, op: &str, record: &SessionRecord) -> Result<()> {
        self.events()
            .append(
                &format!("{op}.requested"),
                self.actor(&record.id),
                self.subject(record),
                json!({}),
            )
            .map(|_| ())
            .map_err(|error| {
                Error::operational(
                    "event.append_failed",
                    format!("change aborted, requested event failed: {}", error.message),
                )
            })
    }

    fn finish(
        &self,
        op: &str,
        id: &SessionId,
        record: &SessionRecord,
        result: Result<()>,
    ) -> Result<()> {
        match result {
            Ok(()) => self.finish_ok(op, id),
            Err(error) => {
                if !is_crash(&error) {
                    let _lock = self.files.lock(id)?;
                    self.files.remove_pending(id)?;
                    self.finish_failed(op, record);
                }
                Err(error)
            }
        }
    }

    fn finish_ok(&self, op: &str, id: &SessionId) -> Result<()> {
        let record = self.load_sid(id)?;
        let data = if op == "session.gate" {
            json!({
                "high_risk_paths": record.listed_high_risk_paths(),
                "extra_approval_required": record.extra_approval_required(),
            })
        } else {
            json!({})
        };
        self.events()
            .append(
                &format!("{op}.completed"),
                self.actor(id.as_str()),
                self.subject(&record),
                data,
            )
            .map(|_| ())
            .map_err(|error| {
                Error::invariant(
                    "event.append_failed",
                    format!("change kept, event failed: {}", error.message),
                )
            })
    }

    fn finish_failed(&self, op: &str, record: &SessionRecord) {
        let _ = self.events().append(
            &format!("{op}.failed"),
            self.actor(&record.id),
            self.subject(record),
            json!({}),
        );
    }

    pub(crate) fn step(&self, point: &str) -> Result<()> {
        self.host.fp.check(point).map_err(Error::from_fault)
    }

    pub(crate) fn actor(&self, id: &str) -> Actor {
        Actor {
            user: std::env::var("USER").unwrap_or_else(|_| "unknown".to_string()),
            session: id.to_string(),
            role: "user".to_string(),
            tool: "xqua".to_string(),
        }
    }

    pub(crate) fn subject(&self, record: &SessionRecord) -> Subject {
        Subject {
            session: record.id.clone(),
            repos: record.subject_repos(),
        }
    }

    pub(crate) fn git(&self) -> Git<'a> {
        Git::new(self.home, self.host)
    }

    pub(crate) fn workspaces(&self) -> Workspaces<'a> {
        Workspaces::new(self.home, self.host)
    }

    pub(crate) fn events(&self) -> EventLog<'a> {
        EventLog::new(self.home, self.host)
    }

    fn evidence(&self) -> EvidenceLog<'a> {
        EvidenceLog::new(self.home, self.host)
    }

    fn cas(&self) -> Cas<'a> {
        Cas::new(self.home, self.host)
    }

    fn capture_fork_sources(
        &self,
        cas: &Cas<'_>,
        git: &Git<'_>,
        parent: &SessionRecord,
        from_snap_id: Option<&SnapshotId>,
    ) -> Result<Vec<ForkSource>> {
        let parent_repos = &parent.repos;

        if let Some(snap_id) = from_snap_id {
            let parent_sid = SessionId::parse(parent.id.clone())?;
            let snap = self.files.read_snapshot(&parent_sid, snap_id)?;
            if snap.session_id != parent.id {
                return Err(Error::invariant(
                    "session.snapshot_corrupt",
                    format!(
                        "snapshot {} belongs to session {}, not {}",
                        snap_id.as_str(),
                        snap.session_id,
                        parent.id
                    ),
                ));
            }
            let verified = build_restore_plan(cas, git, parent, &snap)?;
            let mut out = Vec::with_capacity(parent_repos.len());
            for repo in parent_repos {
                let (repo_snap, _) = verified
                    .iter()
                    .find(|(rs, _)| rs.repo_id == repo.repo_id)
                    .ok_or_else(|| {
                        Error::invariant(
                            "session.snapshot_corrupt",
                            format!("repo {} missing from snapshot {}", repo.repo_id, snap.id),
                        )
                    })?;
                out.push(ForkSource {
                    repo_id: repo.repo_id.clone(),
                    label: worktree_label(repo),
                    base_ref: repo.base_ref.clone(),
                    base_commit: repo.base_commit.clone(),
                    head_commit: repo_snap.head_commit.clone(),
                    overlay_tree: repo_snap.overlay_tree.clone(),
                    deleted: repo_snap.deleted.clone(),
                });
            }
            return Ok(out);
        }

        let mut out = Vec::with_capacity(parent_repos.len());
        for repo in parent_repos {
            let repo_snap = capture_repo_overlay(cas, git, self.host.fs, repo)?;
            out.push(ForkSource {
                repo_id: repo.repo_id.clone(),
                label: worktree_label(repo),
                base_ref: repo.base_ref.clone(),
                base_commit: repo.base_commit.clone(),
                head_commit: repo_snap.head_commit,
                overlay_tree: repo_snap.overlay_tree,
                deleted: repo_snap.deleted,
            });
        }
        Ok(out)
    }

    fn fork_inner(
        &self,
        new_id: &SessionId,
        parent: &SessionRecord,
        request: &ForkRequest,
        sources: &[ForkSource],
    ) -> Result<SessionRecord> {
        {
            let _lock = self.files.lock(new_id)?;
            self.files.write_pending(
                new_id,
                &Pending {
                    target: SessionState::Created,
                    effects: effects_for(SessionState::Created),
                    started_at: self.now(),
                },
            )?;
        }

        let branch = format!("session/{}/{}", new_id.as_str(), request.slug);
        let mut worktrees = Vec::with_capacity(sources.len());
        let mut tree_hashes = Vec::new();
        for src in sources {
            let wt_path = self.files.dir(new_id).join(&src.label);
            let path = wt_path.to_string_lossy().into_owned();
            if let Some(tree) = &src.overlay_tree {
                tree_hashes.push(tree.clone());
            }
            worktrees.push(AllocEntry {
                repo_id: src.repo_id.clone(),
                checkout_id: checkout_id(&src.repo_id, &path),
                path,
                branch: branch.clone(),
                base_ref: src.base_ref.clone(),
                base_commit: src.base_commit.clone(),
                start_commit: Some(src.head_commit.clone()),
                overlay_tree: src.overlay_tree.as_ref().map(|t| t.as_str().to_string()),
                deleted: src.deleted.clone(),
            });
        }
        let alloc = Alloc {
            created_at: self.now(),
            worktrees,
        };
        {
            let _lock = self.files.lock(new_id)?;
            self.files.write_alloc(new_id, &alloc)?;
        }

        let cas = self.cas();
        if !tree_hashes.is_empty() {
            let fork_root = RootId::parse(format!("session-fork-{}", new_id.as_str()))?;
            cas.retain_trees(&fork_root, &tree_hashes)?;
        }
        let git = self.git();
        for (idx, src) in sources.iter().enumerate() {
            let repo_id = RepoId::parse(src.repo_id.clone())?;
            let meta = git.open_meta(&repo_id)?;
            let fork_ref = format!("refs/xqua/forks/{}/{idx}", new_id.as_str());
            git.pin_ref(&meta, &fork_ref, &src.head_commit)?;
        }
        self.step("session.fork.1")?;

        let mut record = SessionRecord {
            schema: 1,
            id: new_id.as_str().to_string(),
            slug: request.slug.clone(),
            kind: SessionKind::Work,
            state: SessionState::Created,
            created_at: self.now(),
            updated_at: self.now(),
            workspace: parent.workspace.clone(),
            required_gates: parent.required_gates.clone(),
            protected_globs: parent.protected_globs.clone(),
            high_risk_globs: parent.high_risk_globs.clone(),
            law_globs: parent.law_globs.clone(),
            signing_required: parent.signing_required,
            trusted_keys: parent.trusted_keys.clone(),
            repos: Vec::new(),
            landed_repos: Vec::new(),
            reviewed: Vec::new(),
            forked_from: Some(ForkOrigin {
                session_id: parent.id.clone(),
                snapshot_id: request.from_snapshot.clone(),
            }),
            namespace: parent.namespace.clone(),
            label: None,
            queue_approvals: parent.queue_approvals,
        };
        {
            let _lock = self.files.lock(new_id)?;
            self.files.write(&record)?;
        }
        self.step("session.fork.2")?;
        self.step("session.fork.3")?;

        record.repos = self.materialize(&alloc)?;
        for repo in &mut record.repos {
            if let Some(parent_repo) = parent
                .repos
                .iter()
                .find(|item| item.repo_id == repo.repo_id)
            {
                repo.approval_origin = parent_repo.approval_origin.clone();
                repo.base_commit = parent_repo.base_commit.clone();
                repo.base_ref = parent_repo.base_ref.clone();
            }
        }

        let root = RootId::parse(format!("session-{}", new_id.as_str()))?;
        cas.retain(&root, &[])?;
        self.step("session.fork.4")?;

        {
            let _lock = self.files.lock(new_id)?;
            record.updated_at = self.now();
            self.files.write(&record)?;
            self.files.remove_pending(new_id)?;
            self.files.remove_alloc(new_id)?;
        }

        let _ = self.release_fork_pins(new_id, sources);
        Ok(record)
    }

    fn release_fork_pins(&self, id: &SessionId, sources: &[ForkSource]) -> Result<()> {
        if let Ok(fork_root) = RootId::parse(format!("session-fork-{}", id.as_str())) {
            match self.cas().release(&fork_root) {
                Ok(()) => {}
                Err(error) if error.code == "cas.no_root" => {}
                Err(error) => return Err(error),
            }
        }
        let git = self.git();
        let prefix = format!("refs/xqua/forks/{}/", id.as_str());
        for src in sources {
            if let Ok(repo_id) = RepoId::parse(src.repo_id.clone())
                && let Ok(Some(meta)) = git.load_meta(&repo_id)
            {
                git.delete_refs_with_prefix(&meta, &prefix)?;
            }
        }
        Ok(())
    }

    fn rollback_failed_fork(&self, new_id: &SessionId, sources: &[ForkSource]) -> Result<()> {
        let git = self.git();
        let checkouts = self.workspaces().checkouts();
        let trash = self.home.path("state/trash");
        if let Ok(Some(alloc)) = self.files.read_alloc(new_id) {
            for entry in &alloc.worktrees {
                if let Ok(cid) = CheckoutId::parse(entry.checkout_id.clone()) {
                    let _ = checkouts.remove(&cid);
                }
                let wt = PathBuf::from(&entry.path);
                if self.host.fs.metadata(&wt).is_ok() {
                    let _ = xqua_os::trash(self.host.fs, &wt, &trash);
                }
                if let Ok(repo_id) = RepoId::parse(entry.repo_id.clone())
                    && let Ok(Some(meta)) = git.load_meta(&repo_id)
                {
                    let _ = git.prune(&meta);
                    let _ = git.delete_branch(&meta, &entry.branch);
                }
            }
        }
        if let Ok(guard) = self.cas().lock_roots() {
            if let Ok(root) = RootId::parse(format!("session-{}", new_id.as_str())) {
                let _ = guard.release(&root);
            }
            if let Ok(fork_root) = RootId::parse(format!("session-fork-{}", new_id.as_str())) {
                let _ = guard.release(&fork_root);
            }
        }
        let _ = self.release_fork_pins(new_id, sources);
        self.files.trash_dir(new_id)
    }

    fn sweep_pending_new_orphans(&self, id: &SessionId) -> Result<()> {
        let cas = self.cas();
        let guard = cas.lock_roots()?;
        if let Ok(root) = RootId::parse(format!("session-{}", id.as_str())) {
            guard.release(&root)?;
        }
        if let Ok(fork_root) = RootId::parse(format!("session-fork-{}", id.as_str())) {
            guard.release(&fork_root)?;
        }
        let snap_prefix = format!("session-snap-{}-", id.as_str());
        for snap_root in guard.list_with_prefix(&snap_prefix)? {
            guard.release(&snap_root)?;
        }
        drop(guard);

        let git = self.git();
        let fork_ref_prefix = format!("refs/xqua/forks/{}/", id.as_str());
        let snap_ref_prefix = format!("refs/xqua/snapshots/{}/", id.as_str());
        for meta in git.list_metas()? {
            git.delete_refs_with_prefix(&meta, &fork_ref_prefix)?;
            git.delete_refs_with_prefix(&meta, &snap_ref_prefix)?;
        }
        Ok(())
    }

    fn sweep_session_orphans(&self, id: &SessionId, record: &SessionRecord) -> Result<()> {
        let clean_fork = record.state.is_terminal() || self.files.read_alloc(id)?.is_none();
        let cas = self.cas();
        let snap_prefix = format!("session-snap-{}-", id.as_str());
        {
            let guard = cas.lock_roots()?;
            for root in guard.list_with_prefix(&snap_prefix)? {
                let snap_id_str = &root.as_str()[snap_prefix.len()..];
                if !self.should_preserve_snapshot(id, snap_id_str) {
                    guard.release(&root)?;
                }
            }
            if clean_fork
                && let Ok(fork_root) = RootId::parse(format!("session-fork-{}", id.as_str()))
            {
                guard.release(&fork_root)?;
            }
        }

        let git = self.git();
        let snap_ref_prefix = format!("refs/xqua/snapshots/{}/", id.as_str());
        let fork_ref_prefix = format!("refs/xqua/forks/{}/", id.as_str());
        let metas: Vec<RepoMeta> = if record.repos.is_empty() {
            git.list_metas()?
        } else {
            let mut out = Vec::new();
            for repo in &record.repos {
                let repo_id = RepoId::parse(repo.repo_id.clone())?;
                if let Some(meta) = git.load_meta(&repo_id)? {
                    out.push(meta);
                }
            }
            out
        };
        for meta in &metas {
            for (full_ref, _oid) in git.list_refs_with_prefix(meta, &snap_ref_prefix)? {
                let snap_id_str = full_ref.strip_prefix(&snap_ref_prefix).unwrap_or("");
                if !snap_id_str.is_empty() && !self.should_preserve_snapshot(id, snap_id_str) {
                    git.delete_ref(meta, &full_ref)?;
                }
            }
            if clean_fork {
                git.delete_refs_with_prefix(meta, &fork_ref_prefix)?;
            }
        }
        Ok(())
    }

    fn should_preserve_snapshot(&self, id: &SessionId, snap_id_str: &str) -> bool {
        let Ok(snap_id) = SnapshotId::parse(snap_id_str.to_string()) else {
            return false;
        };
        if self.files.snapshot_exists(id, &snap_id) {
            return true;
        }
        if self
            .host
            .fs
            .metadata(&self.files.snapshot_inflight_lock_path(id, &snap_id))
            .is_ok()
            && matches!(
                self.files.try_lock_snapshot_inflight(id, &snap_id),
                Ok(None)
            )
        {
            return true;
        }
        self.files.snapshot_exists(id, &snap_id)
    }

    pub(crate) fn now(&self) -> String {
        self.host.clock.wall_ms().to_string()
    }
}

struct ForkSource {
    repo_id: String,
    label: String,
    base_ref: String,
    base_commit: String,
    head_commit: String,
    overlay_tree: Option<TreeHash>,
    deleted: Vec<String>,
}

pub(crate) fn worktree_label(repo: &RepoRecord) -> String {
    Path::new(&repo.worktree)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("repo-{}", &repo.repo_id[..8]))
}

fn build_restore_plan(
    cas: &Cas<'_>,
    git: &Git<'_>,
    record: &SessionRecord,
    snap: &SessionSnapshot,
) -> Result<Vec<(RepoSnapshot, Vec<OverlayEntry>)>> {
    if snap.repos.len() != record.repos.len() {
        return Err(Error::invariant(
            "session.snapshot_corrupt",
            format!(
                "snapshot {} has {} repos, expected {}",
                snap.id,
                snap.repos.len(),
                record.repos.len()
            ),
        ));
    }
    let mut sorted_record_repos = record.repos.clone();
    sorted_record_repos.sort_by(|a, b| a.repo_id.cmp(&b.repo_id));
    let mut seen_repos = BTreeSet::new();
    let mut plan = Vec::with_capacity(sorted_record_repos.len());
    for repo in &sorted_record_repos {
        let repo_snap = snap
            .repos
            .iter()
            .find(|candidate| candidate.repo_id == repo.repo_id)
            .ok_or_else(|| {
                Error::invariant(
                    "session.snapshot_corrupt",
                    format!("snapshot {} is missing repo {}", snap.id, repo.repo_id),
                )
            })?
            .clone();
        if !seen_repos.insert(repo_snap.repo_id.clone()) {
            return Err(Error::invariant(
                "session.snapshot_corrupt",
                format!(
                    "snapshot {} has duplicate repo {}",
                    snap.id, repo_snap.repo_id
                ),
            ));
        }
        let entries = verify_repo_snapshot_preflight(cas, git, &repo_snap)?;
        plan.push((repo_snap, entries));
    }
    Ok(plan)
}

fn glob_set(values: &[String]) -> BTreeSet<&str> {
    values.iter().map(String::as_str).collect()
}

fn canonical_trusted_keys(keys: &[TrustedKey]) -> Vec<(&str, &str, &str)> {
    let mut out: Vec<(&str, &str, &str)> = keys
        .iter()
        .map(|key| (key.id.as_str(), key.public.as_str(), key.label.as_str()))
        .collect();
    out.sort();
    out
}

fn clear_high_risk(record: &mut SessionRecord) {
    for repo in &mut record.repos {
        repo.high_risk_paths.clear();
    }
}

fn repo_label(meta: &RepoMeta, used: &BTreeSet<String>) -> String {
    let value = meta
        .primary_source
        .as_ref()
        .and_then(|source_id| {
            meta.sources
                .iter()
                .find(|source| &source.source_id == source_id)
        })
        .map(|source| source.value.as_str())
        .unwrap_or("");
    let candidate = value.rsplit(['/', '\\']).next().unwrap_or("");
    let mut label: String = candidate
        .chars()
        .map(|ch| {
            let lower = ch.to_ascii_lowercase();
            if lower.is_ascii_alphanumeric() || matches!(lower, '.' | '_' | '-') {
                lower
            } else {
                '-'
            }
        })
        .collect();
    if let Some(stripped) = label.strip_suffix(".git") {
        label = stripped.to_string();
    }
    label = label.trim_matches('-').to_string();
    if label.is_empty() || label == "." || label == ".." {
        label = format!("repo-{}", &meta.repo_id[..8]);
    }
    if used.contains(&label) {
        label = format!("{label}-{}", &meta.repo_id[..8]);
    }
    label
}

fn invalid_transition(record: &SessionRecord, event: &str) -> Error {
    Error::invariant(
        "session.invalid_transition",
        format!(
            "session {} in state {} cannot {event}",
            record.id,
            record.state.as_str()
        ),
    )
}

pub(crate) fn not_found(id: impl std::fmt::Display) -> Error {
    Error::usage("session.not_found", format!("session {id} does not exist"))
}

fn gates_changed(gate: &str) -> Error {
    Error::usage(
        "land.gates_changed",
        format!(
            "required gate {gate} no longer matches the gated declaration; restore its settings, or run and approve it again"
        ),
    )
}

fn stale_gate(worktree: &str) -> Error {
    Error::usage(
        "land.stale_gate",
        format!("worktree {worktree} moved after gating; re-gate the session"),
    )
}

fn cleanup_pending_error() -> Error {
    Error::new(
        "session.cleanup_pending",
        4,
        "cleanup is incomplete; run session recover",
    )
}

fn is_change(error: &Error) -> bool {
    matches!(
        error.code.as_str(),
        "land.stale_gate" | "session.dirty_worktree"
    )
}

fn is_crash(error: &Error) -> bool {
    error.code == "os.failpoint_crash"
}
