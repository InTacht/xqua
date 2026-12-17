//! Merge queue lanes on the lease registry.
//!
//! One lane per `(repo_id, pin)`. Entries rebase only onto a path-disjoint
//! predecessor, then land FIFO when `tip == spec_base`. Rank 75 is never held
//! across git, and the only lock held across a rebase or a gate handoff is the
//! unranked `sessions/<id>/queue.lock` drive lock.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use serde_json::{Map, Value, json};
use xqua_git::{Git, GitRef, GitStore, RebaseOutcome, RepoId, RepoMeta, validate_oid};
use xqua_os::{Error, LockHandle, LockMode, Result, try_lock_with};

use crate::{
    lease::{Registry, holder_stale, next_epoch, not_enqueued},
    model::{
        ApprovalOrigin, SessionId, SessionKind, SessionNamespace, SessionRecord, SessionState,
        validate_slug,
    },
    session::Sessions,
};

/// Entries in one repository, tombstones included.
pub const MAX_QUEUE_PER_REPO: usize = 64;
/// Live positions at or past this index wait instead of rebasing.
pub const MAX_SPECULATIVE_DEPTH: usize = 4;
/// Sum of listed intent path bytes. Over the cap the intent is `All`.
pub const MAX_INTENT_BYTES: usize = 262_144;
/// One listed intent path.
pub const MAX_INTENT_PATH_BYTES: usize = 4096;
/// Listed intent paths. Over the cap the intent is `All`.
pub const MAX_INTENT_PATHS: usize = 4096;
/// Stored eject reason, bytes.
pub const MAX_EJECT_REASON_BYTES: usize = 64;

/// Debug and test guard: git and a `RunGates` handoff hold no ranked lock.
pub(crate) fn assert_no_ranked_lock() {
    debug_assert!(
        xqua_os::held_ranks().is_empty(),
        "a ranked lock is held across git or a gate handoff"
    );
}

/// The commits a phase needs. Combinations that cannot occur do not parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueuePhase {
    /// Waiting for a predecessor or for its own rebase.
    Waiting,
    /// Rebase written, git not yet adopted.
    Rebasing { from: String, onto: String },
    /// Rebased; the caller runs the required gates at `head`.
    Gating { base: String, head: String },
    /// Gates passed and an approval is still missing.
    Approval { base: String, head: String },
    /// Ready to land once this entry is the lane head and `base == tip`.
    Ready { base: String, head: String },
    /// Tombstone. A later `enter` takes a new seq.
    Ejected { reason: String },
}

impl QueuePhase {
    /// Wire spelling.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Rebasing { .. } => "rebasing",
            Self::Gating { .. } => "gating",
            Self::Approval { .. } => "approval",
            Self::Ready { .. } => "ready",
            Self::Ejected { .. } => "ejected",
        }
    }

    fn is_ejected(&self) -> bool {
        matches!(self, Self::Ejected { .. })
    }

    fn head(&self) -> Option<&str> {
        match self {
            Self::Gating { head, .. } | Self::Approval { head, .. } | Self::Ready { head, .. } => {
                Some(head)
            }
            _ => None,
        }
    }

    fn base(&self) -> Option<&str> {
        match self {
            Self::Gating { base, .. } | Self::Approval { base, .. } | Self::Ready { base, .. } => {
                Some(base)
            }
            _ => None,
        }
    }
}

/// One lane entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueEntry {
    /// Holder.
    pub session_id: SessionId,
    /// Holder slug.
    pub slug: String,
    /// Holder namespace. Lanes are not split by it.
    pub namespace: SessionNamespace,
    /// Workspace branch pin.
    pub pin: String,
    /// Lane order. Unique per pin and `<= epoch`.
    pub seq: u64,
    /// Phase and the commits it carries.
    pub phase: QueuePhase,
}

/// A listed entry plus its place in the live lane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueView {
    /// Repository id.
    pub repo_id: String,
    /// Zero-based index among live entries on this pin. `None` for a tombstone.
    pub position: Option<usize>,
    /// The entry.
    pub entry: QueueEntry,
    /// Holder record missing or terminal.
    pub stale: bool,
}

/// `queue_ls` filter. Empty fields list everything.
#[derive(Clone, Debug, Default)]
pub struct QueueFilter {
    /// Keep one namespace.
    pub namespace: Option<SessionNamespace>,
    /// Keep one repository.
    pub repo_id: Option<String>,
    /// Keep one session.
    pub session: Option<SessionId>,
}

/// Which lane heads `queue_step` may land for a blocked caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelpLand {
    /// Any other admitted head.
    Any,
    /// Only a head in this namespace.
    Namespace(SessionNamespace),
    /// Do not land anyone else.
    Off,
}

/// A required gate that exited non-zero on the rebased head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateFailure {
    /// Gate name.
    pub gate: String,
    /// Process exit.
    pub exit: i32,
}

/// One step of the caller's entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueStep {
    /// A predecessor has not published a head, or this entry is past the depth cap.
    Waiting { ahead: SessionId, position: usize },
    /// The caller runs these gates at `head` with no ranked lock held.
    RunGates { head: String, gates: Vec<String> },
    /// Rebased and waiting for an approval of this head.
    AwaitingApproval { head: String },
    /// Ready, not the landable head yet.
    Ready { head: String, position: usize },
    /// This entry landed and left the lane.
    Landed { commit: String },
    /// The lane changed under us. No side effects.
    Retry,
}

/// Held unranked drive lock. Required by `queue_step` and `queue_gated`.
pub struct QueueDrive {
    session_id: SessionId,
    _guard: Box<dyn LockHandle>,
}

impl QueueDrive {
    /// The session this drive excludes.
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }
}

#[derive(Clone, Debug)]
struct Snapshot {
    entry: QueueEntry,
    pred: Option<QueueEntry>,
}

impl Sessions<'_> {
    /// Enqueue a gated single-repo work session at the back of its pin lane.
    pub fn queue_enter(&self, id: &str) -> Result<QueueView> {
        let id = SessionId::parse(id.to_string())?;
        let mut record;
        let repo_id = {
            let _session = self.files.lock(&id)?;
            record = self.load_sid(&id)?;
            if record.kind != SessionKind::Work
                || record.state != SessionState::Gated
                || self.files.read_pending(&id)?.is_some()
            {
                return Err(bad_state(&record));
            }
            if record.repos.len() != 1 {
                return Err(Error::usage(
                    "queue.multi_repo_unsupported",
                    "the merge queue accepts a single-repo session",
                ));
            }
            let repo_id = record.repos[0].repo_id.clone();
            let workspace = self.workspaces().load(&record.workspace)?;
            let member = workspace.member(&repo_id).ok_or_else(|| {
                Error::invariant(
                    "session.repo_not_member",
                    format!("{repo_id} is no longer a member of {}", workspace.name),
                )
            })?;
            if member.pin.starts_with("commit:") {
                return Err(Error::invariant(
                    "land.pin_not_branch",
                    format!("member {} is pinned to a commit, not a branch", member.repo),
                ));
            }
            GitRef::parse(member.pin.clone())?;
            let verified = self.verify_gates(&record, &workspace, approval_floor(&record), false);
            if let Err(error) = &verified
                && error.code == "land.queue_policy_changed"
            {
                return Err(error.clone());
            }
            if verified.is_ok() && record.repos[0].approval_origin.is_none() {
                let base_commit = record.repos[0].base_commit.clone();
                let commit = record.repos[0].commit.clone();
                let tree = record.repos[0].tree.clone();
                record.repos[0].approval_origin = Some(ApprovalOrigin {
                    base_commit,
                    commit,
                    tree,
                });
                record.updated_at = self.now();
                self.files.write(&record)?;
            }
            repo_id
        };
        let pin = {
            let workspace = self.workspaces().load(&record.workspace)?;
            workspace
                .member(&repo_id)
                .map(|member| member.pin.clone())
                .unwrap_or_default()
        };
        self.host
            .fs
            .create_dir_all(&self.leases_dir())
            .map_err(|error| Error::from_io("lease.dir", error))?;
        let view = {
            let _registry = self.lock_registry(&repo_id)?;
            let mut registry = self.open_registry(&repo_id)?;
            if registry.enqueued(&id) {
                return Ok(self.view_of(&repo_id, &registry, &id));
            }
            let replacing = registry
                .queue
                .iter()
                .any(|entry| entry.session_id == id && entry.phase.is_ejected());
            if !replacing && registry.queue.len() >= MAX_QUEUE_PER_REPO {
                return Err(Error::operational(
                    "queue.full",
                    format!("a repository holds at most {MAX_QUEUE_PER_REPO} queue entries"),
                ));
            }
            registry.queue.retain(|entry| entry.session_id != id);
            registry.epoch = next_epoch(&repo_id, registry.epoch)?;
            registry.queue.push(QueueEntry {
                session_id: id.clone(),
                slug: record.slug.clone(),
                namespace: record.namespace.clone(),
                pin: pin.clone(),
                seq: registry.epoch,
                phase: QueuePhase::Waiting,
            });
            self.write_registry(&repo_id, &mut registry)?;
            self.step("session.queue.enter.1")?;
            self.view_of(&repo_id, &registry, &id)
        };
        self.emit(
            "session.queue.entered",
            &record,
            json!({"repo_id": repo_id, "pin": pin, "seq": view.entry.seq}),
        )?;
        Ok(view)
    }

    /// Drop this session's lane entry. A held drive lock is `queue.busy`.
    pub fn queue_leave(&self, id: &str) -> Result<QueueView> {
        let id = SessionId::parse(id.to_string())?;
        let record = self.load_sid(&id)?;
        let repo_id = single_repo(&record)?.repo_id.clone();
        let Some(registry) = self.read_registry(&repo_id)? else {
            return Err(not_enqueued(&id));
        };
        if !registry.queue.iter().any(|entry| entry.session_id == id) {
            return Err(not_enqueued(&id));
        }
        let _drive = self.drive_of(&id)?.ok_or_else(|| busy(&id))?;
        let _registry = self.lock_registry(&repo_id)?;
        let Some(mut registry) = self.read_registry(&repo_id)? else {
            return Err(not_enqueued(&id));
        };
        let Some(existing) = registry
            .queue
            .iter()
            .find(|entry| entry.session_id == id)
            .cloned()
        else {
            return Err(not_enqueued(&id));
        };
        let view = self.view_of(&repo_id, &registry, &id);
        registry.queue.retain(|entry| entry.session_id != id);
        registry.epoch = next_epoch(&repo_id, registry.epoch)?;
        self.write_registry(&repo_id, &mut registry)?;
        let _ = existing;
        Ok(view)
    }

    /// Lock-free listing.
    pub fn queue_ls(&self, filter: &QueueFilter) -> Result<Vec<QueueView>> {
        let repo_ids = match &filter.repo_id {
            Some(repo_id) => vec![RepoId::parse(repo_id.clone())?.as_str().to_string()],
            None => self.registry_ids()?,
        };
        let mut liveness = std::collections::BTreeMap::new();
        let mut out = Vec::new();
        for repo_id in repo_ids {
            let Some(registry) = self.read_registry(&repo_id)? else {
                continue;
            };
            for entry in &registry.queue {
                if filter
                    .namespace
                    .as_ref()
                    .is_some_and(|namespace| *namespace != entry.namespace)
                    || filter
                        .session
                        .as_ref()
                        .is_some_and(|session| *session != entry.session_id)
                {
                    continue;
                }
                let position = if entry.phase.is_ejected() {
                    None
                } else {
                    Some(live_index(&registry, &entry.pin, &entry.session_id))
                };
                out.push(QueueView {
                    repo_id: repo_id.clone(),
                    position,
                    entry: entry.clone(),
                    stale: holder_stale(&self.files, &mut liveness, &entry.session_id),
                });
            }
        }
        Ok(out)
    }

    /// Try the unranked drive lock. `None` means busy.
    pub fn queue_drive(&self, id: &str) -> Result<Option<QueueDrive>> {
        let id = SessionId::parse(id.to_string())?;
        self.load_sid(&id)?;
        self.drive_of(&id)
    }

    /// Advance `drive`'s entry one step. `help` may land the lane head first.
    pub fn queue_step(
        &self,
        drive: &QueueDrive,
        help: &HelpLand,
    ) -> Result<(QueueStep, Option<SessionId>)> {
        let id = drive.session_id.clone();
        let record = self.load_sid(&id)?;
        let repo = single_repo(&record)?.clone();
        let (pin, mut snap) = self.lane_snap(&repo.repo_id, &id)?;
        if let QueuePhase::Ejected { reason } = &snap.entry.phase {
            return Err(with_code(
                reason.as_str(),
                format!("session {id} was ejected ({reason})"),
            ));
        }
        let git = self.git();
        let meta = git.open_meta(&RepoId::parse(repo.repo_id.clone())?)?;
        let tip = match branch_tip(&git, &meta, &pin)? {
            Some(tip) => tip,
            None => {
                return self
                    .eject(
                        &record,
                        &repo.repo_id,
                        &snap,
                        "land.pin_missing",
                        &pin_missing(&pin, &repo.repo_id),
                    )
                    .map(|step| (step, None));
            }
        };
        let helped = self.help_land(&record, &repo.repo_id, &pin, &tip, &id, help)?;
        if self.read_registry(&repo.repo_id)?.is_none() {
            return Err(not_enqueued(&id));
        }
        snap = self.lane_snap(&repo.repo_id, &id)?.1;
        if let QueuePhase::Ejected { reason } = &snap.entry.phase {
            return Err(with_code(
                reason.as_str(),
                format!("session {id} was ejected ({reason})"),
            ));
        }
        if let QueuePhase::Rebasing { from, onto } = snap.entry.phase.clone() {
            let step = self.recover_rebase(&record, &repo, &meta, &snap, &from, &onto)?;
            return Ok((step, helped));
        }
        let record = self.load_sid(&id)?;
        let repo = single_repo(&record)?.clone();
        let live = live_entries(
            &self.read_registry(&repo.repo_id)?.unwrap_or_default(),
            &pin,
        );
        let Some(position) = live.iter().position(|entry| entry.session_id == id) else {
            return Err(not_enqueued(&id));
        };
        let desired = desired_base(&live, position, &tip);
        let Some(desired) = desired else {
            let ahead = live[position.saturating_sub(1)].session_id.clone();
            return Ok((QueueStep::Waiting { ahead, position }, helped));
        };
        let step = self.dispatch(&record, &repo, &meta, &snap, &desired, position, &tip)?;
        if matches!(step, QueueStep::RunGates { .. }) {
            assert_no_ranked_lock();
        }
        Ok((step, helped))
    }

    /// Record the result of the gates `queue_step` asked the caller to run.
    pub fn queue_gated(
        &self,
        drive: &QueueDrive,
        head: &str,
        failure: Option<GateFailure>,
    ) -> Result<QueueStep> {
        let id = drive.session_id.clone();
        let record = self.load_sid(&id)?;
        let repo = single_repo(&record)?.clone();
        let snap = self.lane_snap(&repo.repo_id, &id)?.1;
        let (base, phase_head) = match &snap.entry.phase {
            QueuePhase::Gating { base, head } => (base.clone(), head.clone()),
            QueuePhase::Ejected { reason } => {
                return Err(with_code(
                    reason.as_str(),
                    format!("session {id} was ejected ({reason})"),
                ));
            }
            _ => {
                return self.eject(
                    &record,
                    &repo.repo_id,
                    &snap,
                    "queue.session_moved",
                    &moved(&id),
                );
            }
        };
        if phase_head != head {
            return self.eject(
                &record,
                &repo.repo_id,
                &snap,
                "queue.session_moved",
                &moved(&id),
            );
        }
        let git = self.git();
        let (commit, _) = clean_head(&git, &repo)?;
        if commit != head {
            return self.eject(
                &record,
                &repo.repo_id,
                &snap,
                "queue.session_moved",
                &moved(&id),
            );
        }
        if let Some(failure) = failure {
            let error = Error::operational(
                "queue.gate_failed",
                format!("gate {} exited {}", failure.gate, failure.exit),
            )
            .with_detail_list("gate", vec![failure.gate])
            .with_detail_list("exit", vec![failure.exit.to_string()]);
            return self.eject(&record, &repo.repo_id, &snap, "queue.gate_failed", &error);
        }
        match self.gate(id.as_str()) {
            Ok(_) => self.commit_phase(
                &repo.repo_id,
                &snap,
                QueuePhase::Ready {
                    base,
                    head: head.to_string(),
                },
                &record,
                QueueStep::Ready {
                    head: head.to_string(),
                    position: 0,
                },
            ),
            Err(error) if error.code == "session.invalid_transition" => {
                let current = self.load_sid(&id)?;
                if current.state == SessionState::Gated && single_repo(&current)?.commit == head {
                    self.commit_phase(
                        &repo.repo_id,
                        &snap,
                        QueuePhase::Ready {
                            base,
                            head: head.to_string(),
                        },
                        &current,
                        QueueStep::Ready {
                            head: head.to_string(),
                            position: 0,
                        },
                    )
                } else {
                    self.eject(&record, &repo.repo_id, &snap, &error.code, &error)
                }
            }
            Err(error) if error.code == "record.approval_missing" => self.commit_phase(
                &repo.repo_id,
                &snap,
                QueuePhase::Approval {
                    base,
                    head: head.to_string(),
                },
                &record,
                QueueStep::AwaitingApproval {
                    head: head.to_string(),
                },
            ),
            Err(error) => self.eject(&record, &repo.repo_id, &snap, &error.code, &error),
        }
    }

    fn drive_of(&self, id: &SessionId) -> Result<Option<QueueDrive>> {
        let path = self.files.dir(id).join("queue.lock");
        let guard = try_lock_with(self.host.fs, &path, LockMode::Exclusive)?;
        Ok(guard.map(|guard| QueueDrive {
            session_id: id.clone(),
            _guard: guard,
        }))
    }

    fn lane_snap(&self, repo_id: &str, id: &SessionId) -> Result<(String, Snapshot)> {
        let Some(registry) = self.read_registry(repo_id)? else {
            return Err(not_enqueued(id));
        };
        let Some(entry) = registry
            .queue
            .iter()
            .find(|entry| entry.session_id == *id)
            .cloned()
        else {
            return Err(not_enqueued(id));
        };
        let pred = predecessor(&registry, &entry).cloned();
        Ok((entry.pin.clone(), Snapshot { entry, pred }))
    }

    fn view_of(&self, repo_id: &str, registry: &Registry, id: &SessionId) -> QueueView {
        let entry = registry
            .queue
            .iter()
            .find(|entry| entry.session_id == *id)
            .cloned()
            .expect("entry");
        let position = if entry.phase.is_ejected() {
            None
        } else {
            Some(live_index(registry, &entry.pin, id))
        };
        let mut liveness = std::collections::BTreeMap::new();
        let stale = holder_stale(&self.files, &mut liveness, id);
        QueueView {
            repo_id: repo_id.to_string(),
            position,
            entry,
            stale,
        }
    }

    fn help_land(
        &self,
        record: &SessionRecord,
        repo_id: &str,
        pin: &str,
        tip: &str,
        self_id: &SessionId,
        help: &HelpLand,
    ) -> Result<Option<SessionId>> {
        let Some(registry) = self.read_registry(repo_id)? else {
            return Ok(None);
        };
        let live = live_entries(&registry, pin);
        let Some(head) = live.first() else {
            return Ok(None);
        };
        if head.session_id == *self_id || !admits(help, head) {
            return Ok(None);
        }
        let QueuePhase::Ready { base, .. } = &head.phase else {
            return Ok(None);
        };
        if base != tip {
            return Ok(None);
        }
        let helped = head.session_id.clone();
        let Some(drive) = self.drive_of(&helped)? else {
            return Ok(None);
        };
        let snap = match self.lane_snap(repo_id, &helped) {
            Ok(snap) => snap.1,
            Err(_) => return Ok(None),
        };
        let still = matches!(&snap.entry.phase, QueuePhase::Ready { base, .. } if base == tip);
        if !still {
            return Ok(None);
        }
        let helped_record = self.load_sid(&helped)?;
        match self.land_inner(helped.as_str(), true) {
            Ok(_) => {
                let _ = drive;
                Ok(Some(helped))
            }
            Err(error) => {
                if error.code == "session.cleanup_pending" {
                    return Err(error);
                }
                if self.read_registry(repo_id)?.is_some_and(|registry| {
                    registry
                        .queue
                        .iter()
                        .any(|entry| entry.session_id == helped)
                }) {
                    self.apply_land_error(&helped_record, repo_id, &snap, error)?;
                }
                let _ = (record, drive);
                Ok(Some(helped))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &self,
        record: &SessionRecord,
        repo: &crate::model::RepoRecord,
        meta: &RepoMeta,
        snap: &Snapshot,
        desired: &str,
        position: usize,
        tip: &str,
    ) -> Result<QueueStep> {
        let repo_id = &repo.repo_id;
        match &snap.entry.phase {
            QueuePhase::Ready { base, head }
                if base == desired && position == 0 && desired == tip =>
            {
                self.land_head(record, repo_id, snap, head)
            }
            QueuePhase::Ready { base, head } if base == desired => Ok(QueueStep::Ready {
                head: head.clone(),
                position,
            }),
            QueuePhase::Gating { base, head } if base == desired => Ok(QueueStep::RunGates {
                head: head.clone(),
                gates: record.required_gates.clone(),
            }),
            QueuePhase::Approval { base, head } if base == desired => {
                self.poll_approval(record, repo_id, snap, base, head)
            }
            QueuePhase::Waiting
                if record.state == SessionState::Gated
                    && record.repos[0].base_commit == desired =>
            {
                let head = record.repos[0].commit.clone();
                self.commit_phase(
                    repo_id,
                    snap,
                    QueuePhase::Ready {
                        base: desired.to_string(),
                        head: head.clone(),
                    },
                    record,
                    QueueStep::Ready { head, position },
                )
            }
            QueuePhase::Ejected { .. } => Err(with_code(
                "queue.session_moved",
                format!("session {} was ejected", record.id),
            )),
            _ => self.begin_rebase(record, repo, meta, snap, desired),
        }
    }

    fn land_head(
        &self,
        record: &SessionRecord,
        repo_id: &str,
        snap: &Snapshot,
        head: &str,
    ) -> Result<QueueStep> {
        match self.land_inner(record.id.as_str(), true) {
            Ok(landed) => {
                let commit = landed
                    .repos
                    .first()
                    .map(|repo| repo.commit.clone())
                    .unwrap_or_else(|| head.to_string());
                Ok(QueueStep::Landed { commit })
            }
            Err(error) if error.code == "session.cleanup_pending" => Err(error),
            Err(error) => {
                if self.read_registry(repo_id)?.is_some_and(|registry| {
                    registry
                        .queue
                        .iter()
                        .any(|entry| entry.session_id == snap.entry.session_id)
                }) {
                    self.apply_land_error(record, repo_id, snap, error)
                } else {
                    Err(error)
                }
            }
        }
    }

    fn apply_land_error(
        &self,
        record: &SessionRecord,
        repo_id: &str,
        snap: &Snapshot,
        error: Error,
    ) -> Result<QueueStep> {
        let head = snap.entry.phase.head().unwrap_or("").to_string();
        let base = snap.entry.phase.base().unwrap_or("").to_string();
        match error.code.as_str() {
            "record.approval_missing"
            | "record.approvals_insufficient"
            | "session.high_risk_approval_missing" => self.commit_phase(
                repo_id,
                snap,
                QueuePhase::Approval {
                    base,
                    head: head.clone(),
                },
                record,
                QueueStep::AwaitingApproval { head },
            ),
            "land.not_fast_forward" | "land.base_not_landed" => {
                if !self.write_phase(repo_id, snap, QueuePhase::Waiting, record)? {
                    return Ok(QueueStep::Retry);
                }
                Ok(QueueStep::Retry)
            }
            _ => self.eject(record, repo_id, snap, &error.code, &error),
        }
    }

    fn poll_approval(
        &self,
        record: &SessionRecord,
        repo_id: &str,
        snap: &Snapshot,
        base: &str,
        head: &str,
    ) -> Result<QueueStep> {
        let current = self.load_sid(&snap.entry.session_id)?;
        if current.state == SessionState::Active {
            return match self.gate(current.id.as_str()) {
                Ok(_) => self.commit_phase(
                    repo_id,
                    snap,
                    QueuePhase::Ready {
                        base: base.to_string(),
                        head: head.to_string(),
                    },
                    &current,
                    QueueStep::Ready {
                        head: head.to_string(),
                        position: 0,
                    },
                ),
                Err(error) if error.code == "record.approval_missing" => {
                    Ok(QueueStep::AwaitingApproval {
                        head: head.to_string(),
                    })
                }
                Err(error) if error.code == "session.invalid_transition" => self.commit_phase(
                    repo_id,
                    snap,
                    QueuePhase::Ready {
                        base: base.to_string(),
                        head: head.to_string(),
                    },
                    &self.load_sid(&snap.entry.session_id)?,
                    QueueStep::Ready {
                        head: head.to_string(),
                        position: 0,
                    },
                ),
                Err(error) => self.eject(&current, repo_id, snap, &error.code, &error),
            };
        }
        if current.state == SessionState::Gated {
            let workspace = self.workspaces().load(&current.workspace)?;
            assert_no_ranked_lock();
            return match self.verify_gates(&current, &workspace, approval_floor(&current), true) {
                Ok(_) => self.commit_phase(
                    repo_id,
                    snap,
                    QueuePhase::Ready {
                        base: base.to_string(),
                        head: head.to_string(),
                    },
                    &current,
                    QueueStep::Ready {
                        head: head.to_string(),
                        position: 0,
                    },
                ),
                Err(error) if error.code == "record.approval_missing" => {
                    Ok(QueueStep::AwaitingApproval {
                        head: head.to_string(),
                    })
                }
                Err(error) => self.eject(&current, repo_id, snap, &error.code, &error),
            };
        }
        let _ = record;
        self.eject(
            &current,
            repo_id,
            snap,
            "queue.session_moved",
            &moved(&current.id),
        )
    }

    fn begin_rebase(
        &self,
        record: &SessionRecord,
        repo: &crate::model::RepoRecord,
        meta: &RepoMeta,
        snap: &Snapshot,
        onto: &str,
    ) -> Result<QueueStep> {
        if self.files.read_pending(&snap.entry.session_id)?.is_some() {
            return Ok(QueueStep::Retry);
        }
        if !matches!(record.state, SessionState::Gated | SessionState::Active) {
            return self.eject(
                record,
                &repo.repo_id,
                snap,
                "queue.session_moved",
                &moved(&record.id),
            );
        }
        let git = self.git();
        let (commit, tree) = match clean_head(&git, repo) {
            Ok(head) => head,
            Err(error) => {
                return self.eject(record, &repo.repo_id, snap, &error.code, &error);
            }
        };
        if commit != repo.commit {
            return self.eject(
                record,
                &repo.repo_id,
                snap,
                "queue.session_moved",
                &moved(&record.id),
            );
        }
        let session_paths = diff_paths(&git, meta, &repo.base_commit, &repo.commit)?;
        let upstream = diff_paths(&git, meta, &repo.base_commit, onto)?;
        let overlap = folded_overlap(&session_paths, &upstream);
        if !overlap.is_empty() {
            let error = Error::operational(
                "queue.overlap",
                format!("{} path(s) overlap the rebase upstream", overlap.len()),
            )
            .with_detail_list("paths", overlap);
            return self.eject(record, &repo.repo_id, snap, "queue.overlap", &error);
        }
        if !self.write_phase(
            &repo.repo_id,
            snap,
            QueuePhase::Rebasing {
                from: repo.commit.clone(),
                onto: onto.to_string(),
            },
            record,
        )? {
            return Ok(QueueStep::Retry);
        }
        self.step("session.queue.rebase.1")?;
        let fresh = self.lane_snap(&repo.repo_id, &snap.entry.session_id)?.1;
        self.rebase_git(
            record,
            repo,
            meta,
            &fresh,
            &repo.base_commit,
            &commit,
            &tree,
            onto,
        )
    }

    fn recover_rebase(
        &self,
        record: &SessionRecord,
        repo: &crate::model::RepoRecord,
        meta: &RepoMeta,
        snap: &Snapshot,
        from: &str,
        onto: &str,
    ) -> Result<QueueStep> {
        let git = self.git();
        let path = PathBuf::from(&repo.worktree);
        if rebase_in_progress(&git, &path)? {
            rebase_abort(&git, &path)?;
        }
        if !is_clean(&git, &path)? {
            let error = dirty(&repo.worktree);
            return self.eject(record, &repo.repo_id, snap, &error.code, &error);
        }
        let (head, _) = head_of(&git, &path)?;
        let record = self.load_sid(&snap.entry.session_id)?;
        let repo = single_repo(&record)?.clone();
        if repo.commit == from && head == from {
            if self.files.read_pending(&snap.entry.session_id)?.is_some() {
                return Ok(QueueStep::Retry);
            }
            return self.rebase_git(
                &record,
                &repo,
                meta,
                snap,
                &repo.base_commit,
                from,
                &repo.tree,
                onto,
            );
        }
        if repo.commit == from && head != from {
            if prove(&git, meta, &repo.base_commit, from, onto, &head)? {
                let (commit, tree) = head_of(&git, &path)?;
                if !self.adopt(
                    &record,
                    &repo,
                    snap,
                    &repo.base_commit,
                    from,
                    &repo.tree,
                    onto,
                    &commit,
                    &tree,
                )? {
                    return Ok(QueueStep::Retry);
                }
                self.step("session.queue.rebase.3")?;
                let fresh = self.lane_snap(&repo.repo_id, &snap.entry.session_id)?.1;
                let gates = self
                    .load_sid(&snap.entry.session_id)?
                    .required_gates
                    .clone();
                let current = self.load_sid(&snap.entry.session_id)?;
                return self.commit_phase(
                    &repo.repo_id,
                    &fresh,
                    QueuePhase::Gating {
                        base: onto.to_string(),
                        head: commit.clone(),
                    },
                    &current,
                    QueueStep::RunGates {
                        head: commit,
                        gates,
                    },
                );
            }
            return self.eject(
                &record,
                &repo.repo_id,
                snap,
                "queue.session_moved",
                &moved(&record.id),
            );
        }
        if repo.commit == head && repo.base_commit == onto {
            self.finish_adopt_epilogue(&snap.entry.session_id)?;
            let fresh = self.lane_snap(&repo.repo_id, &snap.entry.session_id)?.1;
            let gates = self
                .load_sid(&snap.entry.session_id)?
                .required_gates
                .clone();
            let current = self.load_sid(&snap.entry.session_id)?;
            return self.commit_phase(
                &repo.repo_id,
                &fresh,
                QueuePhase::Gating {
                    base: onto.to_string(),
                    head: head.clone(),
                },
                &current,
                QueueStep::RunGates { head, gates },
            );
        }
        self.eject(
            &record,
            &repo.repo_id,
            snap,
            "queue.session_moved",
            &moved(&record.id),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn rebase_git(
        &self,
        record: &SessionRecord,
        repo: &crate::model::RepoRecord,
        meta: &RepoMeta,
        snap: &Snapshot,
        base: &str,
        from: &str,
        from_tree: &str,
        onto: &str,
    ) -> Result<QueueStep> {
        let git = self.git();
        let path = PathBuf::from(&repo.worktree);
        let outcome = rebase_onto(&git, &path, &repo.branch, base, onto)?;
        if outcome == RebaseOutcome::Conflict {
            let (head, _) = head_of(&git, &path)?;
            if head != from {
                return self.eject(
                    record,
                    &repo.repo_id,
                    snap,
                    "queue.session_moved",
                    &moved(&record.id),
                );
            }
            let error = Error::operational(
                "queue.rebase_conflict",
                format!(
                    "rebase of {} onto {onto} conflicted and was aborted",
                    record.id
                ),
            );
            return self.eject(record, &repo.repo_id, snap, "queue.rebase_conflict", &error);
        }
        self.step("session.queue.rebase.2")?;
        let (head, tree) = head_of(&git, &path)?;
        if !prove(&git, meta, base, from, onto, &head)? || !is_ancestor(&git, meta, onto, &head)? {
            reset_hard(&git, &path, &repo.branch, from)?;
            let error = Error::invariant(
                "queue.rebase_unverified",
                format!(
                    "rebase of {} onto {onto} failed the local proof and was reset",
                    record.id
                ),
            );
            return self.eject(
                record,
                &repo.repo_id,
                snap,
                "queue.rebase_unverified",
                &error,
            );
        }
        if !self.adopt(
            record, repo, snap, base, from, from_tree, onto, &head, &tree,
        )? {
            return Ok(QueueStep::Retry);
        }
        self.step("session.queue.rebase.3")?;
        let fresh = self.lane_snap(&repo.repo_id, &snap.entry.session_id)?.1;
        let gates = self
            .load_sid(&snap.entry.session_id)?
            .required_gates
            .clone();
        let current = self.load_sid(&snap.entry.session_id)?;
        if !self.write_phase(
            &repo.repo_id,
            &fresh,
            QueuePhase::Gating {
                base: onto.to_string(),
                head: head.clone(),
            },
            &current,
        )? {
            return Ok(QueueStep::Retry);
        }
        assert_no_ranked_lock();
        Ok(QueueStep::RunGates { head, gates })
    }

    /// `Ok(false)` means a pending target appeared: leave the phase at `Rebasing`.
    #[allow(clippy::too_many_arguments)]
    fn adopt(
        &self,
        record: &SessionRecord,
        repo: &crate::model::RepoRecord,
        _snap: &Snapshot,
        base: &str,
        from: &str,
        from_tree: &str,
        onto: &str,
        head: &str,
        tree: &str,
    ) -> Result<bool> {
        let id = &record.id;
        let id = SessionId::parse(id.clone())?;
        {
            let _session = self.files.lock(&id)?;
            if self.files.read_pending(&id)?.is_some() {
                return Ok(false);
            }
            let mut stored = self
                .files
                .read(&id)?
                .ok_or_else(|| crate::session::not_found(&id))?;
            let stored_repo = single_repo(&stored)?;
            if stored_repo.commit != from
                || !matches!(stored.state, SessionState::Gated | SessionState::Active)
            {
                return Err(moved(id.as_str()));
            }
            let stored_repo = stored
                .repos
                .iter_mut()
                .find(|entry| entry.repo_id == repo.repo_id)
                .expect("repo");
            if stored_repo.approval_origin.is_none() {
                stored_repo.approval_origin = Some(ApprovalOrigin {
                    base_commit: base.to_string(),
                    commit: from.to_string(),
                    tree: from_tree.to_string(),
                });
            }
            stored_repo.base_commit = onto.to_string();
            stored_repo.commit = head.to_string();
            stored_repo.tree = tree.to_string();
            stored.updated_at = self.now();
            self.files.write(&stored)?;
        }
        if self.files.read_pending(&id)?.is_some() {
            return Ok(false);
        }
        self.prologue(&id, SessionState::Active)?;
        self.epilogue(&id, SessionState::Active, "session.queue.rebased")?;
        Ok(true)
    }

    fn finish_adopt_epilogue(&self, id: &SessionId) -> Result<()> {
        match self.files.read_pending(id)? {
            Some(pending) if pending.target == SessionState::Active => {
                self.epilogue(id, SessionState::Active, "session.queue.rebased")
            }
            Some(_) => Err(moved(id.as_str())),
            None => {
                let record = self.load_sid(id)?;
                if record.state == SessionState::Active {
                    Ok(())
                } else if matches!(record.state, SessionState::Gated) {
                    self.prologue(id, SessionState::Active)?;
                    self.epilogue(id, SessionState::Active, "session.queue.rebased")
                } else {
                    Err(moved(id.as_str()))
                }
            }
        }
    }

    fn commit_phase(
        &self,
        repo_id: &str,
        snap: &Snapshot,
        phase: QueuePhase,
        record: &SessionRecord,
        step: QueueStep,
    ) -> Result<QueueStep> {
        if self.write_phase(repo_id, snap, phase, record)? {
            Ok(step)
        } else {
            Ok(QueueStep::Retry)
        }
    }

    /// `Ok(false)` when the optimistic check failed. Nothing was written.
    fn write_phase(
        &self,
        repo_id: &str,
        snap: &Snapshot,
        phase: QueuePhase,
        _record: &SessionRecord,
    ) -> Result<bool> {
        let id = snap.entry.session_id.clone();
        let _registry = self.lock_registry(repo_id)?;
        let Some(mut registry) = self.read_registry(repo_id)? else {
            return Err(not_enqueued(&id));
        };
        if !snapshot_matches(&registry, snap) {
            return Ok(false);
        }
        let Some(entry) = registry
            .queue
            .iter_mut()
            .find(|entry| entry.session_id == id)
        else {
            return Err(not_enqueued(&id));
        };
        entry.phase = phase;
        registry.epoch = next_epoch(repo_id, registry.epoch)?;
        self.write_registry(repo_id, &mut registry)?;
        Ok(true)
    }

    fn eject(
        &self,
        record: &SessionRecord,
        repo_id: &str,
        snap: &Snapshot,
        code: &str,
        error: &Error,
    ) -> Result<QueueStep> {
        let phase_was = snap.entry.phase.as_str().to_string();
        let reason = if eject_reason_ok(code) {
            code.to_string()
        } else {
            "queue.session_moved".to_string()
        };
        {
            let _registry = self.lock_registry(repo_id)?;
            let Some(mut registry) = self.read_registry(repo_id)? else {
                return Err(error.clone());
            };
            if !snapshot_matches(&registry, snap) {
                return Ok(QueueStep::Retry);
            }
            let Some(entry) = registry
                .queue
                .iter_mut()
                .find(|entry| entry.session_id == snap.entry.session_id)
            else {
                return Err(error.clone());
            };
            entry.phase = QueuePhase::Ejected {
                reason: reason.clone(),
            };
            registry.epoch = next_epoch(repo_id, registry.epoch)?;
            self.write_registry(repo_id, &mut registry)?;
        }
        self.emit(
            "session.queue.ejected",
            record,
            json!({"reason": reason, "phase_was": phase_was}),
        )?;
        Err(error.clone())
    }

    fn emit(&self, kind: &str, record: &SessionRecord, data: Value) -> Result<()> {
        self.events()
            .append(kind, self.actor(&record.id), self.subject(record), data)
            .map(|_| ())
            .map_err(|error| {
                Error::invariant(
                    "event.append_failed",
                    format!("queue change kept, event failed: {}", error.message),
                )
            })
    }
}

fn approval_floor(record: &SessionRecord) -> usize {
    if record.extra_approval_required() {
        2
    } else {
        1
    }
}

fn admits(help: &HelpLand, entry: &QueueEntry) -> bool {
    match help {
        HelpLand::Any => true,
        HelpLand::Off => false,
        HelpLand::Namespace(namespace) => entry.namespace == *namespace,
    }
}

fn live_entries(registry: &Registry, pin: &str) -> Vec<QueueEntry> {
    let mut live: Vec<QueueEntry> = registry
        .queue
        .iter()
        .filter(|entry| entry.pin == pin && !entry.phase.is_ejected())
        .cloned()
        .collect();
    live.sort_by_key(|entry| entry.seq);
    live
}

fn live_index(registry: &Registry, pin: &str, id: &SessionId) -> usize {
    live_entries(registry, pin)
        .iter()
        .position(|entry| entry.session_id == *id)
        .unwrap_or(0)
}

fn predecessor<'a>(registry: &'a Registry, entry: &QueueEntry) -> Option<&'a QueueEntry> {
    registry
        .queue
        .iter()
        .filter(|other| {
            other.pin == entry.pin && !other.phase.is_ejected() && other.seq < entry.seq
        })
        .max_by_key(|other| other.seq)
}

fn desired_base(live: &[QueueEntry], position: usize, tip: &str) -> Option<String> {
    if position == 0 {
        return Some(tip.to_string());
    }
    if position >= MAX_SPECULATIVE_DEPTH {
        return None;
    }
    live.get(position - 1)
        .and_then(|pred| pred.phase.head().map(str::to_string))
}

fn snapshot_matches(registry: &Registry, snap: &Snapshot) -> bool {
    let Some(current) = registry
        .queue
        .iter()
        .find(|entry| entry.session_id == snap.entry.session_id)
    else {
        return false;
    };
    current == &snap.entry && predecessor(registry, current).cloned().as_ref() == snap.pred.as_ref()
}

fn single_repo(record: &SessionRecord) -> Result<&crate::model::RepoRecord> {
    record.repos.first().ok_or_else(|| {
        Error::invariant(
            "session.record_corrupt",
            format!("session {} has no repository", record.id),
        )
    })
}

fn folded_overlap(session: &[String], upstream: &[String]) -> Vec<String> {
    let upstream: BTreeSet<String> = upstream
        .iter()
        .map(|path| path.to_ascii_lowercase())
        .collect();
    let mut paths: Vec<String> = session
        .iter()
        .filter(|path| upstream.contains(&path.to_ascii_lowercase()))
        .cloned()
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

fn path_set(paths: &[String]) -> BTreeSet<String> {
    paths.iter().cloned().collect()
}

fn prove(
    git: &Git<'_>,
    meta: &RepoMeta,
    base: &str,
    from: &str,
    onto: &str,
    head: &str,
) -> Result<bool> {
    let session = diff_paths(git, meta, base, from)?;
    let upstream = diff_paths(git, meta, base, onto)?;
    let carried = diff_paths(git, meta, from, head)?;
    let replayed = diff_paths(git, meta, onto, head)?;
    Ok(folded_overlap(&session, &upstream).is_empty()
        && path_set(&carried) == path_set(&upstream)
        && path_set(&replayed) == path_set(&session)
        && is_ancestor(git, meta, onto, head)?)
}

fn bad_state(record: &SessionRecord) -> Error {
    Error::usage(
        "queue.bad_state",
        format!(
            "session {} is {} {}, not a gated work session without a pending transition",
            record.id,
            record.kind.as_str(),
            record.state.as_str()
        ),
    )
}

fn busy(id: &SessionId) -> Error {
    Error::operational("queue.busy", format!("session {id} queue drive is held"))
}

fn moved(id: impl std::fmt::Display) -> Error {
    Error::operational(
        "queue.session_moved",
        format!("session {id} moved under the queue"),
    )
}

fn dirty(worktree: &str) -> Error {
    Error::invariant(
        "session.dirty_worktree",
        format!("worktree {worktree} has uncommitted changes"),
    )
}

fn pin_missing(pin: &str, repo_id: &str) -> Error {
    Error::invariant(
        "land.pin_missing",
        format!("landing branch {pin} does not exist for {repo_id}"),
    )
}

fn with_code(code: &str, message: String) -> Error {
    match code {
        "queue.rebase_unverified"
        | "repo.hooks_path_exists"
        | "lease.registry_corrupt"
        | "land.pin_missing"
        | "land.pin_not_branch"
        | "session.dirty_worktree"
        | "session.record_corrupt" => Error::invariant(code, message),
        "queue.not_enqueued"
        | "queue.bad_state"
        | "queue.multi_repo_unsupported"
        | "land.queue_policy_changed" => Error::usage(code, message),
        _ => Error::operational(code, message),
    }
}

fn eject_reason_ok(reason: &str) -> bool {
    reason.len() <= MAX_EJECT_REASON_BYTES && reason_grammar(reason)
}

fn reason_grammar(reason: &str) -> bool {
    let mut parts = reason.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    segment(first, true) && segment(second, false) && parts.all(|part| segment(part, false))
}

fn segment(text: &str, first: bool) -> bool {
    let mut chars = text.chars();
    let Some(lead) = chars.next() else {
        return false;
    };
    let lead_ok = if first {
        lead.is_ascii_lowercase()
    } else {
        lead.is_ascii_lowercase() || lead.is_ascii_digit() || lead == '_'
    };
    lead_ok && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
}

fn branch_tip(git: &Git<'_>, meta: &RepoMeta, pin: &str) -> Result<Option<String>> {
    assert_no_ranked_lock();
    git.branch_tip(meta, pin)
}

fn diff_paths(git: &Git<'_>, meta: &RepoMeta, from: &str, to: &str) -> Result<Vec<String>> {
    assert_no_ranked_lock();
    git.diff_paths(meta, from, to)
}

fn is_ancestor(git: &Git<'_>, meta: &RepoMeta, ancestor: &str, descendant: &str) -> Result<bool> {
    assert_no_ranked_lock();
    git.is_ancestor(meta, ancestor, descendant)
}

fn is_clean(git: &Git<'_>, worktree: &Path) -> Result<bool> {
    assert_no_ranked_lock();
    git.is_clean(worktree)
}

fn head_of(git: &Git<'_>, worktree: &Path) -> Result<(String, String)> {
    assert_no_ranked_lock();
    git.head(worktree)
}

fn clean_head(git: &Git<'_>, repo: &crate::model::RepoRecord) -> Result<(String, String)> {
    let path = PathBuf::from(&repo.worktree);
    if !is_clean(git, &path)? {
        return Err(dirty(&repo.worktree));
    }
    head_of(git, &path)
}

fn rebase_onto(
    git: &Git<'_>,
    worktree: &Path,
    branch: &str,
    upstream: &str,
    onto: &str,
) -> Result<RebaseOutcome> {
    assert_no_ranked_lock();
    git.rebase_onto(worktree, branch, upstream, onto)
}

fn rebase_in_progress(git: &Git<'_>, worktree: &Path) -> Result<bool> {
    assert_no_ranked_lock();
    git.rebase_in_progress(worktree)
}

fn rebase_abort(git: &Git<'_>, worktree: &Path) -> Result<()> {
    assert_no_ranked_lock();
    git.rebase_abort(worktree)
}

fn reset_hard(git: &Git<'_>, worktree: &Path, branch: &str, commit: &str) -> Result<()> {
    assert_no_ranked_lock();
    git.reset_worktree_hard(worktree, branch, commit)
}

/// Cross-entry queue rules. The renderer and the parser both run this.
pub(crate) fn check_queue(queue: &[QueueEntry], epoch: u64) -> std::result::Result<(), String> {
    if queue.len() > MAX_QUEUE_PER_REPO {
        return Err(format!("more than {MAX_QUEUE_PER_REPO} queue entries"));
    }
    let mut sessions = BTreeSet::new();
    let mut lane_seq = BTreeSet::new();
    for entry in queue {
        if !sessions.insert(&entry.session_id) {
            return Err(format!(
                "session {} is in two queue entries",
                entry.session_id
            ));
        }
        if entry.seq > epoch {
            return Err(format!("queue seq {} exceeds epoch {epoch}", entry.seq));
        }
        if !lane_seq.insert((entry.pin.as_str(), entry.seq)) {
            return Err(format!("pin {} repeats queue seq {}", entry.pin, entry.seq));
        }
        GitRef::parse(entry.pin.clone()).map_err(|error| error.message)?;
        validate_slug(&entry.slug).map_err(|error| error.message)?;
        if let QueuePhase::Ejected { reason } = &entry.phase
            && !eject_reason_ok(reason)
        {
            return Err(format!("eject reason {reason:?} is not a code"));
        }
        for oid in phase_oids(&entry.phase) {
            validate_oid(oid).map_err(|error| error.message)?;
        }
    }
    Ok(())
}

fn phase_oids(phase: &QueuePhase) -> Vec<&str> {
    match phase {
        QueuePhase::Waiting => Vec::new(),
        QueuePhase::Rebasing { from, onto } => vec![from, onto],
        QueuePhase::Gating { base, head }
        | QueuePhase::Approval { base, head }
        | QueuePhase::Ready { base, head } => vec![base, head],
        QueuePhase::Ejected { .. } => Vec::new(),
    }
}

pub(crate) fn entry_from_json(item: &Value) -> std::result::Result<QueueEntry, String> {
    let object = item
        .as_object()
        .ok_or_else(|| "a queue entry must be an object".to_string())?;
    let phase_name = object
        .get("phase")
        .and_then(Value::as_str)
        .ok_or_else(|| "queue phase must be a string".to_string())?;
    let extra: &[&str] = match phase_name {
        "waiting" => &[],
        "rebasing" => &["from", "onto"],
        "gating" | "approval" | "ready" => &["base", "head"],
        "ejected" => &["reason"],
        _ => return Err(format!("unknown queue phase {phase_name}")),
    };
    let mut expected: BTreeSet<&str> = ["session_id", "slug", "namespace", "pin", "seq", "phase"]
        .into_iter()
        .collect();
    expected.extend(extra);
    let keys: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    if keys != expected {
        return Err(format!(
            "queue phase {phase_name} has missing or extra fields"
        ));
    }
    let session_id = required_str(object, "session_id")
        .and_then(|text| SessionId::parse(text).map_err(|error| error.message))?;
    let slug = required_str(object, "slug")?;
    validate_slug(&slug).map_err(|error| error.message)?;
    let namespace = SessionNamespace::parse(required_str(object, "namespace")?)
        .map_err(|error| error.message)?;
    let pin = required_str(object, "pin")?;
    GitRef::parse(pin.clone()).map_err(|error| error.message)?;
    let seq = object
        .get("seq")
        .and_then(Value::as_u64)
        .ok_or_else(|| "queue seq must be an unsigned integer".to_string())?;
    let phase = match phase_name {
        "waiting" => QueuePhase::Waiting,
        "rebasing" => QueuePhase::Rebasing {
            from: oid_field(object, "from")?,
            onto: oid_field(object, "onto")?,
        },
        "gating" => QueuePhase::Gating {
            base: oid_field(object, "base")?,
            head: oid_field(object, "head")?,
        },
        "approval" => QueuePhase::Approval {
            base: oid_field(object, "base")?,
            head: oid_field(object, "head")?,
        },
        "ready" => QueuePhase::Ready {
            base: oid_field(object, "base")?,
            head: oid_field(object, "head")?,
        },
        "ejected" => {
            let reason = required_str(object, "reason")?;
            if !eject_reason_ok(&reason) {
                return Err(format!("eject reason {reason:?} is not a code"));
            }
            QueuePhase::Ejected { reason }
        }
        _ => return Err(format!("unknown queue phase {phase_name}")),
    };
    Ok(QueueEntry {
        session_id,
        slug,
        namespace,
        pin,
        seq,
        phase,
    })
}

fn required_str(object: &Map<String, Value>, name: &str) -> std::result::Result<String, String> {
    object
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("queue {name} must be a string"))
}

fn oid_field(object: &Map<String, Value>, name: &str) -> std::result::Result<String, String> {
    let text = required_str(object, name)?;
    validate_oid(&text).map_err(|error| error.message)?;
    Ok(text)
}

pub(crate) fn entry_to_json(entry: &QueueEntry) -> Value {
    let mut value = json!({
        "session_id": entry.session_id.as_str(),
        "slug": entry.slug,
        "namespace": entry.namespace.as_str(),
        "pin": entry.pin,
        "seq": entry.seq,
        "phase": entry.phase.as_str(),
    });
    let object = value.as_object_mut().expect("object");
    match &entry.phase {
        QueuePhase::Waiting => {}
        QueuePhase::Rebasing { from, onto } => {
            object.insert("from".into(), json!(from));
            object.insert("onto".into(), json!(onto));
        }
        QueuePhase::Gating { base, head }
        | QueuePhase::Approval { base, head }
        | QueuePhase::Ready { base, head } => {
            object.insert("base".into(), json!(base));
            object.insert("head".into(), json!(head));
        }
        QueuePhase::Ejected { reason } => {
            object.insert("reason".into(), json!(reason));
        }
    }
    value
}
