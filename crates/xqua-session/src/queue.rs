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
use xqua_cas::canonical_json;
use xqua_git::{Git, GitRef, GitStore, RebaseOutcome, RepoId, RepoMeta, validate_oid};
use xqua_os::{
    Error, FileMode, LockHandle, LockMode, Result, atomic_write, lock_with, try_lock_with,
};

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
/// Maximum repositories in a multi-repo merge queue group.
pub const MAX_QUEUE_GROUP_REPOS: usize = 16;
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
/// Rank 74 lock file serializing multi-repo ticket allocation and pending repair.
pub(crate) const QUEUE_MULTI_LOCK: &str = "queue-multi.lock";
/// Persisted multi-repo ticket counter and pending enrollment intent.
pub(crate) const QUEUE_MULTI_FILE: &str = "queue-multi.json";
const MULTI_QUEUE_SCHEMA: u32 = 1;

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
    fn rank(&self) -> u8 {
        match self {
            Self::Waiting => 0,
            Self::Rebasing { .. } => 1,
            Self::Gating { .. } => 2,
            Self::Approval { .. } => 3,
            Self::Ready { .. } => 4,
            Self::Ejected { .. } => 5,
        }
    }
}

/// Group metadata attached to every lane entry of a multi-repo session.
/// Omitted from single-repo entries so v0.8.0 registry bytes stay identical.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueGroup {
    /// Monotonic ticket allocated under rank 74 (`state/leases/queue-multi.lock`).
    pub ticket: u64,
    /// Distinct canonical 32-hex `repo_id`s, strictly sorted ascending (`2..=16`).
    pub repos: Vec<String>,
}

/// Pending multi-repo enrollment recorded before writing any lane entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MultiEnterPending {
    pub(crate) session: SessionId,
    pub(crate) ticket: u64,
    pub(crate) repos: Vec<String>,
    /// Branch pins aligned index-for-index with `repos`.
    pub(crate) pins: Vec<String>,
}

/// Persisted at `state/leases/queue-multi.json` under rank 74.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MultiQueueState {
    pub(crate) schema: u32,
    pub(crate) next_ticket: u64,
    pub(crate) pending: Option<MultiEnterPending>,
}

impl Default for MultiQueueState {
    fn default() -> Self {
        Self {
            schema: MULTI_QUEUE_SCHEMA,
            next_ticket: 0,
            pending: None,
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
    /// `None` for single-repo sessions; `Some` for multi-repo sessions.
    pub group: Option<QueueGroup>,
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
    /// The caller runs these gates at `heads` (ascending by `repo_id`) with no ranked lock held.
    /// `head` is the first active repo's head; `heads` has length 1 for single-repo sessions.
    RunGates {
        head: String,
        heads: Vec<(String, String)>,
        gates: Vec<String>,
    },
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

#[derive(Clone, Debug)]
struct GroupLane {
    repo: crate::model::RepoRecord,
    snap: Snapshot,
    pin: String,
}

enum RebaseOutcomeStep {
    Adopted { head: String },
    Step(QueueStep),
}

enum GroupCheck {
    Consistent {
        group: QueueGroup,
        lanes: Vec<GroupLane>,
    },
    AllEjected {
        reason: String,
    },
    Inconsistent {
        group: QueueGroup,
    },
}

impl Sessions<'_> {
    /// Enqueue a gated work session (`1..=16` repos) at the back of its pin lane(s).
    pub fn queue_enter(&self, id: &str) -> Result<QueueView> {
        let id = SessionId::parse(id.to_string())?;
        let mut record;
        let mut repo_pins: Vec<(String, String)> = Vec::new();
        {
            let _session = self.files.lock(&id)?;
            record = self.load_sid(&id)?;
            if record.kind != SessionKind::Work
                || record.state != SessionState::Gated
                || self.files.read_pending(&id)?.is_some()
            {
                return Err(bad_state(&record));
            }
            if record.repos.is_empty() {
                return Err(Error::usage(
                    "queue.multi_repo_unsupported",
                    "the merge queue requires at least one repository",
                ));
            }
            if record.repos.len() > MAX_QUEUE_GROUP_REPOS {
                return Err(Error::usage(
                    "queue.group_too_large",
                    format!(
                        "a merge queue group holds at most {MAX_QUEUE_GROUP_REPOS} repositories"
                    ),
                ));
            }
            let workspace = self.workspaces().load(&record.workspace)?;
            let mut seen = BTreeSet::new();
            for repo in &record.repos {
                if !seen.insert(repo.repo_id.as_str()) {
                    return Err(Error::invariant(
                        "session.record_corrupt",
                        format!(
                            "session {} lists repository {} twice",
                            record.id, repo.repo_id
                        ),
                    ));
                }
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
                GitRef::parse(member.pin.clone())?;
                repo_pins.push((repo.repo_id.clone(), member.pin.clone()));
            }
            let verified = self.verify_gates(&record, &workspace, approval_floor(&record), false);
            if let Err(error) = &verified
                && error.code == "land.queue_policy_changed"
            {
                return Err(error.clone());
            }
            if verified.is_ok() {
                let mut changed = false;
                for repo in &mut record.repos {
                    if repo.approval_origin.is_none() {
                        repo.approval_origin = Some(ApprovalOrigin {
                            base_commit: repo.base_commit.clone(),
                            commit: repo.commit.clone(),
                            tree: repo.tree.clone(),
                        });
                        changed = true;
                    }
                }
                if changed {
                    record.updated_at = self.now();
                    self.files.write(&record)?;
                }
            }
        }
        self.host
            .fs
            .create_dir_all(&self.leases_dir())
            .map_err(|error| Error::from_io("lease.dir", error))?;
        if repo_pins.len() == 1 {
            let (repo_id, pin) = repo_pins.pop().expect("one repo");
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
                    group: None,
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
            return Ok(view);
        }
        self.queue_enter_multi(&id, &record, repo_pins)
    }

    fn queue_enter_multi(
        &self,
        id: &SessionId,
        record: &SessionRecord,
        mut repo_pins: Vec<(String, String)>,
    ) -> Result<QueueView> {
        repo_pins.sort_by(|a, b| a.0.cmp(&b.0));
        let repos: Vec<String> = repo_pins.iter().map(|(r, _)| r.clone()).collect();
        let pins: Vec<String> = repo_pins.iter().map(|(_, p)| p.clone()).collect();
        let (ticket, seqs, first_view) = {
            let _multi = self.lock_multi()?;
            let mut state = self.read_multi_state()?.unwrap_or_default();
            self.repair_multi_pending_locked(&mut state)?;
            // Idempotency: if already live in every lane with identical group, return views[0].
            if let Some(view) = self.live_group_first_view(id, &repos)? {
                return Ok(view);
            }
            // Pre-check MAX_QUEUE_PER_REPO across every lane before any write.
            for repo_id in &repos {
                if let Some(registry) = self.read_registry(repo_id)? {
                    let replacing = registry
                        .queue
                        .iter()
                        .any(|entry| entry.session_id == *id && entry.phase.is_ejected());
                    if !replacing && registry.queue.len() >= MAX_QUEUE_PER_REPO {
                        return Err(Error::operational(
                            "queue.full",
                            format!(
                                "a repository holds at most {MAX_QUEUE_PER_REPO} queue entries"
                            ),
                        ));
                    }
                }
            }
            let ticket = state
                .next_ticket
                .checked_add(1)
                .ok_or_else(|| multi_corrupt("ticket overflow"))?;
            state.next_ticket = ticket;
            state.pending = Some(MultiEnterPending {
                session: id.clone(),
                ticket,
                repos: repos.clone(),
                pins: pins.clone(),
            });
            self.write_multi_state(&state)?;
            let group = QueueGroup {
                ticket,
                repos: repos.clone(),
            };
            let mut seqs = Vec::with_capacity(repos.len());
            let mut first_view = None;
            for (idx, (repo_id, pin)) in repos.iter().zip(pins.iter()).enumerate() {
                let seq = {
                    let _registry = self.lock_registry(repo_id)?;
                    let mut registry = self.open_registry(repo_id)?;
                    let replacing = registry.queue.iter().any(|entry| entry.session_id == *id);
                    if !replacing && registry.queue.len() >= MAX_QUEUE_PER_REPO {
                        drop(_registry);
                        self.rollback_group_enter(id, ticket, &repos[..idx])?;
                        state.pending = None;
                        self.write_multi_state(&state)?;
                        return Err(Error::operational(
                            "queue.full",
                            format!(
                                "a repository holds at most {MAX_QUEUE_PER_REPO} queue entries"
                            ),
                        ));
                    }
                    registry.queue.retain(|entry| entry.session_id != *id);
                    registry.epoch = next_epoch(repo_id, registry.epoch)?;
                    let seq = registry.epoch;
                    registry.queue.push(QueueEntry {
                        session_id: id.clone(),
                        slug: record.slug.clone(),
                        namespace: record.namespace.clone(),
                        pin: pin.clone(),
                        seq,
                        phase: QueuePhase::Waiting,
                        group: Some(group.clone()),
                    });
                    self.write_registry(repo_id, &mut registry)?;
                    if idx == 0 {
                        first_view = Some(self.view_of(repo_id, &registry, id));
                    }
                    seq
                };
                seqs.push(seq);
                if idx + 1 < repos.len() {
                    self.step("session.queue.enter.multi.1")?;
                }
            }
            state.pending = None;
            self.write_multi_state(&state)?;
            (ticket, seqs, first_view.expect("at least two repos"))
        };
        self.emit(
            "session.queue.entered",
            record,
            json!({"ticket": ticket, "repos": repos, "seqs": seqs}),
        )?;
        Ok(first_view)
    }

    fn live_group_first_view(&self, id: &SessionId, repos: &[String]) -> Result<Option<QueueView>> {
        let mut expected_ticket = None;
        let mut first_view = None;
        for (idx, repo_id) in repos.iter().enumerate() {
            let Some(registry) = self.read_registry(repo_id)? else {
                return Ok(None);
            };
            let Some(entry) = registry
                .queue
                .iter()
                .find(|entry| entry.session_id == *id && !entry.phase.is_ejected())
            else {
                return Ok(None);
            };
            let Some(group) = &entry.group else {
                return Ok(None);
            };
            if group.repos != repos {
                return Ok(None);
            }
            match expected_ticket {
                None => expected_ticket = Some(group.ticket),
                Some(t) if t != group.ticket => return Ok(None),
                Some(_) => {}
            }
            if idx == 0 {
                first_view = Some(self.view_of(repo_id, &registry, id));
            }
        }
        Ok(first_view)
    }

    fn repair_multi_pending(&self) -> Result<()> {
        let Some(state) = self.read_multi_state()? else {
            return Ok(());
        };
        if state.pending.is_none() {
            return Ok(());
        }
        let _multi = self.lock_multi()?;
        let Some(mut state) = self.read_multi_state()? else {
            return Ok(());
        };
        self.repair_multi_pending_locked(&mut state)
    }

    fn repair_multi_pending_locked(&self, state: &mut MultiQueueState) -> Result<()> {
        let Some(pending) = state.pending.clone() else {
            return Ok(());
        };
        let record = self.files.read(&pending.session)?;
        let session_pending = self.files.read_pending(&pending.session)?;
        let roll_forward = match &record {
            Some(record) => {
                record.state == SessionState::Gated
                    && record.kind == SessionKind::Work
                    && session_pending.is_none()
            }
            None => false,
        };
        let mut rolled_back = false;
        if roll_forward {
            let record = record.as_ref().expect("checked Some");
            let group = QueueGroup {
                ticket: pending.ticket,
                repos: pending.repos.clone(),
            };
            for (repo_id, pin) in pending.repos.iter().zip(pending.pins.iter()) {
                let _registry = self.lock_registry(repo_id)?;
                let mut registry = self.open_registry(repo_id)?;
                let already = registry.queue.iter().any(|entry| {
                    entry.session_id == pending.session
                        && !entry.phase.is_ejected()
                        && entry
                            .group
                            .as_ref()
                            .is_some_and(|g| g.ticket == pending.ticket && g.repos == pending.repos)
                });
                if already {
                    continue;
                }
                let replacing = registry
                    .queue
                    .iter()
                    .any(|entry| entry.session_id == pending.session);
                if !replacing && registry.queue.len() >= MAX_QUEUE_PER_REPO {
                    drop(_registry);
                    rolled_back = true;
                    break;
                }
                registry
                    .queue
                    .retain(|entry| entry.session_id != pending.session);
                registry.epoch = next_epoch(repo_id, registry.epoch)?;
                registry.queue.push(QueueEntry {
                    session_id: pending.session.clone(),
                    slug: record.slug.clone(),
                    namespace: record.namespace.clone(),
                    pin: pin.clone(),
                    seq: registry.epoch,
                    phase: QueuePhase::Waiting,
                    group: Some(group.clone()),
                });
                self.write_registry(repo_id, &mut registry)?;
            }
        }
        if !roll_forward || rolled_back {
            self.rollback_group_enter(&pending.session, pending.ticket, &pending.repos)?;
        }
        state.pending = None;
        self.write_multi_state(state)
    }

    fn rollback_group_enter(
        &self,
        session: &SessionId,
        ticket: u64,
        repos: &[String],
    ) -> Result<()> {
        for repo_id in repos {
            if self.read_registry(repo_id)?.is_none() {
                continue;
            }
            let _registry = self.lock_registry(repo_id)?;
            let Some(mut registry) = self.read_registry(repo_id)? else {
                continue;
            };
            let before = registry.queue.len();
            registry.queue.retain(|entry| {
                !(entry.session_id == *session
                    && entry.group.as_ref().is_some_and(|g| g.ticket == ticket))
            });
            if registry.queue.len() != before {
                registry.epoch = next_epoch(repo_id, registry.epoch)?;
                self.write_registry(repo_id, &mut registry)?;
            }
        }
        Ok(())
    }

    /// Drop this session's lane entry (or all lanes of a group). A held drive lock is `queue.busy`.
    pub fn queue_leave(&self, id: &str) -> Result<QueueView> {
        let id = SessionId::parse(id.to_string())?;
        let record = self.load_sid(&id)?;
        let _drive = self.drive_of(&id)?.ok_or_else(|| busy(&id))?;
        self.repair_multi_pending()?;
        let mut repo_ids: BTreeSet<String> = record
            .repos
            .iter()
            .map(|repo| repo.repo_id.clone())
            .collect();
        let initial: Vec<String> = repo_ids.iter().cloned().collect();
        for repo_id in initial {
            if let Some(registry) = self.read_registry(&repo_id)?
                && let Some(entry) = registry.queue.iter().find(|entry| entry.session_id == id)
                && let Some(group) = &entry.group
            {
                repo_ids.extend(group.repos.iter().cloned());
            }
        }
        let mut first_view = None;
        for repo_id in repo_ids {
            if self.read_registry(&repo_id)?.is_none() {
                continue;
            }
            let _registry = self.lock_registry(&repo_id)?;
            let Some(mut registry) = self.read_registry(&repo_id)? else {
                continue;
            };
            if !registry.queue.iter().any(|entry| entry.session_id == id) {
                continue;
            }
            if first_view.is_none() {
                first_view = Some(self.view_of(&repo_id, &registry, &id));
            }
            registry.queue.retain(|entry| entry.session_id != id);
            registry.epoch = next_epoch(&repo_id, registry.epoch)?;
            self.write_registry(&repo_id, &mut registry)?;
        }
        first_view.ok_or_else(|| not_enqueued(&id))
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
        self.repair_multi_pending()?;
        let id = drive.session_id.clone();
        let record = self.load_sid(&id)?;
        if record.repos.len() > 1 {
            return self.queue_step_group(drive, &record, help);
        }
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
            let step = match self.recover_rebase_inner(
                &record, &repo, &meta, &snap, &from, &onto, None, &tip, true,
            )? {
                RebaseOutcomeStep::Step(step) => step,
                RebaseOutcomeStep::Adopted { head } => QueueStep::RunGates {
                    heads: vec![(repo.repo_id.clone(), head.clone())],
                    head,
                    gates: record.required_gates.clone(),
                },
            };
            return Ok((step, helped));
        }
        let record = self.load_sid(&id)?;
        let repo = repo_by_id(&record, &repo.repo_id)?.clone();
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

    fn queue_step_group(
        &self,
        drive: &QueueDrive,
        initial: &SessionRecord,
        help: &HelpLand,
    ) -> Result<(QueueStep, Option<SessionId>)> {
        let id = drive.session_id.clone();
        let mut record = initial.clone();
        // Step 2a: sweep any already-landed repos that still hold an entry for this session.
        let mut landed_sorted = record.landed_repos.clone();
        landed_sorted.sort();
        for repo_id in &landed_sorted {
            self.release_session_entries(&id, repo_id)?;
        }
        record = self.load_sid(&id)?;
        let active_repos = active_repos_sorted(&record);
        if active_repos.is_empty() {
            return Err(not_enqueued(&id));
        }
        let (group, lanes) = match self.check_group_lanes(&id, &record, &active_repos)? {
            GroupCheck::Consistent { group, lanes } => (group, lanes),
            GroupCheck::AllEjected { reason } => {
                return Err(with_code(
                    reason.as_str(),
                    format!("session {id} was ejected ({reason})"),
                ));
            }
            GroupCheck::Inconsistent { group } => {
                return self
                    .eject_group(
                        &record,
                        &group,
                        "queue.group_inconsistent",
                        &group_inconsistent(&id),
                    )
                    .map(|step| (step, None));
            }
        };
        // Sweep any repo in group.repos ∩ landed_repos not already covered.
        for repo_id in &group.repos {
            if record.landed_repos.contains(repo_id) && !landed_sorted.contains(repo_id) {
                self.release_session_entries(&id, repo_id)?;
            }
        }
        // Step 4: compute branch tip for every active repo.
        let git = self.git();
        let mut tips: Vec<(String, RepoMeta, String)> = Vec::with_capacity(lanes.len());
        for lane in &lanes {
            let meta = git.open_meta(&RepoId::parse(lane.repo.repo_id.clone())?)?;
            let Some(tip) = branch_tip(&git, &meta, &lane.pin)? else {
                return self
                    .eject_group(
                        &record,
                        &group,
                        "land.pin_missing",
                        &pin_missing(&lane.pin, &lane.repo.repo_id),
                    )
                    .map(|step| (step, None));
            };
            tips.push((lane.repo.repo_id.clone(), meta, tip));
        }
        // Step 5: help-land any ready head across all active lanes ascending.
        let mut helped = None;
        for (lane, (_, _, tip)) in lanes.iter().zip(tips.iter()) {
            if let Some(h) =
                self.help_land(&record, &lane.repo.repo_id, &lane.pin, tip, &id, help)?
            {
                helped = helped.or(Some(h));
            }
        }
        // Step 6: re-read record and re-check consistency (and refresh tips if help-land ran).
        record = self.load_sid(&id)?;
        let active_repos = active_repos_sorted(&record);
        if active_repos.is_empty() {
            return Err(not_enqueued(&id));
        }
        let (group, lanes) = match self.check_group_lanes(&id, &record, &active_repos)? {
            GroupCheck::Consistent { group, lanes } => (group, lanes),
            GroupCheck::AllEjected { reason } => {
                return Err(with_code(
                    reason.as_str(),
                    format!("session {id} was ejected ({reason})"),
                ));
            }
            GroupCheck::Inconsistent { group } => {
                return self
                    .eject_group(
                        &record,
                        &group,
                        "queue.group_inconsistent",
                        &group_inconsistent(&id),
                    )
                    .map(|step| (step, helped));
            }
        };
        if helped.is_some() {
            tips.clear();
            for lane in &lanes {
                let meta = git.open_meta(&RepoId::parse(lane.repo.repo_id.clone())?)?;
                let Some(tip) = branch_tip(&git, &meta, &lane.pin)? else {
                    return self
                        .eject_group(
                            &record,
                            &group,
                            "land.pin_missing",
                            &pin_missing(&lane.pin, &lane.repo.repo_id),
                        )
                        .map(|step| (step, helped));
                };
                tips.push((lane.repo.repo_id.clone(), meta, tip));
            }
        }
        // Step 7: D3 no speculation: must be live position 0 in EVERY active lane.
        for lane in &lanes {
            let registry = self.read_registry(&lane.repo.repo_id)?.unwrap_or_default();
            let live = live_entries(&registry, &lane.pin);
            let Some(position) = live.iter().position(|entry| entry.session_id == id) else {
                return Err(not_enqueued(&id));
            };
            if position > 0 {
                let ahead = live[position - 1].session_id.clone();
                return Ok((QueueStep::Waiting { ahead, position }, helped));
            }
        }
        // Step 8: dispatch by effective phase (minimum across active lanes).
        let stale_base = lanes
            .iter()
            .zip(tips.iter())
            .any(|(lane, (_, _, tip))| lane.snap.entry.phase.base().is_some_and(|b| b != tip));
        let any_rebasing = lanes
            .iter()
            .any(|lane| matches!(lane.snap.entry.phase, QueuePhase::Rebasing { .. }));
        if stale_base || any_rebasing {
            let step = self.group_rebase(&record, &group, &lanes, &tips)?;
            if matches!(step, QueueStep::RunGates { .. }) {
                assert_no_ranked_lock();
            }
            return Ok((step, helped));
        }
        let min_rank = lanes
            .iter()
            .map(|lane| lane.snap.entry.phase.rank())
            .min()
            .unwrap_or(0);
        let step = match min_rank {
            4 => {
                // Every active lane is Ready with base == tip.
                self.land_head_group(&record, &group, &lanes)?
            }
            2 => {
                // All active lanes in {Gating, Approval, Ready} with base == tip, at least one Gating.
                let heads: Vec<(String, String)> = lanes
                    .iter()
                    .map(|lane| {
                        (
                            lane.repo.repo_id.clone(),
                            lane.snap.entry.phase.head().unwrap_or("").to_string(),
                        )
                    })
                    .collect();
                assert_no_ranked_lock();
                QueueStep::RunGates {
                    head: heads[0].1.clone(),
                    heads,
                    gates: record.required_gates.clone(),
                }
            }
            3 => {
                // All active lanes in {Approval, Ready} with base == tip, at least one Approval.
                self.poll_approval_group(&record, &group, &lanes, &tips)?
            }
            0 if record.state == SessionState::Gated
                && lanes
                    .iter()
                    .all(|lane| matches!(lane.snap.entry.phase, QueuePhase::Waiting))
                && lanes
                    .iter()
                    .zip(tips.iter())
                    .all(|(lane, (_, _, tip))| lane.repo.base_commit == *tip) =>
            {
                // Fast path: all Waiting, session Gated, every repo base_commit == tip.
                for (lane, (_, _, tip)) in lanes.iter().zip(tips.iter()) {
                    if !self.write_phase(
                        &lane.repo.repo_id,
                        &lane.snap,
                        QueuePhase::Ready {
                            base: tip.clone(),
                            head: lane.repo.commit.clone(),
                        },
                        &record,
                    )? {
                        return Ok((QueueStep::Retry, helped));
                    }
                }
                QueueStep::Ready {
                    head: lanes[0].repo.commit.clone(),
                    position: 0,
                }
            }
            _ => self.group_rebase(&record, &group, &lanes, &tips)?,
        };
        if matches!(step, QueueStep::RunGates { .. }) {
            assert_no_ranked_lock();
        }
        Ok((step, helped))
    }

    fn check_group_lanes(
        &self,
        id: &SessionId,
        record: &SessionRecord,
        active_repos: &[crate::model::RepoRecord],
    ) -> Result<GroupCheck> {
        let mut found: Vec<GroupLane> = Vec::new();
        let mut missing = false;
        let mut group: Option<QueueGroup> = None;
        let mut group_mismatch = false;
        let mut any_ejected = false;
        let mut any_live = false;
        let mut first_eject_reason: Option<String> = None;
        for repo in active_repos {
            let Some(registry) = self.read_registry(&repo.repo_id)? else {
                missing = true;
                continue;
            };
            let Some(entry) = registry
                .queue
                .iter()
                .find(|entry| entry.session_id == *id)
                .cloned()
            else {
                missing = true;
                continue;
            };
            let pred = predecessor(&registry, &entry).cloned();
            if let QueuePhase::Ejected { reason } = &entry.phase {
                any_ejected = true;
                if first_eject_reason.is_none() {
                    first_eject_reason = Some(reason.clone());
                }
            } else {
                any_live = true;
            }
            match &entry.group {
                None => group_mismatch = true,
                Some(g) => match &group {
                    None => group = Some(g.clone()),
                    Some(expected) if expected != g => group_mismatch = true,
                    Some(_) => {}
                },
            }
            found.push(GroupLane {
                pin: entry.pin.clone(),
                repo: repo.clone(),
                snap: Snapshot { entry, pred },
            });
        }
        if found.is_empty() {
            return Err(not_enqueued(id));
        }
        let fallback_group = || {
            let mut repos: Vec<String> = record.repos.iter().map(|r| r.repo_id.clone()).collect();
            repos.sort();
            repos.dedup();
            QueueGroup { ticket: 1, repos }
        };
        let group = group.unwrap_or_else(fallback_group);
        if !missing && !group_mismatch && !any_live && any_ejected {
            return Ok(GroupCheck::AllEjected {
                reason: first_eject_reason.unwrap_or_else(|| "queue.session_moved".to_string()),
            });
        }
        if missing || group_mismatch || any_ejected {
            // Merge repos from all found groups so eject_group hits every remaining live lane.
            let mut union: BTreeSet<String> = group.repos.iter().cloned().collect();
            for lane in &found {
                if let Some(g) = &lane.snap.entry.group {
                    union.extend(g.repos.iter().cloned());
                }
            }
            return Ok(GroupCheck::Inconsistent {
                group: QueueGroup {
                    ticket: group.ticket,
                    repos: union.into_iter().collect(),
                },
            });
        }
        Ok(GroupCheck::Consistent {
            group,
            lanes: found,
        })
    }

    /// Record the result of the gates `queue_step` asked the caller to run.
    /// `heads` carries `(repo_id, head)` sorted ascending for every active lane.
    /// Single-repo callers may pass `&[]` to fall back to `head` on the single lane.
    pub fn queue_gated(
        &self,
        drive: &QueueDrive,
        head: &str,
        heads: &[(String, String)],
        failure: Option<GateFailure>,
    ) -> Result<QueueStep> {
        let id = drive.session_id.clone();
        let record = self.load_sid(&id)?;
        if record.repos.len() > 1 {
            return self.queue_gated_group(&record, head, heads, failure);
        }
        let repo = single_repo(&record)?.clone();
        if heads.len() > 1 {
            return Err(Error::usage(
                "queue.bad_arg",
                "single-repo session expects at most one head in queue_gated",
            ));
        }
        if let Some((r, h)) = heads.first()
            && (r != &repo.repo_id || h != head)
        {
            return Err(Error::usage(
                "queue.bad_arg",
                "heads entry does not match the single-repo session",
            ));
        }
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
                if current.state == SessionState::Gated
                    && repo_by_id(&current, &repo.repo_id)?.commit == head
                {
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

    fn queue_gated_group(
        &self,
        record: &SessionRecord,
        _head: &str,
        heads: &[(String, String)],
        failure: Option<GateFailure>,
    ) -> Result<QueueStep> {
        let id = SessionId::parse(record.id.clone())?;
        let active_repos = active_repos_sorted(record);
        if active_repos.is_empty() {
            return Err(not_enqueued(&id));
        }
        // Validate heads matches exact active_repos set (no missing, dup, extra, or landed).
        let mut head_map = std::collections::BTreeMap::new();
        for (repo_id, h) in heads {
            if head_map.insert(repo_id.as_str(), h.as_str()).is_some() {
                return Err(Error::usage(
                    "queue.bad_arg",
                    format!("duplicate repo_id {repo_id} in queue_gated heads"),
                ));
            }
        }
        let expected_set: BTreeSet<&str> =
            active_repos.iter().map(|r| r.repo_id.as_str()).collect();
        let actual_set: BTreeSet<&str> = head_map.keys().copied().collect();
        if actual_set != expected_set {
            return Err(Error::usage(
                "queue.bad_arg",
                "queue_gated heads must match the exact active repository set",
            ));
        }
        let (group, lanes) = match self.check_group_lanes(&id, record, &active_repos)? {
            GroupCheck::Consistent { group, lanes } => (group, lanes),
            GroupCheck::AllEjected { reason } => {
                return Err(with_code(
                    reason.as_str(),
                    format!("session {id} was ejected ({reason})"),
                ));
            }
            GroupCheck::Inconsistent { group } => {
                return self.eject_group(
                    record,
                    &group,
                    "queue.group_inconsistent",
                    &group_inconsistent(&id),
                );
            }
        };
        let git = self.git();
        let mut bases: Vec<String> = Vec::with_capacity(lanes.len());
        let mut expected_heads: Vec<String> = Vec::with_capacity(lanes.len());
        for lane in &lanes {
            let expected_head = head_map[lane.repo.repo_id.as_str()];
            let (base, phase_head) = match &lane.snap.entry.phase {
                QueuePhase::Gating { base, head }
                | QueuePhase::Ready { base, head }
                | QueuePhase::Approval { base, head } => (base.clone(), head.clone()),
                _ => {
                    return self.eject_group(record, &group, "queue.session_moved", &moved(&id));
                }
            };
            if phase_head != expected_head {
                return self.eject_group(record, &group, "queue.session_moved", &moved(&id));
            }
            let (commit, _) = match clean_head(&git, &lane.repo) {
                Ok(pair) => pair,
                Err(error) => {
                    return self.eject_group(record, &group, &error.code, &error);
                }
            };
            if commit != expected_head {
                return self.eject_group(record, &group, "queue.session_moved", &moved(&id));
            }
            bases.push(base);
            expected_heads.push(expected_head.to_string());
        }
        if let Some(failure) = failure {
            let error = Error::operational(
                "queue.gate_failed",
                format!("gate {} exited {}", failure.gate, failure.exit),
            )
            .with_detail_list("gate", vec![failure.gate])
            .with_detail_list("exit", vec![failure.exit.to_string()]);
            return self.eject_group(record, &group, "queue.gate_failed", &error);
        }
        let write_ready = |rec: &SessionRecord| -> Result<QueueStep> {
            for ((lane, base), expected_head) in
                lanes.iter().zip(bases.iter()).zip(expected_heads.iter())
            {
                if matches!(&lane.snap.entry.phase, QueuePhase::Ready { base: b, head: h } if b == base && h == expected_head)
                {
                    continue;
                }
                if !self.write_phase(
                    &lane.repo.repo_id,
                    &lane.snap,
                    QueuePhase::Ready {
                        base: base.clone(),
                        head: expected_head.clone(),
                    },
                    rec,
                )? {
                    return Ok(QueueStep::Retry);
                }
            }
            Ok(QueueStep::Ready {
                head: expected_heads[0].clone(),
                position: 0,
            })
        };
        let write_approval = |rec: &SessionRecord| -> Result<QueueStep> {
            for ((lane, base), expected_head) in
                lanes.iter().zip(bases.iter()).zip(expected_heads.iter())
            {
                if matches!(&lane.snap.entry.phase, QueuePhase::Approval { base: b, head: h } if b == base && h == expected_head)
                {
                    continue;
                }
                if !self.write_phase(
                    &lane.repo.repo_id,
                    &lane.snap,
                    QueuePhase::Approval {
                        base: base.clone(),
                        head: expected_head.clone(),
                    },
                    rec,
                )? {
                    return Ok(QueueStep::Retry);
                }
            }
            Ok(QueueStep::AwaitingApproval {
                head: expected_heads[0].clone(),
            })
        };
        match self.gate(id.as_str()) {
            Ok(_) => write_ready(record),
            Err(error) if error.code == "session.invalid_transition" => {
                let current = self.load_sid(&id)?;
                let all_match = current.state == SessionState::Gated
                    && lanes.iter().zip(expected_heads.iter()).all(|(lane, h)| {
                        repo_by_id(&current, &lane.repo.repo_id).is_ok_and(|repo| repo.commit == *h)
                    });
                if all_match {
                    write_ready(&current)
                } else {
                    self.eject_group(record, &group, &error.code, &error)
                }
            }
            Err(error) if error.code == "record.approval_missing" => write_approval(record),
            Err(error) => self.eject_group(record, &group, &error.code, &error),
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
        if let Some(group) = head.group.clone() {
            return self.help_land_group(record, &helped, &group, help);
        }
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

    fn help_land_group(
        &self,
        _record: &SessionRecord,
        helped: &SessionId,
        group: &QueueGroup,
        _help: &HelpLand,
    ) -> Result<Option<SessionId>> {
        let all_ready = |rec: &SessionRecord| -> Result<bool> {
            let active: Vec<&String> = group
                .repos
                .iter()
                .filter(|r| !rec.landed_repos.contains(*r))
                .collect();
            if active.is_empty() {
                return Ok(false);
            }
            let git = self.git();
            for repo_id in active {
                let Some(registry) = self.read_registry(repo_id)? else {
                    return Ok(false);
                };
                let Some(entry) = registry
                    .queue
                    .iter()
                    .find(|e| e.session_id == *helped && !e.phase.is_ejected())
                else {
                    return Ok(false);
                };
                if entry.group.as_ref() != Some(group) {
                    return Ok(false);
                }
                let live = live_entries(&registry, &entry.pin);
                if live.first().map(|e| &e.session_id) != Some(helped) {
                    return Ok(false);
                }
                let QueuePhase::Ready { base, .. } = &entry.phase else {
                    return Ok(false);
                };
                let meta = git.open_meta(&RepoId::parse(repo_id.clone())?)?;
                let Some(tip) = branch_tip(&git, &meta, &entry.pin)? else {
                    return Ok(false);
                };
                if base != &tip {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        let helped_record = self.load_sid(helped)?;
        if !all_ready(&helped_record)? {
            return Ok(None);
        }
        let Some(drive) = self.drive_of(helped)? else {
            return Ok(None);
        };
        let helped_record = self.load_sid(helped)?;
        if !all_ready(&helped_record)? {
            return Ok(None);
        }
        match self.land_inner(helped.as_str(), true) {
            Ok(_) => {
                let _ = drive;
                Ok(Some(helped.clone()))
            }
            Err(error) => {
                if error.code == "session.cleanup_pending" {
                    return Err(error);
                }
                let stored = self.load_sid(helped)?;
                let remaining = self.finish_partial_land_cleanup(helped, &stored, group)?;
                if !remaining.is_empty() {
                    let _ = self.apply_group_land_error(&stored, group, &remaining, error)?;
                }
                let _ = drive;
                Ok(Some(helped.clone()))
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
                heads: vec![(repo_id.clone(), head.clone())],
                head: head.clone(),
                gates: record.required_gates.clone(),
            }),
            QueuePhase::Approval { base, head } if base == desired => {
                self.poll_approval(record, repo_id, snap, base, head)
            }
            QueuePhase::Waiting
                if record.state == SessionState::Gated && repo.base_commit == desired =>
            {
                let head = repo.commit.clone();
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

    fn land_head_group(
        &self,
        record: &SessionRecord,
        group: &QueueGroup,
        lanes: &[GroupLane],
    ) -> Result<QueueStep> {
        let id = SessionId::parse(record.id.clone())?;
        let first_head = lanes[0].snap.entry.phase.head().unwrap_or("").to_string();
        match self.land_inner(record.id.as_str(), true) {
            Ok(landed) => {
                let commit = landed
                    .repos
                    .first()
                    .map(|repo| repo.commit.clone())
                    .unwrap_or(first_head);
                Ok(QueueStep::Landed { commit })
            }
            Err(error) if error.code == "session.cleanup_pending" => Err(error),
            Err(error) => {
                let stored = self.load_sid(&id)?;
                let remaining = self.finish_partial_land_cleanup(&id, &stored, group)?;
                if remaining.is_empty() {
                    Err(error)
                } else {
                    self.apply_group_land_error(&stored, group, &remaining, error)
                }
            }
        }
    }

    fn finish_partial_land_cleanup(
        &self,
        id: &SessionId,
        stored: &SessionRecord,
        group: &QueueGroup,
    ) -> Result<Vec<String>> {
        let mut landed_sorted = stored.landed_repos.clone();
        landed_sorted.sort();
        for repo_id in &landed_sorted {
            self.release_session_entries(id, repo_id)?;
        }
        let mut remaining = Vec::new();
        for repo_id in &group.repos {
            if stored.landed_repos.contains(repo_id) {
                continue;
            }
            if self
                .read_registry(repo_id)?
                .is_some_and(|registry| registry.queue.iter().any(|entry| entry.session_id == *id))
            {
                remaining.push(repo_id.clone());
            }
        }
        Ok(remaining)
    }

    fn apply_group_land_error(
        &self,
        record: &SessionRecord,
        group: &QueueGroup,
        remaining: &[String],
        error: Error,
    ) -> Result<QueueStep> {
        let id = SessionId::parse(record.id.clone())?;
        let mut first_head = String::new();
        let mut lane_snaps: Vec<(String, Snapshot, String, String)> = Vec::new();
        for repo_id in remaining {
            if let Ok((_, snap)) = self.lane_snap(repo_id, &id) {
                let base = snap.entry.phase.base().unwrap_or("").to_string();
                let head = snap.entry.phase.head().unwrap_or("").to_string();
                if first_head.is_empty() {
                    first_head = head.clone();
                }
                lane_snaps.push((repo_id.clone(), snap, base, head));
            }
        }
        match error.code.as_str() {
            "record.approval_missing"
            | "record.approvals_insufficient"
            | "session.high_risk_approval_missing" => {
                for (repo_id, snap, base, head) in lane_snaps {
                    if !self.write_phase(
                        &repo_id,
                        &snap,
                        QueuePhase::Approval { base, head },
                        record,
                    )? {
                        return Ok(QueueStep::Retry);
                    }
                }
                Ok(QueueStep::AwaitingApproval { head: first_head })
            }
            "land.not_fast_forward" | "land.base_not_landed" => {
                for (repo_id, snap, _, _) in lane_snaps {
                    if !self.write_phase(&repo_id, &snap, QueuePhase::Waiting, record)? {
                        return Ok(QueueStep::Retry);
                    }
                }
                Ok(QueueStep::Retry)
            }
            _ => self.eject_group(record, group, &error.code, &error),
        }
    }

    fn poll_approval_group(
        &self,
        record: &SessionRecord,
        group: &QueueGroup,
        lanes: &[GroupLane],
        tips: &[(String, RepoMeta, String)],
    ) -> Result<QueueStep> {
        let id = SessionId::parse(record.id.clone())?;
        let current = self.load_sid(&id)?;
        let first_head = lanes[0].snap.entry.phase.head().unwrap_or("").to_string();
        let to_ready = |rec: &SessionRecord| -> Result<QueueStep> {
            for (lane, (_, _, tip)) in lanes.iter().zip(tips.iter()) {
                let head = lane.snap.entry.phase.head().unwrap_or("").to_string();
                if matches!(&lane.snap.entry.phase, QueuePhase::Ready { base, head: h } if base == tip && h == &head)
                {
                    continue;
                }
                if !self.write_phase(
                    &lane.repo.repo_id,
                    &lane.snap,
                    QueuePhase::Ready {
                        base: tip.clone(),
                        head,
                    },
                    rec,
                )? {
                    return Ok(QueueStep::Retry);
                }
            }
            Ok(QueueStep::Ready {
                head: first_head.clone(),
                position: 0,
            })
        };
        if current.state == SessionState::Active {
            return match self.gate(current.id.as_str()) {
                Ok(_) => to_ready(&current),
                Err(error) if error.code == "record.approval_missing" => {
                    Ok(QueueStep::AwaitingApproval { head: first_head })
                }
                Err(error) if error.code == "session.invalid_transition" => {
                    let reloaded = self.load_sid(&id)?;
                    let all_match = reloaded.state == SessionState::Gated
                        && lanes.iter().all(|lane| {
                            let expected = lane.snap.entry.phase.head().unwrap_or("");
                            repo_by_id(&reloaded, &lane.repo.repo_id)
                                .is_ok_and(|repo| repo.commit == expected)
                        });
                    if all_match {
                        to_ready(&reloaded)
                    } else {
                        self.eject_group(&reloaded, group, &error.code, &error)
                    }
                }
                Err(error) => self.eject_group(&current, group, &error.code, &error),
            };
        }
        if current.state == SessionState::Gated {
            let workspace = self.workspaces().load(&current.workspace)?;
            assert_no_ranked_lock();
            return match self.verify_gates(&current, &workspace, approval_floor(&current), true) {
                Ok(_) => to_ready(&current),
                Err(error) if error.code == "record.approval_missing" => {
                    Ok(QueueStep::AwaitingApproval { head: first_head })
                }
                Err(error) => self.eject_group(&current, group, &error.code, &error),
            };
        }
        self.eject_group(&current, group, "queue.session_moved", &moved(&current.id))
    }

    fn group_rebase(
        &self,
        record: &SessionRecord,
        group: &QueueGroup,
        lanes: &[GroupLane],
        tips: &[(String, RepoMeta, String)],
    ) -> Result<QueueStep> {
        let id = SessionId::parse(record.id.clone())?;
        if self.files.read_pending(&id)?.is_some() {
            return Ok(QueueStep::Retry);
        }
        if !matches!(record.state, SessionState::Gated | SessionState::Active) {
            return self.eject_group(record, group, "queue.session_moved", &moved(&record.id));
        }
        let git = self.git();
        // Pre-flight ALL active repos before any worktree write or Rebasing phase write.
        for (lane, (_, meta, tip)) in lanes.iter().zip(tips.iter()) {
            let already_at_tip = matches!(
                &lane.snap.entry.phase,
                QueuePhase::Gating { base, .. }
                    | QueuePhase::Approval { base, .. }
                    | QueuePhase::Ready { base, .. }
                if base == tip
            );
            if already_at_tip || matches!(lane.snap.entry.phase, QueuePhase::Rebasing { .. }) {
                continue;
            }
            let (commit, _) = match clean_head(&git, &lane.repo) {
                Ok(head) => head,
                Err(error) => {
                    return self.eject_group(record, group, &error.code, &error);
                }
            };
            if commit != lane.repo.commit {
                return self.eject_group(record, group, "queue.session_moved", &moved(&record.id));
            }
            if lane.repo.base_commit != *tip {
                let session_paths =
                    diff_paths(&git, meta, &lane.repo.base_commit, &lane.repo.commit)?;
                let upstream = diff_paths(&git, meta, &lane.repo.base_commit, tip)?;
                let overlap: Vec<String> = folded_overlap(&session_paths, &upstream)
                    .into_iter()
                    .map(|path| format!("{}:{path}", lane.repo.repo_id))
                    .collect();
                if !overlap.is_empty() {
                    let error = Error::operational(
                        "queue.overlap",
                        format!("{} path(s) overlap the rebase upstream", overlap.len()),
                    )
                    .with_detail_list("paths", overlap);
                    return self.eject_group(record, group, "queue.overlap", &error);
                }
            }
        }
        // Loop active repos ascending, rebasing or recovering each onto its tip_r.
        let mut heads: Vec<(String, String)> = Vec::with_capacity(lanes.len());
        for (lane, (_, meta, tip)) in lanes.iter().zip(tips.iter()) {
            let already_at_tip = match &lane.snap.entry.phase {
                QueuePhase::Gating { base, head }
                | QueuePhase::Approval { base, head }
                | QueuePhase::Ready { base, head }
                    if base == tip =>
                {
                    Some(head.clone())
                }
                _ => None,
            };
            if let Some(head) = already_at_tip {
                heads.push((lane.repo.repo_id.clone(), head));
                continue;
            }
            if let QueuePhase::Rebasing { from, onto } = lane.snap.entry.phase.clone() {
                match self.recover_rebase_inner(
                    record,
                    &lane.repo,
                    meta,
                    &lane.snap,
                    &from,
                    &onto,
                    Some(group),
                    tip,
                    false,
                )? {
                    RebaseOutcomeStep::Adopted { head } => {
                        heads.push((lane.repo.repo_id.clone(), head));
                    }
                    RebaseOutcomeStep::Step(step) => return Ok(step),
                }
                continue;
            }
            if lane.repo.base_commit == *tip {
                heads.push((lane.repo.repo_id.clone(), lane.repo.commit.clone()));
                continue;
            }
            let (commit, tree) = match clean_head(&git, &lane.repo) {
                Ok(head) => head,
                Err(error) => {
                    return self.eject_group(record, group, &error.code, &error);
                }
            };
            if !self.write_phase(
                &lane.repo.repo_id,
                &lane.snap,
                QueuePhase::Rebasing {
                    from: lane.repo.commit.clone(),
                    onto: tip.clone(),
                },
                record,
            )? {
                return Ok(QueueStep::Retry);
            }
            self.step("session.queue.rebase.1")?;
            let fresh = self.lane_snap(&lane.repo.repo_id, &id)?.1;
            let current = self.load_sid(&id)?;
            let current_repo = repo_by_id(&current, &lane.repo.repo_id)?.clone();
            match self.rebase_git_inner(
                &current,
                &current_repo,
                meta,
                &fresh,
                &current_repo.base_commit,
                &commit,
                &tree,
                tip,
                Some(group),
                false,
            )? {
                RebaseOutcomeStep::Adopted { head } => {
                    heads.push((lane.repo.repo_id.clone(), head));
                }
                RebaseOutcomeStep::Step(step) => return Ok(step),
            }
        }
        // Step 3: once EVERY active repo is rebased onto tip_r, write Gating ascending.
        let current = self.load_sid(&id)?;
        for ((lane, (_, _, tip)), (_, head)) in lanes.iter().zip(tips.iter()).zip(heads.iter()) {
            let fresh = self.lane_snap(&lane.repo.repo_id, &id)?.1;
            if matches!(&fresh.entry.phase, QueuePhase::Gating { base, head: h } if base == tip && h == head)
            {
                continue;
            }
            if !self.write_phase(
                &lane.repo.repo_id,
                &fresh,
                QueuePhase::Gating {
                    base: tip.clone(),
                    head: head.clone(),
                },
                &current,
            )? {
                return Ok(QueueStep::Retry);
            }
        }
        assert_no_ranked_lock();
        Ok(QueueStep::RunGates {
            head: heads[0].1.clone(),
            heads,
            gates: current.required_gates.clone(),
        })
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
        match self.rebase_git_inner(
            record,
            repo,
            meta,
            &fresh,
            &repo.base_commit,
            &commit,
            &tree,
            onto,
            None,
            true,
        )? {
            RebaseOutcomeStep::Step(step) => Ok(step),
            RebaseOutcomeStep::Adopted { head } => Ok(QueueStep::RunGates {
                heads: vec![(repo.repo_id.clone(), head.clone())],
                head,
                gates: record.required_gates.clone(),
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn recover_rebase_inner(
        &self,
        record: &SessionRecord,
        repo: &crate::model::RepoRecord,
        meta: &RepoMeta,
        snap: &Snapshot,
        from: &str,
        onto: &str,
        group: Option<&QueueGroup>,
        tip: &str,
        commit_gating: bool,
    ) -> Result<RebaseOutcomeStep> {
        let eject_err = |code: &str, error: &Error| -> Result<RebaseOutcomeStep> {
            let step = match group {
                Some(g) => self.eject_group(record, g, code, error)?,
                None => self.eject(record, &repo.repo_id, snap, code, error)?,
            };
            Ok(RebaseOutcomeStep::Step(step))
        };
        let git = self.git();
        let path = PathBuf::from(&repo.worktree);
        if rebase_in_progress(&git, &path)? {
            rebase_abort(&git, &path)?;
        }
        if !is_clean(&git, &path)? {
            let error = dirty(&repo.worktree);
            return eject_err(&error.code, &error);
        }
        let (head, _) = head_of(&git, &path)?;
        let record = self.load_sid(&snap.entry.session_id)?;
        let repo = repo_by_id(&record, &repo.repo_id)?.clone();
        if !commit_gating && onto != tip && repo.commit == from && head == from {
            let fresh = self.lane_snap(&repo.repo_id, &snap.entry.session_id)?.1;
            let _ = self.write_phase(&repo.repo_id, &fresh, QueuePhase::Waiting, &record)?;
            return Ok(RebaseOutcomeStep::Step(QueueStep::Retry));
        }
        if repo.commit == from && head == from {
            if self.files.read_pending(&snap.entry.session_id)?.is_some() {
                return Ok(RebaseOutcomeStep::Step(QueueStep::Retry));
            }
            return self.rebase_git_inner(
                &record,
                &repo,
                meta,
                snap,
                &repo.base_commit,
                from,
                &repo.tree,
                onto,
                group,
                commit_gating,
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
                    return Ok(RebaseOutcomeStep::Step(QueueStep::Retry));
                }
                self.step("session.queue.rebase.3")?;
                let fresh = self.lane_snap(&repo.repo_id, &snap.entry.session_id)?.1;
                let current = self.load_sid(&snap.entry.session_id)?;
                if !commit_gating {
                    if onto != tip {
                        let _ =
                            self.write_phase(&repo.repo_id, &fresh, QueuePhase::Waiting, &current)?;
                        return Ok(RebaseOutcomeStep::Step(QueueStep::Retry));
                    }
                    return Ok(RebaseOutcomeStep::Adopted { head: commit });
                }
                let gates = current.required_gates.clone();
                let step = self.commit_phase(
                    &repo.repo_id,
                    &fresh,
                    QueuePhase::Gating {
                        base: onto.to_string(),
                        head: commit.clone(),
                    },
                    &current,
                    QueueStep::RunGates {
                        heads: vec![(repo.repo_id.clone(), commit.clone())],
                        head: commit,
                        gates,
                    },
                )?;
                return Ok(RebaseOutcomeStep::Step(step));
            }
            return eject_err("queue.session_moved", &moved(&record.id));
        }
        if repo.commit == head && repo.base_commit == onto {
            self.finish_adopt_epilogue(&snap.entry.session_id)?;
            let fresh = self.lane_snap(&repo.repo_id, &snap.entry.session_id)?.1;
            let current = self.load_sid(&snap.entry.session_id)?;
            if !commit_gating {
                if onto != tip {
                    let _ =
                        self.write_phase(&repo.repo_id, &fresh, QueuePhase::Waiting, &current)?;
                    return Ok(RebaseOutcomeStep::Step(QueueStep::Retry));
                }
                return Ok(RebaseOutcomeStep::Adopted { head });
            }
            let gates = current.required_gates.clone();
            let step = self.commit_phase(
                &repo.repo_id,
                &fresh,
                QueuePhase::Gating {
                    base: onto.to_string(),
                    head: head.clone(),
                },
                &current,
                QueueStep::RunGates {
                    heads: vec![(repo.repo_id.clone(), head.clone())],
                    head,
                    gates,
                },
            )?;
            return Ok(RebaseOutcomeStep::Step(step));
        }
        eject_err("queue.session_moved", &moved(&record.id))
    }

    #[allow(clippy::too_many_arguments)]
    fn rebase_git_inner(
        &self,
        record: &SessionRecord,
        repo: &crate::model::RepoRecord,
        meta: &RepoMeta,
        snap: &Snapshot,
        base: &str,
        from: &str,
        from_tree: &str,
        onto: &str,
        group: Option<&QueueGroup>,
        commit_gating: bool,
    ) -> Result<RebaseOutcomeStep> {
        let eject_err = |code: &str, error: &Error| -> Result<RebaseOutcomeStep> {
            let step = match group {
                Some(g) => self.eject_group(record, g, code, error)?,
                None => self.eject(record, &repo.repo_id, snap, code, error)?,
            };
            Ok(RebaseOutcomeStep::Step(step))
        };
        let git = self.git();
        let path = PathBuf::from(&repo.worktree);
        let outcome = rebase_onto(&git, &path, &repo.branch, base, onto)?;
        if outcome == RebaseOutcome::Conflict {
            let (head, _) = head_of(&git, &path)?;
            if head != from {
                return eject_err("queue.session_moved", &moved(&record.id));
            }
            let error = Error::operational(
                "queue.rebase_conflict",
                format!(
                    "rebase of {} onto {onto} conflicted and was aborted",
                    record.id
                ),
            );
            return eject_err("queue.rebase_conflict", &error);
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
            return eject_err("queue.rebase_unverified", &error);
        }
        if !self.adopt(
            record, repo, snap, base, from, from_tree, onto, &head, &tree,
        )? {
            return Ok(RebaseOutcomeStep::Step(QueueStep::Retry));
        }
        self.step("session.queue.rebase.3")?;
        if !commit_gating {
            return Ok(RebaseOutcomeStep::Adopted { head });
        }
        let fresh = self.lane_snap(&repo.repo_id, &snap.entry.session_id)?.1;
        let current = self.load_sid(&snap.entry.session_id)?;
        let gates = current.required_gates.clone();
        if !self.write_phase(
            &repo.repo_id,
            &fresh,
            QueuePhase::Gating {
                base: onto.to_string(),
                head: head.clone(),
            },
            &current,
        )? {
            return Ok(RebaseOutcomeStep::Step(QueueStep::Retry));
        }
        assert_no_ranked_lock();
        Ok(RebaseOutcomeStep::Step(QueueStep::RunGates {
            heads: vec![(repo.repo_id.clone(), head.clone())],
            head,
            gates,
        }))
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
            let stored_repo = repo_by_id(&stored, &repo.repo_id)?;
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

    fn eject_group(
        &self,
        record: &SessionRecord,
        group: &QueueGroup,
        code: &str,
        error: &Error,
    ) -> Result<QueueStep> {
        let id = SessionId::parse(record.id.clone())?;
        let reason = if eject_reason_ok(code) {
            code.to_string()
        } else {
            "queue.session_moved".to_string()
        };
        let mut phase_was: Option<String> = None;
        for repo_id in &group.repos {
            if self.read_registry(repo_id)?.is_none() {
                continue;
            }
            let _registry = self.lock_registry(repo_id)?;
            let Some(mut registry) = self.read_registry(repo_id)? else {
                continue;
            };
            let Some(entry) = registry
                .queue
                .iter_mut()
                .find(|entry| entry.session_id == id)
            else {
                continue;
            };
            if entry.phase.is_ejected() {
                continue;
            }
            if phase_was.is_none() {
                phase_was = Some(entry.phase.as_str().to_string());
            }
            entry.phase = QueuePhase::Ejected {
                reason: reason.clone(),
            };
            registry.epoch = next_epoch(repo_id, registry.epoch)?;
            self.write_registry(repo_id, &mut registry)?;
        }
        self.emit(
            "session.queue.ejected",
            record,
            json!({"reason": reason, "phase_was": phase_was.unwrap_or_else(|| "missing".to_string())}),
        )?;
        Err(error.clone())
    }

    fn multi_state_path(&self) -> PathBuf {
        self.leases_dir().join(QUEUE_MULTI_FILE)
    }

    fn lock_multi(&self) -> Result<Box<dyn LockHandle>> {
        lock_with(
            self.host.fs,
            &self.leases_dir().join(QUEUE_MULTI_LOCK),
            LockMode::Exclusive,
            self.home.lock_deadline_ns(),
            self.host.clock,
        )
    }

    fn read_multi_state(&self) -> Result<Option<MultiQueueState>> {
        match self.host.fs.read(&self.multi_state_path()) {
            Ok(bytes) => parse_multi_state(&bytes).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Error::from_io("lease.registry_read", error)),
        }
    }

    fn write_multi_state(&self, state: &MultiQueueState) -> Result<()> {
        let body = render_multi_state(state)?;
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &self.multi_state_path(),
            &body,
            FileMode::Private,
        )
        .map_err(|error| Error::from_io("lease.registry_write", error))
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

fn repo_by_id<'a>(
    record: &'a SessionRecord,
    repo_id: &str,
) -> Result<&'a crate::model::RepoRecord> {
    record
        .repos
        .iter()
        .find(|repo| repo.repo_id == repo_id)
        .ok_or_else(|| {
            Error::invariant(
                "session.record_corrupt",
                format!("session {} is missing repository {repo_id}", record.id),
            )
        })
}

fn active_repos_sorted(record: &SessionRecord) -> Vec<crate::model::RepoRecord> {
    let mut active: Vec<crate::model::RepoRecord> = record
        .repos
        .iter()
        .filter(|repo| !record.landed_repos.contains(&repo.repo_id))
        .cloned()
        .collect();
    active.sort_by(|a, b| a.repo_id.cmp(&b.repo_id));
    active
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

fn group_inconsistent(id: impl std::fmt::Display) -> Error {
    Error::operational(
        "queue.group_inconsistent",
        format!("multi-repo queue group for session {id} was inconsistent and ejected"),
    )
}

fn multi_corrupt(why: &str) -> Error {
    Error::invariant(
        "lease.registry_corrupt",
        format!("multi-repo queue state: {why}"),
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
        | "queue.group_too_large"
        | "queue.bad_arg"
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
        if let Some(group) = &entry.group {
            validate_group(group)?;
        }
    }
    Ok(())
}

fn validate_group(group: &QueueGroup) -> std::result::Result<(), String> {
    if group.ticket < 1 {
        return Err("queue group ticket must be >= 1".to_string());
    }
    validate_group_repos(&group.repos)
}

fn validate_group_repos(repos: &[String]) -> std::result::Result<(), String> {
    if repos.len() < 2 || repos.len() > MAX_QUEUE_GROUP_REPOS {
        return Err(format!(
            "queue group repos must have 2..={MAX_QUEUE_GROUP_REPOS} entries"
        ));
    }
    for repo in repos {
        RepoId::parse(repo.clone()).map_err(|error| error.message)?;
    }
    for pair in repos.windows(2) {
        if pair[0] >= pair[1] {
            return Err("queue group repos must be distinct and sorted ascending".to_string());
        }
    }
    Ok(())
}

fn group_from_json(value: &Value) -> std::result::Result<QueueGroup, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "queue group must be an object".to_string())?;
    let keys: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = ["ticket", "repos"].into_iter().collect();
    if keys != expected {
        return Err("queue group has missing or extra fields".to_string());
    }
    let ticket = object
        .get("ticket")
        .and_then(Value::as_u64)
        .ok_or_else(|| "queue group ticket must be an unsigned integer".to_string())?;
    let repos = object
        .get("repos")
        .and_then(Value::as_array)
        .ok_or_else(|| "queue group repos must be an array".to_string())?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_string)
                .ok_or_else(|| "queue group repo id must be a string".to_string())
        })
        .collect::<std::result::Result<Vec<String>, String>>()?;
    let group = QueueGroup { ticket, repos };
    validate_group(&group)?;
    Ok(group)
}

pub(crate) fn parse_multi_state(bytes: &[u8]) -> Result<MultiQueueState> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|error| multi_corrupt(&error.to_string()))?;
    let object = value
        .as_object()
        .ok_or_else(|| multi_corrupt("expected object"))?;
    let keys: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = ["schema", "next_ticket", "pending"].into_iter().collect();
    if keys != expected {
        return Err(multi_corrupt("missing or extra top-level fields"));
    }
    if object.get("schema").and_then(Value::as_u64) != Some(u64::from(MULTI_QUEUE_SCHEMA)) {
        return Err(multi_corrupt("unknown or missing schema"));
    }
    let next_ticket = object
        .get("next_ticket")
        .and_then(Value::as_u64)
        .ok_or_else(|| multi_corrupt("next_ticket must be an unsigned integer"))?;
    let pending_value = object
        .get("pending")
        .ok_or_else(|| multi_corrupt("missing pending"))?;
    let pending = if pending_value.is_null() {
        None
    } else {
        let p = pending_value
            .as_object()
            .ok_or_else(|| multi_corrupt("pending must be null or an object"))?;
        let p_keys: BTreeSet<&str> = p.keys().map(String::as_str).collect();
        let p_expected: BTreeSet<&str> =
            ["session", "ticket", "repos", "pins"].into_iter().collect();
        if p_keys != p_expected {
            return Err(multi_corrupt("pending has missing or extra fields"));
        }
        let session = required_str(p, "session")
            .and_then(|text| SessionId::parse(text).map_err(|error| error.message))
            .map_err(|why| multi_corrupt(&why))?;
        let ticket = p
            .get("ticket")
            .and_then(Value::as_u64)
            .ok_or_else(|| multi_corrupt("pending ticket must be an unsigned integer"))?;
        if ticket < 1 || ticket > next_ticket {
            return Err(multi_corrupt("pending ticket out of range"));
        }
        let repos = p
            .get("repos")
            .and_then(Value::as_array)
            .ok_or_else(|| multi_corrupt("pending repos must be an array"))?
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| multi_corrupt("pending repo id must be a string"))
            })
            .collect::<Result<Vec<String>>>()?;
        validate_group_repos(&repos).map_err(|why| multi_corrupt(&why))?;
        let pins = p
            .get("pins")
            .and_then(Value::as_array)
            .ok_or_else(|| multi_corrupt("pending pins must be an array"))?
            .iter()
            .map(|item| {
                let pin = item
                    .as_str()
                    .ok_or_else(|| multi_corrupt("pending pin must be a string"))?;
                if pin.starts_with("commit:") {
                    return Err(multi_corrupt("pending pin cannot be a commit pin"));
                }
                GitRef::parse(pin.to_string()).map_err(|error| multi_corrupt(&error.message))?;
                Ok(pin.to_string())
            })
            .collect::<Result<Vec<String>>>()?;
        if pins.len() != repos.len() {
            return Err(multi_corrupt("pending pins length must match repos length"));
        }
        Some(MultiEnterPending {
            session,
            ticket,
            repos,
            pins,
        })
    };
    Ok(MultiQueueState {
        schema: MULTI_QUEUE_SCHEMA,
        next_ticket,
        pending,
    })
}

pub(crate) fn render_multi_state(state: &MultiQueueState) -> Result<Vec<u8>> {
    if state.schema != MULTI_QUEUE_SCHEMA {
        return Err(multi_corrupt("invalid schema"));
    }
    let pending_json = match &state.pending {
        None => Value::Null,
        Some(p) => {
            if p.ticket < 1 || p.ticket > state.next_ticket {
                return Err(multi_corrupt("pending ticket out of range"));
            }
            validate_group_repos(&p.repos).map_err(|why| multi_corrupt(&why))?;
            if p.pins.len() != p.repos.len() {
                return Err(multi_corrupt("pending pins length must match repos length"));
            }
            for pin in &p.pins {
                if pin.starts_with("commit:") {
                    return Err(multi_corrupt("pending pin cannot be a commit pin"));
                }
                GitRef::parse(pin.clone()).map_err(|error| multi_corrupt(&error.message))?;
            }
            json!({
                "session": p.session.as_str(),
                "ticket": p.ticket,
                "repos": p.repos,
                "pins": p.pins,
            })
        }
    };
    canonical_json(&json!({
        "schema": state.schema,
        "next_ticket": state.next_ticket,
        "pending": pending_json,
    }))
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
    let has_group = object.contains_key("group");
    if has_group {
        expected.insert("group");
    }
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
    let group = match object.get("group") {
        Some(value) => Some(group_from_json(value)?),
        None => None,
    };
    Ok(QueueEntry {
        session_id,
        slug,
        namespace,
        pin,
        seq,
        phase,
        group,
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
    if let Some(group) = &entry.group {
        object.insert(
            "group".into(),
            json!({
                "ticket": group.ticket,
                "repos": group.repos,
            }),
        );
    }
    value
}
