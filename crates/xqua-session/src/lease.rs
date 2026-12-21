//! OwnedPaths leases: repo-relative path claims shared across sessions.
//!
//! One registry per repository lives at `state/leases/<repo_id>.json`, guarded
//! by the rank-75 `state/leases/<repo_id>.lock`. Every write is an atomic
//! rename, so gate, land, recover, and `ls` read lock-free. The directory is
//! created by the first claim or queue enter only; release, cleanup, and checks
//! never create it. There is no TTL: an entry leaves by explicit release, by its
//! session's cleanup, or by a reap once its holder is terminal or missing.
//!
//! The same file carries the merge queue lanes and the landing intents (schema
//! 2). A registry with neither renders as the Slice 3 schema 1 bytes.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use serde_json::{Value, json};
use xqua_cas::{canonical_json, hash::is_hex32};
use xqua_git::RepoId;
use xqua_os::{Error, FileMode, LockHandle, LockMode, Result, atomic_write, lock_with};

use crate::{
    model::{SessionId, SessionKind, SessionNamespace, SessionRecord, SessionState, validate_slug},
    queue::{
        MAX_INTENT_BYTES, MAX_INTENT_PATH_BYTES, MAX_INTENT_PATHS, QueueEntry, QueuePhase,
        check_queue, entry_from_json, entry_to_json,
    },
    record::SessionFiles,
    session::{RepoDiffs, Sessions, worktree_label},
};

/// Registry file schema version without queue or landing state.
pub const LEASE_SCHEMA: u32 = 1;
/// Registry file schema version with queue or landing state.
pub const LEASE_SCHEMA_QUEUE: u32 = 2;
/// Maximum bytes in one lease path spelling.
pub const MAX_LEASE_PATH_BYTES: usize = 1024;
/// Maximum paths in one claim or release call.
pub const MAX_PATHS_PER_CLAIM: usize = 256;
/// Maximum entries one session holds in one repository.
pub const MAX_LEASES_PER_SESSION_REPO: usize = 256;
/// Maximum entries in one repository registry.
pub const MAX_LEASES_PER_REPO: usize = 4096;

/// A leased repo-relative path. Spellings: `a/b.rs` is `Exact("a/b.rs")`,
/// `a/b/**` is `Prefix("a/b")`, and `**` is `Prefix("")` (the whole repo).
/// Built only by [`LeasePath::parse`], so arbitrary globs are unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LeasePath {
    /// One file.
    Exact(String),
    /// A directory and everything below it; empty is the whole repository.
    Prefix(String),
}

impl LeasePath {
    /// Parse a spelling: printable ASCII without `* ? [ ] { } \`, no leading or
    /// trailing `/`, no empty, `.`, `..`, or `.git` component, and `**` only as
    /// the whole final component.
    pub fn parse(spelling: &str) -> Result<Self> {
        if spelling.is_empty() || spelling.len() > MAX_LEASE_PATH_BYTES {
            return Err(Error::usage(
                "lease.bad_path",
                format!("a lease path is 1 to {MAX_LEASE_PATH_BYTES} bytes"),
            ));
        }
        if spelling == "**" {
            return Ok(Self::Prefix(String::new()));
        }
        let (body, prefix) = match spelling.strip_suffix("/**") {
            Some(body) => (body, true),
            None => (spelling, false),
        };
        let bad =
            |why: &str| Error::usage("lease.bad_path", format!("lease path {spelling:?} {why}"));
        if body
            .bytes()
            .any(|b| !(0x20..=0x7e).contains(&b) || b"*?[]{}\\".contains(&b))
        {
            return Err(bad(
                "must be printable ASCII without glob characters except a final /**",
            ));
        }
        for component in body.split('/') {
            if component.is_empty() || component == "." || component == ".." {
                return Err(bad("has an empty, `.`, or `..` component"));
            }
            if component.eq_ignore_ascii_case(".git") {
                return Err(bad("has a .git component"));
            }
        }
        Ok(if prefix {
            Self::Prefix(body.to_string())
        } else {
            Self::Exact(body.to_string())
        })
    }

    /// The canonical spelling.
    pub fn spelling(&self) -> String {
        match self {
            Self::Exact(path) => path.clone(),
            Self::Prefix(dir) if dir.is_empty() => "**".to_string(),
            Self::Prefix(dir) => format!("{dir}/**"),
        }
    }

    /// Case-folded spelling used to order registry entries.
    pub fn fold_key(&self) -> String {
        self.spelling().to_ascii_lowercase()
    }

    /// True when some path could be leased by both. Symmetric.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.folded().overlaps(&other.folded())
    }

    /// True when every path `other` covers is also covered by `self`.
    pub fn covers(&self, other: &Self) -> bool {
        self.folded().covers(&other.folded())
    }

    /// True when the git diff path `repo_rel` is covered.
    pub fn covers_path(&self, repo_rel: &str) -> bool {
        let path = repo_rel.to_ascii_lowercase();
        match self.folded() {
            Folded {
                prefix: false,
                path: exact,
            } => exact == path,
            Folded {
                prefix: true,
                path: dir,
            } => under(&path, &dir),
        }
    }

    fn folded(&self) -> Folded {
        match self {
            Self::Exact(path) => Folded {
                prefix: false,
                path: path.to_ascii_lowercase(),
            },
            Self::Prefix(dir) => Folded {
                prefix: true,
                path: dir.to_ascii_lowercase(),
            },
        }
    }

    fn depth(&self) -> usize {
        match self {
            Self::Prefix(dir) if dir.is_empty() => 0,
            Self::Exact(path) | Self::Prefix(path) => path.split('/').count(),
        }
    }
}

/// ASCII-lowercased components, compared fail closed for case-insensitive
/// filesystems.
struct Folded {
    prefix: bool,
    path: String,
}

impl Folded {
    fn overlaps(&self, other: &Self) -> bool {
        match (self.prefix, other.prefix) {
            (false, false) => self.path == other.path,
            (true, false) => under(&other.path, &self.path),
            (false, true) => under(&self.path, &other.path),
            (true, true) => {
                self.path == other.path
                    || under(&self.path, &other.path)
                    || under(&other.path, &self.path)
            }
        }
    }

    fn covers(&self, other: &Self) -> bool {
        match (self.prefix, other.prefix) {
            (false, false) => self.path == other.path,
            (false, true) => false,
            (true, false) => under(&other.path, &self.path),
            (true, true) => self.path == other.path || under(&other.path, &self.path),
        }
    }
}

/// True when `path` lies strictly below directory `dir` (`""` is the root).
fn under(path: &str, dir: &str) -> bool {
    dir.is_empty()
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// One held lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseEntry {
    /// The leased path.
    pub path: LeasePath,
    /// Holder session.
    pub session_id: SessionId,
    /// Holder slug at claim time.
    pub slug: String,
    /// Holder namespace at claim time.
    pub namespace: SessionNamespace,
    /// Registry epoch that committed the claim.
    pub seq: u64,
    /// Wall time in Unix milliseconds, as a decimal string.
    pub claimed_at: String,
}

/// A claim of paths in one repository.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseClaim {
    /// Repo id or worktree label; required when the session has several repos.
    pub repo: Option<String>,
    /// Lease path spellings.
    pub paths: Vec<String>,
}

/// The committed result of a claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseClaimOutcome {
    /// The claimed repository.
    pub repo_id: String,
    /// Registry epoch after the call.
    pub epoch: u64,
    /// Newly held spellings.
    pub claimed: Vec<String>,
    /// Requested spellings an existing own lease already covered.
    pub already_held: Vec<String>,
    /// Spellings now held through a wider claimed path: own leases replaced by
    /// it and narrower paths in the same request.
    pub subsumed: Vec<String>,
    /// Entries removed because their holder is terminal or missing.
    pub reaped: Vec<LeaseEntry>,
}

/// The committed result of a release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseReleaseOutcome {
    /// Repositories whose registry changed.
    pub repo_ids: Vec<String>,
    /// Released spellings.
    pub released: Vec<String>,
    /// Requested spellings the session did not hold.
    pub not_held: Vec<String>,
}

/// Filters for [`Sessions::leases`]; `None` matches everything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseFilter {
    /// Holder namespace.
    pub namespace: Option<SessionNamespace>,
    /// Repository id.
    pub repo_id: Option<String>,
    /// Holder session.
    pub session: Option<SessionId>,
}

/// One lease as listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseView {
    /// Repository id.
    pub repo_id: String,
    /// The entry.
    pub entry: LeaseEntry,
    /// True when the holder is terminal or missing; the next claim reaps it.
    pub stale: bool,
}

/// The paths an in-flight land is about to move.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntentPaths {
    /// Exactly these repo-relative diff paths.
    Listed(Vec<String>),
    /// Every path: the diff exceeded a cap or the land predates the registry.
    All,
}

/// A land between its intent write and its cleanup. A claim overlapping a
/// live intent fails with `lease.landing_in_flight`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandingIntent {
    /// The landing session.
    pub session_id: SessionId,
    /// Registry epoch that committed the intent.
    pub seq: u64,
    /// Paths the land changes.
    pub paths: IntentPaths,
}

impl IntentPaths {
    /// `Listed(changed)`, or `All` when any intent cap or path rule fails.
    fn of(changed: &[String]) -> Self {
        let total: usize = changed.iter().map(String::len).sum();
        if changed.len() > MAX_INTENT_PATHS
            || total > MAX_INTENT_BYTES
            || changed.iter().any(|path| !intent_path_ok(path))
        {
            Self::All
        } else {
            Self::Listed(changed.to_vec())
        }
    }

    fn overlaps(&self, requested: &LeasePath) -> bool {
        match self {
            Self::All => true,
            Self::Listed(paths) => paths.iter().any(|path| requested.covers_path(path)),
        }
    }
}

fn intent_path_ok(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_INTENT_PATH_BYTES
        && !path.contains('\0')
        && !path.starts_with('/')
}

#[derive(Debug, Default)]
pub(crate) struct Registry {
    pub(crate) epoch: u64,
    pub(crate) leases: Vec<LeaseEntry>,
    pub(crate) queue: Vec<QueueEntry>,
    pub(crate) landing: Vec<LandingIntent>,
}

impl Registry {
    /// True when `id` has a queue entry that is not an ejected tombstone.
    pub(crate) fn enqueued(&self, id: &SessionId) -> bool {
        self.queue.iter().any(|entry| {
            entry.session_id == *id && !matches!(entry.phase, QueuePhase::Ejected { .. })
        })
    }
}

impl Sessions<'_> {
    /// Claim paths in one repository for a `Created` or `Active` work session.
    /// All or nothing: a conflict with a live foreign lease or a cap breach
    /// writes nothing. Crash steps are `session.lease.claim.1` and `.2`.
    pub fn lease_claim(&self, id: &str, claim: &LeaseClaim) -> Result<LeaseClaimOutcome> {
        let id = SessionId::parse(id.to_string())?;
        if claim.paths.is_empty() {
            return Err(Error::usage(
                "lease.bad_path",
                "a claim needs at least one path",
            ));
        }
        let mut requested = parse_paths(&claim.paths)?;
        self.load_sid(&id)?;
        let (record, outcome) = {
            let _session = self.files.lock(&id)?;
            let record = self.load_sid(&id)?;
            if record.kind != SessionKind::Work
                || !matches!(record.state, SessionState::Created | SessionState::Active)
            {
                return Err(Error::usage(
                    "lease.session_state",
                    format!(
                        "a {} session in state {} cannot claim leases",
                        record.kind.as_str(),
                        record.state.as_str()
                    ),
                ));
            }
            if self.files.read_pending(&id)?.is_some() {
                return Err(Error::operational(
                    "lease.session_busy",
                    format!("session {id} has a transition in flight"),
                ));
            }
            let repo_id = resolve_repo(&record, claim.repo.as_deref())?;
            self.host
                .fs
                .create_dir_all(&self.leases_dir())
                .map_err(|error| Error::from_io("lease.dir", error))?;
            let _registry = self.lock_registry(&repo_id)?;
            let creating = self.read_registry(&repo_id)?.is_none();
            if creating {
                self.step("session.lease.claim.1")?;
            }
            let mut registry = self.open_registry(&repo_id)?;
            if registry.enqueued(&id) {
                return Err(enqueued_error(&id));
            }
            let mut liveness = BTreeMap::new();
            let (reaped, mut leases): (Vec<LeaseEntry>, Vec<LeaseEntry>) =
                std::mem::take(&mut registry.leases)
                    .into_iter()
                    .partition(|entry| {
                        entry.session_id != id
                            && holder_stale(&self.files, &mut liveness, &entry.session_id)
                    });

            let mut conflict = Conflict::default();
            for path in &requested {
                for held in leases
                    .iter()
                    .filter(|held| held.session_id != id && held.path.overlaps(path))
                {
                    conflict.push(path, held);
                }
            }
            if !conflict.requested.is_empty() {
                return Err(conflict.into_error());
            }
            let in_flight: Vec<String> = requested
                .iter()
                .filter(|path| {
                    registry.landing.iter().any(|intent| {
                        intent.session_id != id
                            && intent.paths.overlaps(path)
                            && intent_live(&self.files, &mut liveness, &intent.session_id)
                    })
                })
                .map(LeasePath::spelling)
                .collect();
            if !in_flight.is_empty() {
                return Err(Error::operational(
                    "lease.landing_in_flight",
                    format!(
                        "{} requested path(s) overlap a land in flight; retry after it settles",
                        in_flight.len()
                    ),
                )
                .with_detail_list("requested", in_flight));
            }

            requested.sort_by_key(|path| (matches!(path, LeasePath::Exact(_)), path.depth()));
            let mut claimed: Vec<LeasePath> = Vec::new();
            let mut already_held = Vec::new();
            let mut subsumed = Vec::new();
            for path in requested {
                if leases
                    .iter()
                    .any(|held| held.session_id == id && held.path.covers(&path))
                {
                    already_held.push(path.spelling());
                } else if claimed.iter().any(|wider| wider.covers(&path)) {
                    if !claimed.contains(&path) {
                        subsumed.push(path.spelling());
                    }
                } else {
                    leases.retain(|held| {
                        let covered = held.session_id == id && path.covers(&held.path);
                        if covered {
                            subsumed.push(held.path.spelling());
                        }
                        !covered
                    });
                    claimed.push(path);
                }
            }
            let own = leases.iter().filter(|held| held.session_id == id).count();
            if own + claimed.len() > MAX_LEASES_PER_SESSION_REPO
                || leases.len() + claimed.len() > MAX_LEASES_PER_REPO
            {
                return Err(Error::operational(
                    "lease.cap_exceeded",
                    format!(
                        "a session holds at most {MAX_LEASES_PER_SESSION_REPO} leases and a \
                         repository at most {MAX_LEASES_PER_REPO}"
                    ),
                ));
            }

            let mut epoch = registry.epoch;
            if !claimed.is_empty() || !reaped.is_empty() {
                if !creating {
                    self.step("session.lease.claim.1")?;
                }
                epoch = next_epoch(&repo_id, epoch)?;
                let claimed_at = self.now();
                for path in &claimed {
                    leases.push(LeaseEntry {
                        path: path.clone(),
                        session_id: id.clone(),
                        slug: record.slug.clone(),
                        namespace: record.namespace.clone(),
                        seq: epoch,
                        claimed_at: claimed_at.clone(),
                    });
                }
                registry.epoch = epoch;
                registry.leases = leases;
                self.write_registry(&repo_id, &mut registry)?;
                self.step("session.lease.claim.2")?;
            }
            let outcome = LeaseClaimOutcome {
                repo_id,
                epoch,
                claimed: claimed.iter().map(LeasePath::spelling).collect(),
                already_held,
                subsumed,
                reaped,
            };
            (record, outcome)
        };

        if !outcome.claimed.is_empty() {
            self.lease_event(
                "session.lease.claimed",
                &record,
                json!({
                    "repo_id": outcome.repo_id,
                    "epoch": outcome.epoch,
                    "claimed": outcome.claimed,
                    "subsumed": outcome.subsumed,
                }),
            )?;
        }
        if !outcome.reaped.is_empty() {
            let reaped: Vec<Value> = outcome
                .reaped
                .iter()
                .map(|entry| json!({"path": entry.path.spelling(), "session_id": entry.session_id.as_str()}))
                .collect();
            self.lease_event(
                "session.lease.reaped",
                &record,
                json!({"repo_id": outcome.repo_id, "epoch": outcome.epoch, "reaped": reaped}),
            )?;
        }
        Ok(outcome)
    }

    /// Release exact held spellings. `repo = None` covers every session repo;
    /// empty `paths` releases everything the session holds there. Any session
    /// state is allowed and unheld spellings are reported, not refused.
    pub fn lease_release(
        &self,
        id: &str,
        repo: Option<&str>,
        paths: &[String],
    ) -> Result<LeaseReleaseOutcome> {
        let id = SessionId::parse(id.to_string())?;
        let requested = parse_paths(paths)?;
        self.load_sid(&id)?;
        let (record, outcome) = {
            let _session = self.files.lock(&id)?;
            let record = self.load_sid(&id)?;
            let repo_ids: Vec<String> = match repo {
                Some(selector) => vec![resolve_repo(&record, Some(selector))?],
                None => record
                    .repos
                    .iter()
                    .map(|repo| repo.repo_id.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
            };
            for repo_id in &repo_ids {
                if self
                    .read_registry(repo_id)?
                    .is_some_and(|registry| registry.enqueued(&id))
                {
                    return Err(enqueued_error(&id));
                }
            }
            let mut changed_repos = Vec::new();
            let mut released = BTreeSet::new();
            for repo_id in repo_ids {
                if self
                    .host
                    .fs
                    .metadata(&self.registry_path(&repo_id))
                    .is_err()
                {
                    continue;
                }
                let _registry = self.lock_registry(&repo_id)?;
                let Some(mut registry) = self.read_registry(&repo_id)? else {
                    continue;
                };
                let before = registry.leases.len();
                registry.leases.retain(|held| {
                    let drop = held.session_id == id
                        && (requested.is_empty() || requested.contains(&held.path));
                    if drop {
                        released.insert(held.path.spelling());
                    }
                    !drop
                });
                if registry.leases.len() != before {
                    registry.epoch = next_epoch(&repo_id, registry.epoch)?;
                    self.write_registry(&repo_id, &mut registry)?;
                    changed_repos.push(repo_id);
                }
            }
            let not_held: BTreeSet<String> = requested
                .iter()
                .map(LeasePath::spelling)
                .filter(|spelling| !released.contains(spelling))
                .collect();
            let outcome = LeaseReleaseOutcome {
                repo_ids: changed_repos,
                released: released.into_iter().collect(),
                not_held: not_held.into_iter().collect(),
            };
            (record, outcome)
        };
        if !outcome.released.is_empty() {
            self.lease_event(
                "session.lease.released",
                &record,
                json!({"repo_ids": outcome.repo_ids, "released": outcome.released}),
            )?;
        }
        Ok(outcome)
    }

    /// Lock-free, read-only listing sorted by repository then registry order.
    pub fn leases(&self, filter: &LeaseFilter) -> Result<Vec<LeaseView>> {
        let repo_ids = match &filter.repo_id {
            Some(repo_id) => vec![RepoId::parse(repo_id.clone())?.as_str().to_string()],
            None => self.registry_ids()?,
        };
        let mut liveness = BTreeMap::new();
        let mut out = Vec::new();
        for repo_id in repo_ids {
            let Some(registry) = self.read_registry(&repo_id)? else {
                continue;
            };
            for entry in registry.leases {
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
                let stale = holder_stale(&self.files, &mut liveness, &entry.session_id);
                out.push(LeaseView {
                    repo_id: repo_id.clone(),
                    entry,
                    stale,
                });
            }
        }
        Ok(out)
    }

    /// Lock-free gate/land/recover check of the session diff against the
    /// registry. A changed path under a live foreign lease is `foreign`; when
    /// the session holds leases in a repo, a changed path outside them is
    /// `uncovered`. With `refuse_enqueued`, the same read also refuses a
    /// session with a live queue entry (`queue.enqueued`). A corrupt registry
    /// fails closed.
    pub(crate) fn verify_leases(
        &self,
        record: &SessionRecord,
        changed_by_repo: &[(String, Vec<String>)],
        refuse_enqueued: bool,
    ) -> Result<()> {
        let id = SessionId::parse(record.id.clone())?;
        let mut check = LeaseCheck::new(changed_by_repo.len() > 1);
        for (repo_id, changed) in changed_by_repo {
            if record.landed_repos.contains(repo_id) {
                continue;
            }
            let Some(registry) = self.read_registry(repo_id)? else {
                continue;
            };
            if refuse_enqueued && registry.enqueued(&id) {
                return Err(enqueued_error(&id));
            }
            check.scan(&self.files, &registry, &id, repo_id, changed);
        }
        check.into_result()
    }

    /// Landing intents (Theorem T1). Per repo in ascending order, under rank
    /// 75: re-run the lease check and record the paths this land moves. A
    /// missing registry is skipped for a plain land (I4) and refused for a
    /// queue land (`queue.not_enqueued`). A plain land also re-checks the
    /// enqueued guard here, after its prologue.
    pub(crate) fn intend_landing(
        &self,
        record: &SessionRecord,
        changed_by_repo: &RepoDiffs,
        via_queue: bool,
    ) -> Result<()> {
        let id = SessionId::parse(record.id.clone())?;
        let mut repos: Vec<&(String, Vec<String>)> = changed_by_repo.iter().collect();
        repos.sort_by(|a, b| a.0.cmp(&b.0));
        let multi = repos.len() > 1;
        for (repo_id, changed) in repos {
            if record.landed_repos.contains(repo_id) {
                continue;
            }
            let missing = || {
                if via_queue {
                    Err(not_enqueued(&id))
                } else {
                    Ok(())
                }
            };
            if self.read_registry(repo_id)?.is_none() {
                missing()?;
                continue;
            }
            let _registry = self.lock_registry(repo_id)?;
            let Some(mut registry) = self.read_registry(repo_id)? else {
                missing()?;
                continue;
            };
            if !via_queue && registry.enqueued(&id) {
                return Err(enqueued_error(&id));
            }
            let mut check = LeaseCheck::new(multi);
            check.scan(&self.files, &registry, &id, repo_id, changed);
            check.into_result()?;
            registry.landing.retain(|intent| intent.session_id != id);
            registry.epoch = next_epoch(repo_id, registry.epoch)?;
            registry.landing.push(LandingIntent {
                session_id: id.clone(),
                seq: registry.epoch,
                paths: IntentPaths::of(changed),
            });
            self.write_registry(repo_id, &mut registry)?;
        }
        Ok(())
    }

    /// Cleanup for one repo: drop the session's leases, queue entry, and
    /// landing intent. A missing registry or one without any of them is
    /// skipped without taking a lock or creating any file.
    pub(crate) fn release_session_entries(&self, id: &SessionId, repo_id: &str) -> Result<()> {
        let holds = |registry: &Registry| {
            registry.leases.iter().any(|entry| entry.session_id == *id)
                || registry.queue.iter().any(|entry| entry.session_id == *id)
                || registry
                    .landing
                    .iter()
                    .any(|intent| intent.session_id == *id)
        };
        match self.read_registry(repo_id)? {
            Some(registry) if holds(&registry) => {}
            _ => return Ok(()),
        }
        let _registry = self.lock_registry(repo_id)?;
        let Some(mut registry) = self.read_registry(repo_id)? else {
            return Ok(());
        };
        if !holds(&registry) {
            return Ok(());
        }
        registry.leases.retain(|entry| entry.session_id != *id);
        registry.queue.retain(|entry| entry.session_id != *id);
        registry.landing.retain(|intent| intent.session_id != *id);
        registry.epoch = next_epoch(repo_id, registry.epoch)?;
        self.write_registry(repo_id, &mut registry)
    }

    /// True when a registry for any repo of `record` holds a live queue entry
    /// for it. A read error counts as enqueued (fail closed).
    pub(crate) fn enqueued_anywhere(&self, record: &SessionRecord) -> bool {
        let Ok(id) = SessionId::parse(record.id.clone()) else {
            return true;
        };
        record
            .repos
            .iter()
            .any(|repo| match self.read_registry(&repo.repo_id) {
                Ok(registry) => registry.is_some_and(|registry| registry.enqueued(&id)),
                Err(_) => true,
            })
    }

    /// The registry under the caller's rank-75 lock. A missing file runs the
    /// creation protocol (T1 case 2): write an empty registry first, then scan
    /// every session lock-free and give each land already in flight on this
    /// repo a synthetic `All` intent.
    pub(crate) fn open_registry(&self, repo_id: &str) -> Result<Registry> {
        if let Some(registry) = self.read_registry(repo_id)? {
            return Ok(registry);
        }
        let mut registry = Registry::default();
        self.write_registry(repo_id, &mut registry)?;
        for sid in self.files.dirs()? {
            let in_flight = match self.files.read_pending(&sid) {
                Ok(None) => false,
                Ok(Some(pending)) => {
                    pending.target == SessionState::Landed
                        && match self.files.read(&sid) {
                            Ok(Some(record)) => {
                                record.repos.iter().any(|repo| repo.repo_id == repo_id)
                            }
                            Ok(None) => false,
                            Err(_) => true,
                        }
                }
                Err(_) => true,
            };
            if in_flight {
                registry.landing.push(LandingIntent {
                    session_id: sid,
                    seq: 1,
                    paths: IntentPaths::All,
                });
            }
        }
        if !registry.landing.is_empty() {
            registry.epoch = next_epoch(repo_id, registry.epoch)?;
            self.write_registry(repo_id, &mut registry)?;
        }
        Ok(registry)
    }

    pub(crate) fn leases_dir(&self) -> PathBuf {
        self.home.path("state/leases")
    }

    fn registry_path(&self, repo_id: &str) -> PathBuf {
        self.leases_dir().join(format!("{repo_id}.json"))
    }

    /// Acquire the rank-75 registry lock for one repo.
    pub(crate) fn lock_registry(&self, repo_id: &str) -> Result<Box<dyn LockHandle>> {
        lock_with(
            self.host.fs,
            &self.leases_dir().join(format!("{repo_id}.lock")),
            LockMode::Exclusive,
            self.home.lock_deadline_ns(),
            self.host.clock,
        )
    }

    pub(crate) fn registry_ids(&self) -> Result<Vec<String>> {
        let entries = match self.host.fs.read_dir(&self.leases_dir()) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(Error::from_io("lease.list", error)),
        };
        let mut ids: Vec<String> = entries
            .into_iter()
            .filter(|entry| !entry.is_dir)
            .filter_map(|entry| {
                entry
                    .name
                    .strip_suffix(".json")
                    .filter(|stem| is_hex32(stem))
                    .map(str::to_string)
            })
            .collect();
        ids.sort();
        Ok(ids)
    }

    pub(crate) fn read_registry(&self, repo_id: &str) -> Result<Option<Registry>> {
        match self.host.fs.read(&self.registry_path(repo_id)) {
            Ok(bytes) => parse_registry(&bytes, repo_id).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Error::from_io("lease.registry_read", error)),
        }
    }

    /// Write under the caller's rank-75 lock. Every write first reaps queue
    /// entries whose holder is stale and landing intents that are no longer
    /// live.
    pub(crate) fn write_registry(&self, repo_id: &str, registry: &mut Registry) -> Result<()> {
        let mut liveness = BTreeMap::new();
        registry
            .queue
            .retain(|entry| !holder_stale(&self.files, &mut liveness, &entry.session_id));
        registry
            .landing
            .retain(|intent| intent_live(&self.files, &mut liveness, &intent.session_id));
        let body = render_registry(repo_id, registry)?;
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &self.registry_path(repo_id),
            &body,
            FileMode::Private,
        )
        .map_err(|error| Error::from_io("lease.registry_write", error))
    }

    fn lease_event(&self, kind: &str, record: &SessionRecord, data: Value) -> Result<()> {
        self.events()
            .append(kind, self.actor(&record.id), self.subject(record), data)
            .map(|_| ())
            .map_err(|error| {
                Error::invariant(
                    "event.append_failed",
                    format!("lease kept, event failed: {}", error.message),
                )
            })
    }
}

/// Foreign and uncovered diff paths accumulated across repos.
struct LeaseCheck {
    multi: bool,
    liveness: BTreeMap<SessionId, bool>,
    foreign: Vec<String>,
    uncovered: Vec<String>,
}

impl LeaseCheck {
    fn new(multi: bool) -> Self {
        Self {
            multi,
            liveness: BTreeMap::new(),
            foreign: Vec::new(),
            uncovered: Vec::new(),
        }
    }

    fn scan(
        &mut self,
        files: &SessionFiles<'_>,
        registry: &Registry,
        id: &SessionId,
        repo_id: &str,
        changed: &[String],
    ) {
        let (own, others): (Vec<&LeaseEntry>, Vec<&LeaseEntry>) = registry
            .leases
            .iter()
            .partition(|entry| entry.session_id == *id);
        for path in changed {
            let label = if self.multi {
                format!("{repo_id}:{path}")
            } else {
                path.clone()
            };
            if others.iter().any(|entry| {
                entry.path.covers_path(path)
                    && !holder_stale(files, &mut self.liveness, &entry.session_id)
            }) {
                self.foreign.push(label);
            } else if !own.is_empty() && !own.iter().any(|entry| entry.path.covers_path(path)) {
                self.uncovered.push(label);
            }
        }
    }

    fn into_result(mut self) -> Result<()> {
        if self.foreign.is_empty() && self.uncovered.is_empty() {
            return Ok(());
        }
        self.foreign.sort();
        self.foreign.dedup();
        self.uncovered.sort();
        self.uncovered.dedup();
        let mut error = Error::operational(
            "session.lease_violation",
            format!(
                "the session diff touches {} path(s) leased by another session and {} path(s) \
                 outside its own leases",
                self.foreign.len(),
                self.uncovered.len()
            ),
        );
        if !self.foreign.is_empty() {
            error = error.with_detail_list("foreign", self.foreign);
        }
        if !self.uncovered.is_empty() {
            error = error.with_detail_list("uncovered", self.uncovered);
        }
        Err(error)
    }
}

pub(crate) fn enqueued_error(id: &SessionId) -> Error {
    Error::operational(
        "queue.enqueued",
        format!("session {id} is in a merge queue; run session queue leave first"),
    )
}

pub(crate) fn not_enqueued(id: &SessionId) -> Error {
    Error::usage(
        "queue.not_enqueued",
        format!("session {id} has no merge queue entry"),
    )
}

#[derive(Default)]
struct Conflict {
    requested: Vec<String>,
    held: Vec<String>,
    holder_session: Vec<String>,
    holder_slug: Vec<String>,
    holder_namespace: Vec<String>,
}

impl Conflict {
    fn push(&mut self, requested: &LeasePath, held: &LeaseEntry) {
        self.requested.push(requested.spelling());
        self.held.push(held.path.spelling());
        self.holder_session
            .push(held.session_id.as_str().to_string());
        self.holder_slug.push(held.slug.clone());
        self.holder_namespace
            .push(held.namespace.as_str().to_string());
    }

    /// Detail lists are parallel: index `i` of each names one overlapping pair.
    fn into_error(self) -> Error {
        Error::operational(
            "lease.conflict",
            format!(
                "{} requested path(s) overlap leases held by other sessions",
                self.requested.len()
            ),
        )
        .with_detail_list("requested", self.requested)
        .with_detail_list("held", self.held)
        .with_detail_list("holder_session", self.holder_session)
        .with_detail_list("holder_slug", self.holder_slug)
        .with_detail_list("holder_namespace", self.holder_namespace)
    }
}

fn parse_paths(paths: &[String]) -> Result<Vec<LeasePath>> {
    if paths.len() > MAX_PATHS_PER_CLAIM {
        return Err(Error::usage(
            "lease.bad_path",
            format!("a call names at most {MAX_PATHS_PER_CLAIM} paths"),
        ));
    }
    let mut parsed = Vec::with_capacity(paths.len());
    for path in paths {
        let path = LeasePath::parse(path)?;
        if !parsed.contains(&path) {
            parsed.push(path);
        }
    }
    Ok(parsed)
}

fn resolve_repo(record: &SessionRecord, selector: Option<&str>) -> Result<String> {
    match selector {
        None => match record.repos.as_slice() {
            [only] => Ok(only.repo_id.clone()),
            repos => Err(Error::usage(
                "lease.repo_required",
                format!(
                    "session {} has {} repositories; select one by repo id or worktree label",
                    record.id,
                    repos.len()
                ),
            )),
        },
        Some(selector) => record
            .repos
            .iter()
            .find(|repo| repo.repo_id == selector || worktree_label(repo) == selector)
            .map(|repo| repo.repo_id.clone())
            .ok_or_else(|| {
                Error::usage(
                    "lease.unknown_repo",
                    format!("session {} has no repository {selector}", record.id),
                )
            }),
    }
}

/// The reap and gate liveness predicate: a holder whose record is missing or
/// terminal is stale. Any read or parse failure keeps the holder live.
pub(crate) fn holder_stale(
    files: &SessionFiles<'_>,
    cache: &mut BTreeMap<SessionId, bool>,
    id: &SessionId,
) -> bool {
    *cache
        .entry(id.clone())
        .or_insert_with(|| match files.read(id) {
            Ok(None) => true,
            Ok(Some(record)) => record.state.is_terminal(),
            Err(_) => false,
        })
}

/// An intent is live while its holder is not stale and its pending target is
/// `Landed`. Any read failure keeps it live.
fn intent_live(
    files: &SessionFiles<'_>,
    cache: &mut BTreeMap<SessionId, bool>,
    id: &SessionId,
) -> bool {
    !holder_stale(files, cache, id)
        && match files.read_pending(id) {
            Ok(Some(pending)) => pending.target == SessionState::Landed,
            Ok(None) => false,
            Err(_) => true,
        }
}

pub(crate) fn next_epoch(repo_id: &str, epoch: u64) -> Result<u64> {
    epoch
        .checked_add(1)
        .ok_or_else(|| corrupt(repo_id, "epoch overflow".to_string()))
}

fn corrupt(repo_id: &str, why: String) -> Error {
    Error::invariant(
        "lease.registry_corrupt",
        format!("lease registry for {repo_id}: {why}"),
    )
}

fn parse_registry(bytes: &[u8], repo_id: &str) -> Result<Registry> {
    let bad = |why: &str| corrupt(repo_id, why.to_string());
    let value: Value =
        serde_json::from_slice(bytes).map_err(|error| corrupt(repo_id, error.to_string()))?;
    let schema = value.get("schema").and_then(Value::as_u64);
    let queued = if schema == Some(u64::from(LEASE_SCHEMA)) {
        false
    } else if schema == Some(u64::from(LEASE_SCHEMA_QUEUE)) {
        true
    } else {
        return Err(bad("unknown or missing schema"));
    };
    if value.get("repo_id").and_then(Value::as_str) != Some(repo_id) {
        return Err(bad("repo_id does not match the file name"));
    }
    let epoch = value
        .get("epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("epoch must be an unsigned integer"))?;
    let items = value
        .get("leases")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("leases must be an array"))?;
    if items.len() > MAX_LEASES_PER_REPO {
        return Err(bad("more entries than the repository cap"));
    }
    let mut leases = Vec::with_capacity(items.len());
    for item in items {
        let field = |name: &str| {
            item.get(name)
                .and_then(Value::as_str)
                .ok_or_else(|| corrupt(repo_id, format!("entry {name} must be a string")))
        };
        let rewrap = |error: Error| corrupt(repo_id, error.message);
        let path = LeasePath::parse(field("path")?).map_err(rewrap)?;
        let session_id = SessionId::parse(field("session_id")?).map_err(rewrap)?;
        let slug = field("slug")?.to_string();
        validate_slug(&slug).map_err(rewrap)?;
        let namespace = SessionNamespace::parse(field("namespace")?).map_err(rewrap)?;
        let seq = item
            .get("seq")
            .and_then(Value::as_u64)
            .filter(|seq| *seq <= epoch)
            .ok_or_else(|| bad("entry seq must be an unsigned integer <= epoch"))?;
        let claimed_at = field("claimed_at")?;
        if claimed_at.is_empty() || !claimed_at.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad("entry claimed_at must be a decimal timestamp"));
        }
        leases.push(LeaseEntry {
            path,
            session_id,
            slug,
            namespace,
            seq,
            claimed_at: claimed_at.to_string(),
        });
    }
    let mut registry = Registry {
        epoch,
        leases,
        ..Registry::default()
    };
    if queued {
        let array = |name: &str| {
            value
                .get(name)
                .and_then(Value::as_array)
                .ok_or_else(|| corrupt(repo_id, format!("schema 2 {name} must be an array")))
        };
        for item in array("queue")? {
            registry
                .queue
                .push(entry_from_json(item).map_err(|why| corrupt(repo_id, why))?);
        }
        for item in array("landing")? {
            registry
                .landing
                .push(intent_from_json(item).map_err(|why| corrupt(repo_id, why))?);
        }
        if registry.queue.is_empty() && registry.landing.is_empty() {
            return Err(bad(
                "schema 2 with an empty queue and landing is not normal form",
            ));
        }
    } else if value.get("queue").is_some() || value.get("landing").is_some() {
        return Err(bad("schema 1 carries no queue or landing"));
    }
    check_registry(repo_id, &registry)?;
    Ok(registry)
}

fn intent_from_json(item: &Value) -> std::result::Result<LandingIntent, String> {
    let object = item
        .as_object()
        .ok_or_else(|| "a landing intent must be an object".to_string())?;
    let all = object.get("all");
    let keys: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = if all.is_some() {
        ["session_id", "seq", "all"].into()
    } else {
        ["session_id", "seq", "paths"].into()
    };
    if keys != expected {
        return Err("a landing intent has missing or extra fields".to_string());
    }
    let session_id = object
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "intent session_id must be a string".to_string())
        .and_then(|text| SessionId::parse(text).map_err(|error| error.message))?;
    let seq = object
        .get("seq")
        .and_then(Value::as_u64)
        .ok_or_else(|| "intent seq must be an unsigned integer".to_string())?;
    let paths = match all {
        Some(Value::Bool(true)) => IntentPaths::All,
        Some(_) => return Err("intent all must be true".to_string()),
        None => {
            let listed = object
                .get("paths")
                .and_then(Value::as_array)
                .ok_or_else(|| "intent paths must be an array".to_string())?
                .iter()
                .map(|path| {
                    path.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| "intent paths must be strings".to_string())
                })
                .collect::<std::result::Result<Vec<String>, String>>()?;
            IntentPaths::Listed(listed)
        }
    };
    Ok(LandingIntent {
        session_id,
        seq,
        paths,
    })
}

fn intent_to_json(intent: &LandingIntent) -> Value {
    match &intent.paths {
        IntentPaths::All => json!({
            "session_id": intent.session_id.as_str(),
            "seq": intent.seq,
            "all": true,
        }),
        IntentPaths::Listed(paths) => json!({
            "session_id": intent.session_id.as_str(),
            "seq": intent.seq,
            "paths": paths,
        }),
    }
}

/// Every registry rule, run on parse and before every write.
fn check_registry(repo_id: &str, registry: &Registry) -> Result<()> {
    check_leases(repo_id, &registry.leases)?;
    check_queue(&registry.queue, registry.epoch).map_err(|why| corrupt(repo_id, why))?;
    for entry in &registry.queue {
        if let Some(group) = &entry.group
            && group.repos.binary_search(&repo_id.to_string()).is_err()
        {
            return Err(corrupt(
                repo_id,
                format!(
                    "queue group for {} does not contain {repo_id}",
                    entry.session_id
                ),
            ));
        }
    }
    let mut sessions = BTreeSet::new();
    for intent in &registry.landing {
        if !sessions.insert(&intent.session_id) {
            return Err(corrupt(
                repo_id,
                format!("session {} has two landing intents", intent.session_id),
            ));
        }
        if intent.seq > registry.epoch {
            return Err(corrupt(repo_id, "intent seq exceeds epoch".to_string()));
        }
        if let IntentPaths::Listed(paths) = &intent.paths {
            let total: usize = paths.iter().map(String::len).sum();
            if paths.len() > MAX_INTENT_PATHS
                || total > MAX_INTENT_BYTES
                || !paths.iter().all(|path| intent_path_ok(path))
            {
                return Err(corrupt(
                    repo_id,
                    format!("intent of {} breaks a path rule or cap", intent.session_id),
                ));
            }
        }
    }
    Ok(())
}

/// I2 (no overlap across distinct sessions), per-session normal form (no own
/// entry covers another), and the per-session cap.
fn check_leases(repo_id: &str, leases: &[LeaseEntry]) -> Result<()> {
    let folded: Vec<Folded> = leases.iter().map(|entry| entry.path.folded()).collect();
    let mut per_session: BTreeMap<&SessionId, usize> = BTreeMap::new();
    for (i, entry) in leases.iter().enumerate() {
        let count = per_session.entry(&entry.session_id).or_default();
        *count += 1;
        if *count > MAX_LEASES_PER_SESSION_REPO {
            return Err(corrupt(
                repo_id,
                format!("session {} exceeds the lease cap", entry.session_id),
            ));
        }
        for (j, other) in leases.iter().enumerate().skip(i + 1) {
            if entry.session_id == other.session_id {
                if folded[i].covers(&folded[j]) || folded[j].covers(&folded[i]) {
                    return Err(corrupt(
                        repo_id,
                        format!(
                            "session {} holds {} and {} where one covers the other",
                            entry.session_id,
                            entry.path.spelling(),
                            other.path.spelling()
                        ),
                    ));
                }
            } else if folded[i].overlaps(&folded[j]) {
                return Err(corrupt(
                    repo_id,
                    format!(
                        "{} and {} overlap across sessions",
                        entry.path.spelling(),
                        other.path.spelling()
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn render_registry(repo_id: &str, registry: &mut Registry) -> Result<Vec<u8>> {
    check_registry(repo_id, registry)?;
    registry.leases.sort_by(|a, b| {
        (a.path.fold_key(), &a.session_id).cmp(&(b.path.fold_key(), &b.session_id))
    });
    registry
        .queue
        .sort_by(|a, b| (&a.pin, a.seq).cmp(&(&b.pin, b.seq)));
    registry
        .landing
        .sort_by(|a, b| a.session_id.cmp(&b.session_id));
    let leases: Vec<Value> = registry
        .leases
        .iter()
        .map(|entry| {
            json!({
                "path": entry.path.spelling(),
                "session_id": entry.session_id.as_str(),
                "slug": entry.slug,
                "namespace": entry.namespace.as_str(),
                "seq": entry.seq,
                "claimed_at": entry.claimed_at,
            })
        })
        .collect();
    if registry.queue.is_empty() && registry.landing.is_empty() {
        return canonical_json(&json!({
            "schema": LEASE_SCHEMA,
            "repo_id": repo_id,
            "epoch": registry.epoch,
            "leases": leases,
        }));
    }
    let queue: Vec<Value> = registry.queue.iter().map(entry_to_json).collect();
    let landing: Vec<Value> = registry.landing.iter().map(intent_to_json).collect();
    canonical_json(&json!({
        "schema": LEASE_SCHEMA_QUEUE,
        "repo_id": repo_id,
        "epoch": registry.epoch,
        "leases": leases,
        "queue": queue,
        "landing": landing,
    }))
}

#[cfg(test)]
mod tests {
    use super::{
        IntentPaths, LandingIntent, LeaseEntry, LeasePath, Registry, parse_registry,
        render_registry,
    };
    use crate::{
        model::{SessionId, SessionNamespace},
        queue::{
            MAX_EJECT_REASON_BYTES, QueueEntry, QueueGroup, QueuePhase, parse_multi_state,
            render_multi_state,
        },
    };

    fn path(spelling: &str) -> LeasePath {
        LeasePath::parse(spelling).expect(spelling)
    }

    #[test]
    fn lease_path_grammar_rejects_globs_abs_dotdot_git_nonascii() {
        assert_eq!(path("a/b.rs"), LeasePath::Exact("a/b.rs".into()));
        assert_eq!(path("a/b/**"), LeasePath::Prefix("a/b".into()));
        assert_eq!(path("**"), LeasePath::Prefix(String::new()));
        for spelling in ["a/b.rs", "a/b/**", "**", "Cargo.toml", "x y/z~1.txt"] {
            assert_eq!(path(spelling).spelling(), spelling);
        }
        let long = "a".repeat(super::MAX_LEASE_PATH_BYTES + 1);
        for bad in [
            "",
            "/a",
            "a/",
            "a//b",
            "./a",
            "a/./b",
            "a/../b",
            "..",
            ".git",
            "a/.GIT/b",
            "a/.git/**",
            "*",
            "a/*.rs",
            "a/**/b",
            "a/**/**",
            "a?",
            "a[0]",
            "{a}",
            "a\\b",
            "/**",
            "caf\u{e9}",
            "tab\there",
            long.as_str(),
        ] {
            let error = LeasePath::parse(bad).expect_err(bad);
            assert_eq!(error.code, "lease.bad_path", "{bad:?}");
            assert_eq!(error.exit, 1);
        }
    }

    #[test]
    fn lease_overlap_and_cover_exact_prefix_root_case_fold() {
        let root = path("**");
        let src = path("src/**");
        let src_lib = path("src/lib.rs");
        let srcx = path("srcx/**");
        let deep = path("src/a/**");
        assert!(root.overlaps(&src) && src.overlaps(&root));
        assert!(src.overlaps(&src_lib) && src_lib.overlaps(&src));
        assert!(src.overlaps(&deep) && deep.overlaps(&src));
        assert!(!src.overlaps(&srcx) && !srcx.overlaps(&src));
        assert!(!src_lib.overlaps(&path("src/lib.rs.bak")));
        assert!(
            !path("src").overlaps(&src),
            "a file and a same-named dir prefix"
        );
        assert!(path("SRC/Lib.rs").overlaps(&src_lib));
        assert!(path("Src/**").overlaps(&src_lib));

        assert!(root.covers(&src) && !src.covers(&root));
        assert!(src.covers(&deep) && !deep.covers(&src));
        assert!(src.covers(&src_lib) && !src_lib.covers(&src));
        assert!(src_lib.covers(&path("SRC/LIB.RS")));
        assert!(src.covers(&path("SRC/**")));
        assert!(!srcx.covers(&src_lib));

        assert!(root.covers_path("anything/at/all"));
        assert!(src.covers_path("src/a/b.rs") && src.covers_path("SRC/x"));
        assert!(!src.covers_path("src") && !src.covers_path("srcx/a"));
        assert!(src_lib.covers_path("Src/LIB.rs") && !src_lib.covers_path("src/lib.rs2"));
        assert!(path("caf/**").covers_path("caf/\u{e9}t\u{e9}.rs"));
    }

    #[test]
    fn lease_registry_roundtrip_canonical_and_corrupt_fails_closed() {
        let repo = "c".repeat(32);
        let a = SessionId::parse("a".repeat(32)).expect("id");
        let b = SessionId::parse("b".repeat(32)).expect("id");
        let entry = |spelling: &str, session: &SessionId| LeaseEntry {
            path: path(spelling),
            session_id: session.clone(),
            slug: "s".into(),
            namespace: SessionNamespace::default_ns(),
            seq: 1,
            claimed_at: "7".into(),
        };
        let mut registry = Registry {
            epoch: 3,
            leases: vec![
                entry("src/**", &b),
                entry("docs/a.md", &a),
                entry("Cargo.toml", &a),
            ],
            ..Registry::default()
        };
        let bytes = render_registry(&repo, &mut registry).expect("render");
        let mut parsed = parse_registry(&bytes, &repo).expect("parse");
        assert_eq!(parsed.epoch, 3);
        let order: Vec<String> = parsed.leases.iter().map(|e| e.path.spelling()).collect();
        assert_eq!(order, ["Cargo.toml", "docs/a.md", "src/**"]);
        let again = render_registry(&repo, &mut parsed).expect("render");
        assert_eq!(again, bytes, "canonical bytes are stable");

        let rendered = String::from_utf8(bytes).expect("utf8");
        let cases = [
            rendered.replacen("\"schema\":1", "\"schema\":2", 1),
            rendered.replacen("\"epoch\":3", "\"epoch\":-1", 1),
            rendered.replacen("\"epoch\":3", "\"epoch\":0", 1),
            rendered.replacen("\"src/**\"", "\"src/*.rs\"", 1),
            rendered.replacen("\"docs/a.md\"", "\"src/a.md\"", 1),
            rendered.replacen("\"docs/a.md\"", "\"Cargo.toml\"", 1),
            "{not json".to_string(),
        ];
        for case in &cases {
            let error = parse_registry(case.as_bytes(), &repo).expect_err(case);
            assert_eq!(error.code, "lease.registry_corrupt", "{case}");
            assert_eq!(error.exit, 4);
        }
        let error = parse_registry(rendered.as_bytes(), &"d".repeat(32)).expect_err("repo_id");
        assert_eq!(error.code, "lease.registry_corrupt");

        let mut overlapping = Registry {
            epoch: 1,
            leases: vec![entry("src/**", &a), entry("src/lib.rs", &b)],
            ..Registry::default()
        };
        let error = render_registry(&repo, &mut overlapping).expect_err("I2 before write");
        assert_eq!(error.code, "lease.registry_corrupt");
        let error = super::next_epoch(&repo, u64::MAX).expect_err("overflow");
        assert_eq!(error.code, "lease.registry_corrupt");
    }

    #[test]
    fn registry_schema2_queue_and_intents_roundtrip_and_every_rule_fails_closed() {
        let repo = "c".repeat(32);
        let a = SessionId::parse("a".repeat(32)).expect("id");
        let b = SessionId::parse("b".repeat(32)).expect("id");
        let oid = |c: char| c.to_string().repeat(40);
        let entry = |session: &SessionId, pin: &str, seq: u64, phase: QueuePhase| QueueEntry {
            session_id: session.clone(),
            slug: "s".into(),
            namespace: SessionNamespace::default_ns(),
            pin: pin.into(),
            seq,
            phase,
            group: None,
        };
        let mut registry = Registry {
            epoch: 9,
            queue: vec![
                entry(
                    &b,
                    "main",
                    7,
                    QueuePhase::Ready {
                        base: oid('1'),
                        head: oid('2'),
                    },
                ),
                entry(
                    &a,
                    "main",
                    3,
                    QueuePhase::Ejected {
                        reason: "queue.overlap".into(),
                    },
                ),
            ],
            landing: vec![
                LandingIntent {
                    session_id: b.clone(),
                    seq: 9,
                    paths: IntentPaths::Listed(vec!["src/a.rs".into()]),
                },
                LandingIntent {
                    session_id: a.clone(),
                    seq: 8,
                    paths: IntentPaths::All,
                },
            ],
            ..Registry::default()
        };
        let bytes = render_registry(&repo, &mut registry).expect("render");
        let text = String::from_utf8(bytes.clone()).expect("utf8");
        assert!(text.contains("\"schema\":2"));
        assert!(
            !text.contains("\"group\""),
            "single-repo entries must omit group for v0.8.0 byte identity"
        );
        let mut parsed = parse_registry(&bytes, &repo).expect("parse");
        assert_eq!(parsed.queue[0].seq, 3, "queue sorted by (pin, seq)");
        assert_eq!(parsed.landing[0].session_id, a, "landing sorted by session");
        assert_eq!(parsed.landing[0].paths, IntentPaths::All);
        assert_eq!(render_registry(&repo, &mut parsed).expect("again"), bytes);

        let long_reason = format!("queue.{}", "x".repeat(MAX_EJECT_REASON_BYTES));
        let cases = [
            text.replacen("\"schema\":2", "\"schema\":1", 1),
            text.replacen("\"seq\":7", "\"seq\":3", 1),
            text.replacen("\"seq\":7", "\"seq\":10", 1),
            text.replacen(&"b".repeat(32), &"a".repeat(32), 1),
            text.replacen("queue.overlap", "Queue.overlap", 1),
            text.replacen("queue.overlap", "overlap", 1),
            text.replacen("queue.overlap", &long_reason, 1),
            text.replacen("\"phase\":\"ready\"", "\"phase\":\"landing\"", 1),
            text.replacen("\"phase\":\"ready\"", "\"phase\":\"waiting\"", 1),
            text.replacen(&oid('2'), "zz", 1),
            text.replacen("\"pin\":\"main\"", "\"pin\":\"bad..pin\"", 1),
            text.replacen("\"all\":true", "\"all\":false", 1),
            text.replacen("\"src/a.rs\"", "\"/abs\"", 1),
            text.replacen("\"src/a.rs\"", "\"\"", 1),
        ];
        for case in &cases {
            let error = parse_registry(case.as_bytes(), &repo).expect_err(case);
            assert_eq!(error.code, "lease.registry_corrupt", "{case}");
        }
        let empty2 = format!(
            "{{\"schema\":2,\"repo_id\":\"{repo}\",\"epoch\":0,\"leases\":[],\"queue\":[],\"landing\":[]}}"
        );
        let error = parse_registry(empty2.as_bytes(), &repo).expect_err("normal form");
        assert_eq!(error.code, "lease.registry_corrupt");

        let mut bad_reason = Registry {
            epoch: 1,
            queue: vec![entry(
                &a,
                "main",
                1,
                QueuePhase::Ejected {
                    reason: "Not A Code".into(),
                },
            )],
            ..Registry::default()
        };
        let error = render_registry(&repo, &mut bad_reason).expect_err("renderer predicate");
        assert_eq!(error.code, "lease.registry_corrupt");

        let many: Vec<String> = (0..=super::MAX_INTENT_PATHS)
            .map(|i| format!("f{i}"))
            .collect();
        assert_eq!(IntentPaths::of(&many), IntentPaths::All);
        let fat = vec!["p".repeat(4000); super::MAX_INTENT_BYTES / 4000 + 1];
        assert_eq!(
            IntentPaths::of(&fat),
            IntentPaths::All,
            "QA9 total byte cap"
        );
        let fine = vec!["a.rs".to_string()];
        assert_eq!(IntentPaths::of(&fine), IntentPaths::Listed(fine.clone()));
        assert!(IntentPaths::All.overlaps(&path("x.rs")));
        assert!(IntentPaths::Listed(fine).overlaps(&path("**")));
    }

    #[test]
    fn registry_schema2_group_roundtrip_and_multi_state_validation() {
        let repo_a = "1".repeat(32);
        let repo_b = "2".repeat(32);
        let repo_c = "3".repeat(32);
        let s = SessionId::parse("a".repeat(32)).expect("id");
        let make_entry = |group: Option<QueueGroup>| QueueEntry {
            session_id: s.clone(),
            slug: "s".into(),
            namespace: SessionNamespace::default_ns(),
            pin: "main".into(),
            seq: 1,
            phase: QueuePhase::Waiting,
            group,
        };

        // Single-repo omits group completely.
        let mut single = Registry {
            epoch: 1,
            queue: vec![make_entry(None)],
            ..Registry::default()
        };
        let single_bytes = render_registry(&repo_a, &mut single).expect("render single");
        let single_text = String::from_utf8(single_bytes).expect("utf8");
        assert!(!single_text.contains("\"group\""));

        // Valid multi-repo group roundtrips canonically.
        let mut grouped = Registry {
            epoch: 1,
            queue: vec![make_entry(Some(QueueGroup {
                ticket: 7,
                repos: vec![repo_a.clone(), repo_b.clone()],
            }))],
            ..Registry::default()
        };
        let bytes = render_registry(&repo_a, &mut grouped).expect("render grouped");
        let text = String::from_utf8(bytes.clone()).expect("utf8");
        assert!(text.contains(&format!(
            "\"group\":{{\"repos\":[\"{repo_a}\",\"{repo_b}\"],\"ticket\":7}}"
        )));
        let mut parsed = parse_registry(&bytes, &repo_a).expect("parse grouped");
        assert_eq!(parsed.queue[0].group, grouped.queue[0].group);
        assert_eq!(render_registry(&repo_a, &mut parsed).expect("again"), bytes);

        // Wrong repo_id (not in group.repos) fails closed.
        let err = parse_registry(&bytes, &repo_c).expect_err("repo_c not in group");
        assert_eq!(err.code, "lease.registry_corrupt");
        assert_eq!(err.exit, 4);

        // Bad group shapes fail closed.
        let bad_groups = [
            // ticket == 0
            text.replacen("\"ticket\":7", "\"ticket\":0", 1),
            // extra field in group
            text.replacen("\"ticket\":7", "\"extra\":1,\"ticket\":7", 1),
            // 1-repo group
            text.replacen(
                &format!("[\"{repo_a}\",\"{repo_b}\"]"),
                &format!("[\"{repo_a}\"]"),
                1,
            ),
            // 17-repo group
            {
                let repos: Vec<String> = (0..17).map(|i| format!("{i:032x}")).collect();
                let list = repos
                    .iter()
                    .map(|r| format!("\"{r}\""))
                    .collect::<Vec<_>>()
                    .join(",");
                text.replacen(
                    &format!("[\"{repo_a}\",\"{repo_b}\"]"),
                    &format!("[{list}]"),
                    1,
                )
            },
            // unsorted group
            text.replacen(
                &format!("[\"{repo_a}\",\"{repo_b}\"]"),
                &format!("[\"{repo_b}\",\"{repo_a}\"]"),
                1,
            ),
            // duplicate repo in group
            text.replacen(
                &format!("[\"{repo_a}\",\"{repo_b}\"]"),
                &format!("[\"{repo_a}\",\"{repo_a}\"]"),
                1,
            ),
            // non-hex32 repo
            text.replacen(&repo_b, "nothex", 1),
        ];
        for bad in &bad_groups {
            let err = parse_registry(bad.as_bytes(), &repo_a).expect_err(bad);
            assert_eq!(err.code, "lease.registry_corrupt", "{bad}");
            assert_eq!(err.exit, 4);
        }

        // queue-multi.json roundtrip and validation.
        let idle = crate::queue::MultiQueueState {
            schema: 1,
            next_ticket: 3,
            pending: None,
        };
        let idle_bytes = render_multi_state(&idle).expect("render idle");
        assert_eq!(
            String::from_utf8(idle_bytes.clone()).expect("utf8"),
            "{\"next_ticket\":3,\"pending\":null,\"schema\":1}"
        );
        assert_eq!(parse_multi_state(&idle_bytes).expect("parse idle"), idle);

        let pending = crate::queue::MultiQueueState {
            schema: 1,
            next_ticket: 4,
            pending: Some(crate::queue::MultiEnterPending {
                session: s,
                ticket: 4,
                repos: vec![repo_a.clone(), repo_b.clone()],
                pins: vec!["main".into(), "dev".into()],
            }),
        };
        let p_bytes = render_multi_state(&pending).expect("render pending");
        let p_text = String::from_utf8(p_bytes.clone()).expect("utf8");
        assert_eq!(parse_multi_state(&p_bytes).expect("parse pending"), pending);

        let bad_multi = [
            p_text.replacen("\"schema\":1", "\"schema\":2", 1),
            p_text.replacen("\"ticket\":4", "\"ticket\":5", 1),
            p_text.replacen("\"ticket\":4", "\"ticket\":0", 1),
            p_text.replacen("\"pins\":[\"main\",\"dev\"]", "\"pins\":[\"main\"]", 1),
            p_text.replacen("\"main\"", "\"commit:deadbeef\"", 1),
            p_text.replacen(
                &format!("[\"{repo_a}\",\"{repo_b}\"]"),
                &format!("[\"{repo_b}\",\"{repo_a}\"]"),
                1,
            ),
            p_text.replacen(
                &format!("[\"{repo_a}\",\"{repo_b}\"]"),
                &format!("[\"{repo_a}\"]"),
                1,
            ),
            p_text.replacen("\"schema\":1", "\"extra\":true,\"schema\":1", 1),
            p_text.replacen("\"ticket\":4", "\"extra\":1,\"ticket\":4", 1),
            "{bad".to_string(),
        ];
        for bad in &bad_multi {
            let err = parse_multi_state(bad.as_bytes()).expect_err(bad);
            assert_eq!(err.code, "lease.registry_corrupt", "{bad}");
            assert_eq!(err.exit, 4);
        }
    }
}
