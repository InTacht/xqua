//! OwnedPaths leases: repo-relative path claims shared across sessions.
//!
//! One registry per repository lives at `state/leases/<repo_id>.json`, guarded
//! by the rank-75 `state/leases/<repo_id>.lock`. Every write is an atomic
//! rename, so gate, land, recover, and `ls` read lock-free. The directory is
//! created by the first claim only; release, cleanup, and checks never create
//! it. There is no TTL: an entry leaves by explicit release, by its session's
//! cleanup, or by a reap once its holder is terminal or missing.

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
    record::SessionFiles,
    session::{Sessions, worktree_label},
};

/// Registry file schema version.
pub const LEASE_SCHEMA: u32 = 1;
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

#[derive(Debug, Default)]
struct Registry {
    epoch: u64,
    leases: Vec<LeaseEntry>,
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
            let registry = self.read_registry(&repo_id)?.unwrap_or_default();
            let mut liveness = BTreeMap::new();
            let (reaped, mut leases): (Vec<LeaseEntry>, Vec<LeaseEntry>) =
                registry.leases.into_iter().partition(|entry| {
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
                self.step("session.lease.claim.1")?;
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
                self.write_registry(&repo_id, Registry { epoch, leases })?;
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
                    self.write_registry(&repo_id, registry)?;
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
    /// `uncovered`. A corrupt registry fails closed.
    pub(crate) fn verify_leases(
        &self,
        record: &SessionRecord,
        changed_by_repo: &[(String, Vec<String>)],
    ) -> Result<()> {
        let multi = changed_by_repo.len() > 1;
        let mut liveness = BTreeMap::new();
        let mut foreign = Vec::new();
        let mut uncovered = Vec::new();
        for (repo_id, changed) in changed_by_repo {
            let Some(registry) = self.read_registry(repo_id)? else {
                continue;
            };
            let (own, others): (Vec<&LeaseEntry>, Vec<&LeaseEntry>) = registry
                .leases
                .iter()
                .partition(|entry| entry.session_id.as_str() == record.id);
            for path in changed {
                let label = if multi {
                    format!("{repo_id}:{path}")
                } else {
                    path.clone()
                };
                if others.iter().any(|entry| {
                    entry.path.covers_path(path)
                        && !holder_stale(&self.files, &mut liveness, &entry.session_id)
                }) {
                    foreign.push(label);
                } else if !own.is_empty() && !own.iter().any(|entry| entry.path.covers_path(path)) {
                    uncovered.push(label);
                }
            }
        }
        if foreign.is_empty() && uncovered.is_empty() {
            return Ok(());
        }
        foreign.sort();
        foreign.dedup();
        uncovered.sort();
        uncovered.dedup();
        let mut error = Error::operational(
            "session.lease_violation",
            format!(
                "the session diff touches {} path(s) leased by another session and {} path(s) \
                 outside its own leases",
                foreign.len(),
                uncovered.len()
            ),
        );
        if !foreign.is_empty() {
            error = error.with_detail_list("foreign", foreign);
        }
        if !uncovered.is_empty() {
            error = error.with_detail_list("uncovered", uncovered);
        }
        Err(error)
    }

    /// Cleanup release-all for one repo. A missing registry or one without an
    /// entry for `id` is skipped without taking a lock or creating any file.
    pub(crate) fn release_session_leases(&self, id: &SessionId, repo_id: &str) -> Result<()> {
        let holds =
            |registry: &Registry| registry.leases.iter().any(|entry| entry.session_id == *id);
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
        registry.epoch = next_epoch(repo_id, registry.epoch)?;
        self.write_registry(repo_id, registry)
    }

    fn leases_dir(&self) -> PathBuf {
        self.home.path("state/leases")
    }

    fn registry_path(&self, repo_id: &str) -> PathBuf {
        self.leases_dir().join(format!("{repo_id}.json"))
    }

    /// Acquire the rank-75 registry lock for one repo.
    fn lock_registry(&self, repo_id: &str) -> Result<Box<dyn LockHandle>> {
        lock_with(
            self.host.fs,
            &self.leases_dir().join(format!("{repo_id}.lock")),
            LockMode::Exclusive,
            self.home.lock_deadline_ns(),
            self.host.clock,
        )
    }

    fn registry_ids(&self) -> Result<Vec<String>> {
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

    fn read_registry(&self, repo_id: &str) -> Result<Option<Registry>> {
        match self.host.fs.read(&self.registry_path(repo_id)) {
            Ok(bytes) => parse_registry(&bytes, repo_id).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Error::from_io("lease.registry_read", error)),
        }
    }

    fn write_registry(&self, repo_id: &str, registry: Registry) -> Result<()> {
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
fn holder_stale(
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

fn next_epoch(repo_id: &str, epoch: u64) -> Result<u64> {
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
    if value.get("schema").and_then(Value::as_u64) != Some(u64::from(LEASE_SCHEMA)) {
        return Err(bad("unknown or missing schema"));
    }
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
    check_registry(repo_id, &leases)?;
    Ok(Registry { epoch, leases })
}

/// I2 (no overlap across distinct sessions), per-session normal form (no own
/// entry covers another), and the per-session cap.
fn check_registry(repo_id: &str, leases: &[LeaseEntry]) -> Result<()> {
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

fn render_registry(repo_id: &str, mut registry: Registry) -> Result<Vec<u8>> {
    check_registry(repo_id, &registry.leases)?;
    registry.leases.sort_by(|a, b| {
        (a.path.fold_key(), &a.session_id).cmp(&(b.path.fold_key(), &b.session_id))
    });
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
    canonical_json(&json!({
        "schema": LEASE_SCHEMA,
        "repo_id": repo_id,
        "epoch": registry.epoch,
        "leases": leases,
    }))
}

#[cfg(test)]
mod tests {
    use super::{LeaseEntry, LeasePath, Registry, parse_registry, render_registry};
    use crate::model::{SessionId, SessionNamespace};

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
        let registry = Registry {
            epoch: 3,
            leases: vec![
                entry("src/**", &b),
                entry("docs/a.md", &a),
                entry("Cargo.toml", &a),
            ],
        };
        let bytes = render_registry(&repo, registry).expect("render");
        let parsed = parse_registry(&bytes, &repo).expect("parse");
        assert_eq!(parsed.epoch, 3);
        let order: Vec<String> = parsed.leases.iter().map(|e| e.path.spelling()).collect();
        assert_eq!(order, ["Cargo.toml", "docs/a.md", "src/**"]);
        let again = render_registry(&repo, parsed).expect("render");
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

        let overlapping = Registry {
            epoch: 1,
            leases: vec![entry("src/**", &a), entry("src/lib.rs", &b)],
        };
        let error = render_registry(&repo, overlapping).expect_err("I2 before write");
        assert_eq!(error.code, "lease.registry_corrupt");
        let error = super::next_epoch(&repo, u64::MAX).expect_err("overflow");
        assert_eq!(error.code, "lease.registry_corrupt");
    }
}
