//! The git driver behind the `GitStore` trait.
//!
//! Every call runs the installed `git` binary with optional locks and terminal
//! prompts off and a null global config. Repository config is untrusted: every
//! setting in it that could start a program is overridden in [`Git::command`],
//! the only place a git process is built. Reads of a
//! user's clone use upload-pack only; no ref, index, or object in that clone is
//! written.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    path::{Component, Path, PathBuf},
    process::{ChildStdout, Command, Output, Stdio},
};

use xqua_cas::hash;
use xqua_home::Home;
use xqua_os::{Error, FileMode, Fs, Host, Result, atomic_write};

use crate::{
    ids::{
        GitRef, RepoId, safe_path_arg, validate_fetch_target, validate_oid, validate_oid_or_zero,
        validate_plain_arg, validate_ref_full,
    },
    meta::{RepoKind, RepoMeta, SourceRef},
    origin::{SourceInput, canonical_origin_key, parse_source},
};

/// Maximum first-parent commits scanned from `target_commit` back toward
/// `base_commit` when verifying a rebased root tree during `session reconcile`.
pub const MAX_RECONCILE_SCAN: usize = 256;

/// One file in a git tree, as `git ls-tree -r` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadFile {
    /// Relative path, `/` separated.
    pub path: String,
    /// Git mode: `100644`, `100755`, `120000`, or `160000`.
    pub mode: String,
    /// Blob object id.
    pub oid: String,
}

/// Worktree change kind relative to a base commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiffStatus {
    /// Added relative to base (committed or staged).
    Added,
    /// Modified relative to base (committed, staged, or unstaged).
    Modified,
    /// Deleted relative to base.
    Deleted,
    /// File type changed (for example regular file to symlink).
    TypeChanged,
    /// Untracked non-ignored file in the working tree.
    Untracked,
}

impl DiffStatus {
    /// Stable lowercase spelling for JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            DiffStatus::Added => "added",
            DiffStatus::Modified => "modified",
            DiffStatus::Deleted => "deleted",
            DiffStatus::TypeChanged => "type_changed",
            DiffStatus::Untracked => "untracked",
        }
    }
}

/// One changed path in a worktree relative to a base commit.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DiffEntry {
    /// Repo-relative POSIX path (`/` separated).
    pub path: String,
    /// Change kind.
    pub status: DiffStatus,
}

/// Working-tree entry status reported by [`Git::porcelain_status`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PorcelainStatus {
    /// Modified, added, type-changed, copied, renamed-target, or untracked path present in worktree.
    ModifiedOrUntracked,
    /// Path tracked in HEAD that was removed from the working tree (including rename source).
    DeletedFromHead,
}

/// One entry reported by `git status --porcelain=v1 -z -uall`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PorcelainEntry {
    /// Repo-relative POSIX path (`/` separated).
    pub path: String,
    /// Classification relative to HEAD and disk state.
    pub status: PorcelainStatus,
    /// True if git reported a trailing `/` (untracked nested git repo or directory entry).
    pub is_nested_dir: bool,
}

/// The result of [`Git::rebase_onto`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebaseOutcome {
    /// Every commit replayed onto the new base.
    Rebased,
    /// A commit did not apply; the rebase was aborted and the branch is unchanged.
    Conflict,
}

/// Keeps git from running itself inside submodules; see `dirty_submodules`.
const IGNORE_DIRTY_SUBMODULES: &str = "--ignore-submodules=dirty";

/// Committer identity and non-interactive editors for queue rebases.
const REBASE_ENV: [(&str, &str); 4] = [
    ("GIT_COMMITTER_NAME", "xqua-queue"),
    ("GIT_COMMITTER_EMAIL", "queue@xqua.invalid"),
    ("GIT_EDITOR", "true"),
    ("GIT_SEQUENCE_EDITOR", "true"),
];

/// What one `add_source` did beyond the metadata update.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddReport {
    /// Local landing branches that already existed at a different tip.
    pub diverged: Vec<String>,
}

/// A source input resolved to a repository identity and a fetch target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedSource {
    /// Thirty-two lowercase hex characters.
    pub repo_id: String,
    /// How the id was derived.
    pub kind: RepoKind,
    /// Kind-specific value.
    pub value: String,
    /// True for local ids that are never shared.
    pub provisional: bool,
    /// Canonical origin key for a remote.
    pub origin_key: Option<String>,
    /// Canonical value used for the source id.
    pub source_value: String,
    /// The URL or path `git fetch` reads.
    pub fetch_target: String,
    /// Canonical local path when the input was local.
    pub local_path: Option<PathBuf>,
}

/// The git store operations workspaces and sessions need. The trait isolates the git binary.
pub trait GitStore {
    /// Register a source and mirror it into its namespace.
    fn add_source(&self, meta: &mut RepoMeta, path_or_url: &str, fetch_origin: bool) -> Result<()>;
    /// Local landing branches and their tips.
    fn list_branches(&self, repo: &RepoMeta) -> Result<Vec<(String, String)>>;
    /// Resolve a branch pin: the primary source tip, else the local branch.
    fn resolve(&self, repo: &RepoMeta, pin: &str) -> Result<String>;
    /// Create a worktree on a new branch.
    fn worktree_add(&self, repo: &RepoMeta, path: &Path, branch: &str, base: &str) -> Result<()>;
    /// Remove a worktree.
    fn worktree_remove(&self, repo: &RepoMeta, path: &Path, force: bool) -> Result<()>;
    /// True when `ancestor` is an ancestor of `descendant`.
    fn is_ancestor(&self, repo: &RepoMeta, ancestor: &str, descendant: &str) -> Result<bool>;
    /// Move a ref, requiring its previous value.
    fn update_ref(&self, repo: &RepoMeta, name: &str, new: &str, old: &str) -> Result<()>;
    /// Drop stale worktree registrations.
    fn prune(&self, repo: &RepoMeta) -> Result<()>;
}

/// The git driver bound to one home.
pub struct Git<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
}

impl<'a> Git<'a> {
    /// Bind the driver to a home and its seams.
    pub fn new(home: &'a Home, host: &'a Host<'a>) -> Self {
        Self { home, host }
    }

    /// `<home>/git`.
    pub fn git_root(&self) -> PathBuf {
        self.home.path("git")
    }

    /// `<home>/git/<repo_id>.git`.
    pub fn bare_path(&self, repo_id: &RepoId) -> PathBuf {
        self.git_root().join(format!("{repo_id}.git"))
    }

    /// `<home>/git/<repo_id>.toml`.
    pub fn meta_path(&self, repo_id: &RepoId) -> PathBuf {
        self.git_root().join(format!("{repo_id}.toml"))
    }

    /// The validated id of a loaded repository.
    fn id_of(repo: &RepoMeta) -> Result<RepoId> {
        RepoId::parse(repo.repo_id.clone())
    }

    /// The installed git version string.
    pub fn git_version(&self) -> Result<String> {
        Ok(self
            .run_ok(&["--version".to_string()], None)?
            .trim()
            .to_string())
    }

    /// The installed git major and minor version.
    pub fn git_version_tuple(&self) -> Result<(u32, u32)> {
        parse_git_version(&self.git_version()?)
            .ok_or_else(|| Error::operational("repo.git_version", "could not parse git --version"))
    }

    /// Resolve an input to a repository identity without fetching.
    pub fn resolve_input(&self, input: &str) -> Result<ResolvedSource> {
        match parse_source(input)? {
            SourceInput::Origin {
                origin_key,
                fetch_url,
            } => {
                validate_fetch_target(&fetch_url)?;
                let repo_id = hash::repo_id("origin", &origin_key);
                Ok(ResolvedSource {
                    repo_id,
                    kind: RepoKind::Origin,
                    value: origin_key.clone(),
                    provisional: false,
                    origin_key: Some(origin_key.clone()),
                    source_value: origin_key,
                    fetch_target: fetch_url,
                    local_path: None,
                })
            }
            SourceInput::Local { path } => {
                let path = self.normalize_local(&path)?;
                self.ensure_git_repo(&path)?;
                let roots = self.root_commits(&path)?;
                if let Some(oid) = roots.into_iter().min() {
                    let root_id = hash::repo_id("root", &oid);
                    let value = path_string(&path);
                    let collides = RepoId::parse(root_id.clone())
                        .ok()
                        .and_then(|id| self.load_meta(&id).ok().flatten())
                        .is_some_and(|existing| {
                            existing.provisional
                                && existing.sources.iter().any(|source| source.value != value)
                        });
                    if !collides {
                        return Ok(ResolvedSource {
                            repo_id: root_id,
                            kind: RepoKind::Root,
                            value: oid,
                            provisional: true,
                            origin_key: None,
                            source_value: value.clone(),
                            fetch_target: value,
                            local_path: Some(path),
                        });
                    }
                    let common = self.git_common_dir(&path)?;
                    let common_value = path_string(&common);
                    let repo_id = hash::repo_id("path", &common_value);
                    Ok(ResolvedSource {
                        repo_id,
                        kind: RepoKind::Path,
                        value: common_value,
                        provisional: true,
                        origin_key: None,
                        source_value: value.clone(),
                        fetch_target: value,
                        local_path: Some(path),
                    })
                } else {
                    let common = self.git_common_dir(&path)?;
                    let value = path_string(&common);
                    let repo_id = hash::repo_id("path", &value);
                    Ok(ResolvedSource {
                        repo_id,
                        kind: RepoKind::Path,
                        value: value.clone(),
                        provisional: true,
                        origin_key: None,
                        source_value: value.clone(),
                        fetch_target: path_string(&path),
                        local_path: Some(path),
                    })
                }
            }
        }
    }

    /// Register a source, returning any divergence report.
    pub fn add_source_report(
        &self,
        meta: &mut RepoMeta,
        path_or_url: &str,
        fetch_origin: bool,
    ) -> Result<AddReport> {
        self.add_source_report_with_identity(meta, path_or_url, fetch_origin, None)
    }

    /// Register a source with an optional explicit bare-store `(user.name, user.email)`
    /// identity (create-only), returning any divergence report.
    pub fn add_source_report_with_identity(
        &self,
        meta: &mut RepoMeta,
        path_or_url: &str,
        fetch_origin: bool,
        identity: Option<(&str, &str)>,
    ) -> Result<AddReport> {
        let explicit_identity = match identity {
            Some((name, email)) => Some((
                validate_identity_value(name)?,
                validate_identity_value(email)?,
            )),
            None => None,
        };
        let resolved = self.resolve_input(path_or_url)?;
        if !meta.repo_id.is_empty()
            && meta.provisional
            && resolved.provisional
            && meta
                .sources
                .iter()
                .any(|source| source.value != resolved.source_value)
        {
            return Err(Error::usage(
                "repo.provisional_conflict",
                format!(
                    "provisional repository {} already belongs to another local source; \
                     objects are never merged",
                    meta.repo_id
                ),
            ));
        }
        self.apply_identity(meta, &resolved)?;
        let id = Self::id_of(meta)?;
        let source_id = hash::source_id(id.as_str(), &resolved.source_value);
        self.ensure_bare(&id)?;
        let origin_remote = if fetch_origin {
            self.origin_remote(&resolved)?
        } else {
            self.origin_remote(&resolved).ok().flatten()
        };
        let fetch_target = if fetch_origin {
            origin_remote
                .clone()
                .unwrap_or_else(|| resolved.fetch_target.clone())
        } else {
            resolved.fetch_target.clone()
        };
        validate_fetch_target(&fetch_target)?;
        // A known source is fetched again, so adding it a second time picks up
        // branches and commits made since the first add. Existing landing
        // branches never move here; a different tip is reported as diverged.
        self.fetch_source(&id, &source_id, &fetch_target)?;
        let bare_origin = if resolved.kind == RepoKind::Origin {
            Some(resolved.fetch_target.as_str())
        } else {
            origin_remote.as_deref()
        };
        self.configure_bare_origin(&id, bare_origin)?;
        self.configure_bare_identity(
            &id,
            meta,
            &resolved,
            explicit_identity
                .as_ref()
                .map(|(name, email)| (name.as_str(), email.as_str())),
        )?;
        let diverged = self.create_landing_branches(&id, &source_id)?;
        let fetched_at = self.now();
        match meta.sources.iter_mut().find(|s| s.source_id == source_id) {
            Some(source) => source.fetched_at = fetched_at,
            None => meta.sources.push(SourceRef {
                source_id: source_id.clone(),
                value: resolved.source_value,
                fetched_at,
            }),
        }
        if meta.primary_source.is_none() {
            meta.primary_source = Some(source_id);
        }
        self.save_meta(meta)?;
        Ok(AddReport { diverged })
    }

    /// Fetch the repository's primary source into `refs/xqua/sources/<id>/*`.
    /// Intended to run outside all xqua locks before `session reconcile`.
    pub fn fetch_primary_source(&self, meta: &RepoMeta) -> Result<()> {
        let id = Self::id_of(meta)?;
        let source_id = meta.primary_source.as_deref().ok_or_else(|| {
            Error::operational(
                "repo.no_primary_source",
                format!("repository {} has no primary source", meta.repo_id),
            )
        })?;
        let source = meta
            .sources
            .iter()
            .find(|entry| entry.source_id == source_id)
            .ok_or_else(|| {
                Error::operational(
                    "repo.no_primary_source",
                    format!(
                        "primary source {source_id} is missing from repository {}",
                        meta.repo_id
                    ),
                )
            })?;
        let bare = self.bare_path(&id);
        let fetch_target = if meta.kind == RepoKind::Origin {
            match self.bare_config_get(&bare, "remote.origin.url")? {
                Some(url) => url,
                None => reconstruct_https_origin(&source.value)?,
            }
        } else {
            source.value.clone()
        };
        self.fetch_source(&id, source_id, &fetch_target)
    }

    /// Refresh a local non-URL primary source into `refs/xqua/sources/<id>/heads/*`
    /// without touching landing branches. No-op for origin/URL sources or missing paths.
    pub fn refresh_local_primary(&self, meta: &RepoMeta) -> Result<()> {
        if meta.kind == RepoKind::Origin {
            return Ok(());
        }
        let Some(source_id) = meta.primary_source.as_deref() else {
            return Ok(());
        };
        let Some(source) = meta
            .sources
            .iter()
            .find(|entry| entry.source_id == source_id)
        else {
            return Ok(());
        };
        if self.host.fs.metadata(Path::new(&source.value)).is_err() {
            return Ok(());
        }
        let id = Self::id_of(meta)?;
        self.fetch_source(&id, source_id, &source.value)
    }

    /// The tip of `refs/xqua/sources/<primary>/heads/<name>` for a non-origin repo,
    /// if a primary source is registered and has that branch.
    pub fn primary_source_branch_tip(&self, repo: &RepoMeta, name: &str) -> Result<Option<String>> {
        if repo.kind == RepoKind::Origin {
            return Ok(None);
        }
        let Some(source_id) = repo.primary_source.as_deref() else {
            return Ok(None);
        };
        let name = GitRef::parse(name.to_string())?;
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        self.rev_parse(
            &bare,
            &format!("refs/xqua/sources/{source_id}/heads/{name}^{{commit}}"),
        )
    }

    /// Scan at most [`MAX_RECONCILE_SCAN`] first-parent commits from
    /// `target_commit` back toward `base_commit` and return the commit closest
    /// to `base_commit` whose git root tree OID equals `expected_tree`.
    pub fn find_commit_with_tree(
        &self,
        meta: &RepoMeta,
        base_commit: &str,
        target_commit: &str,
        expected_tree: &str,
    ) -> Result<Option<String>> {
        validate_oid(base_commit)?;
        validate_oid(target_commit)?;
        validate_oid(expected_tree)?;
        if base_commit == target_commit {
            return Ok(None);
        }
        let id = Self::id_of(meta)?;
        let bare = self.bare_path(&id);
        let range = format!("{base_commit}..{target_commit}");
        let output = self.run_ok(
            &[
                format!("--git-dir={}", bare.display()),
                "log".to_string(),
                "--first-parent".to_string(),
                format!("--max-count={}", MAX_RECONCILE_SCAN + 1),
                "--format=%H:%T".to_string(),
                range,
            ],
            None,
        )?;
        let mut matched = None;
        for line in output.lines().take(MAX_RECONCILE_SCAN) {
            let Some((commit, tree)) = line.trim().split_once(':') else {
                continue;
            };
            if tree == expected_tree && validate_oid(commit).is_ok() {
                matched = Some(commit.to_string());
            }
        }
        Ok(matched)
    }

    /// Read a metadata file; `None` when the repository is unknown.
    pub fn load_meta(&self, repo_id: &RepoId) -> Result<Option<RepoMeta>> {
        let path = self.meta_path(repo_id);
        match self.host.fs.read(&path) {
            Ok(bytes) => RepoMeta::parse(&bytes).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Error::from_io("repo.meta_read", error)),
        }
    }

    /// Read a metadata file, failing when it is absent.
    pub fn open_meta(&self, repo_id: &RepoId) -> Result<RepoMeta> {
        self.load_meta(repo_id)?.ok_or_else(|| {
            Error::usage(
                "repo.not_found",
                format!("repository {repo_id} is not registered"),
            )
        })
    }

    /// Write a metadata file atomically.
    pub fn save_meta(&self, meta: &RepoMeta) -> Result<()> {
        let id = Self::id_of(meta)?;
        let bytes = meta.render()?;
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &self.meta_path(&id),
            &bytes,
            FileMode::Private,
        )
        .map_err(|e| Error::from_io("repo.meta_write", e))
    }

    /// Every registered repository.
    pub fn list_metas(&self) -> Result<Vec<RepoMeta>> {
        let fs = self.host.fs;
        let entries = match fs.read_dir(&self.git_root()) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(Error::from_io("repo.meta_list", error)),
        };
        let mut metas = Vec::new();
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            let Some(stem) = entry.name.strip_suffix(".toml") else {
                continue;
            };
            let Ok(id) = RepoId::parse(stem) else {
                continue;
            };
            let bytes = fs
                .read(&self.meta_path(&id))
                .map_err(|e| Error::from_io("repo.meta_read", e))?;
            metas.push(RepoMeta::parse(&bytes)?);
        }
        metas.sort_by(|a, b| a.repo_id.cmp(&b.repo_id));
        Ok(metas)
    }

    /// HEAD commit and tree of a worktree.
    pub fn head(&self, worktree: &Path) -> Result<(String, String)> {
        let commit = self.run_ok(
            &["rev-parse".to_string(), "HEAD".to_string()],
            Some(worktree),
        )?;
        let tree = self.run_ok(
            &["rev-parse".to_string(), "HEAD^{tree}".to_string()],
            Some(worktree),
        )?;
        Ok((commit.trim().to_string(), tree.trim().to_string()))
    }

    /// Resolve the git worktree toplevel directory (`rev-parse --show-toplevel`),
    /// returning `None` when `worktree` is not inside a git repository.
    pub fn toplevel(&self, worktree: &Path) -> Result<Option<PathBuf>> {
        let output = self.run(
            &[
                "-C".to_string(),
                safe_path_arg(worktree)?,
                "rev-parse".to_string(),
                "--show-toplevel".to_string(),
            ],
            None,
        )?;
        if !output.status.success() {
            return Ok(None);
        }
        let text = std::str::from_utf8(&output.stdout)
            .map_err(|_| Error::invariant("repo.git_failed", "git toplevel path is not UTF-8"))?;
        let trimmed = text.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            return Ok(None);
        }
        Ok(Some(xqua_os::simplify_windows_verbatim(PathBuf::from(
            trimmed,
        ))))
    }

    /// Resolve a git revision `spec` in `worktree` to `(commit_oid, tree_oid)`,
    /// returning `Ok(None)` when `spec` does not resolve to a commit (including
    /// an unborn `HEAD` or a non-git directory).
    pub fn rev_parse_commit(
        &self,
        worktree: &Path,
        spec: &str,
    ) -> Result<Option<(String, String)>> {
        validate_plain_arg(spec)?;
        let worktree_arg = safe_path_arg(worktree)?;
        let commit_out = self.run(
            &[
                "-C".to_string(),
                worktree_arg.clone(),
                "rev-parse".to_string(),
                "--verify".to_string(),
                "--quiet".to_string(),
                format!("{spec}^{{commit}}"),
            ],
            None,
        )?;
        if !commit_out.status.success() {
            return Ok(None);
        }
        let commit = String::from_utf8_lossy(&commit_out.stdout)
            .trim()
            .to_string();
        if commit.is_empty() || validate_oid(&commit).is_err() {
            return Ok(None);
        }
        let tree_out = self.run(
            &[
                "-C".to_string(),
                worktree_arg,
                "rev-parse".to_string(),
                "--verify".to_string(),
                "--quiet".to_string(),
                format!("{commit}^{{tree}}"),
            ],
            None,
        )?;
        if !tree_out.status.success() {
            return Ok(None);
        }
        let tree = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();
        if tree.is_empty() || validate_oid(&tree).is_err() {
            return Ok(None);
        }
        Ok(Some((commit, tree)))
    }

    /// Every file in `rev`'s tree, recursive, with its git mode and blob id.
    /// `rev` must be `"HEAD"` or a validated 40- or 64-hex object id.
    pub fn ls_tree(&self, worktree: &Path, rev: &str) -> Result<Vec<HeadFile>> {
        if rev != "HEAD" {
            validate_oid(rev)?;
        }
        let args = [
            "-C".to_string(),
            safe_path_arg(worktree)?,
            "ls-tree".to_string(),
            "-r".to_string(),
            "-z".to_string(),
            rev.to_string(),
        ];
        let output = self.run(&args, None)?;
        if !output.status.success() {
            return Err(self.command_error(&args, &output));
        }
        let text = std::str::from_utf8(&output.stdout).map_err(|_| {
            Error::invariant("repo.git_failed", "git ls-tree emitted non-UTF-8 output")
        })?;
        let mut files = Vec::new();
        for entry in text.split('\0').filter(|entry| !entry.is_empty()) {
            let Some((meta, path)) = entry.split_once('\t') else {
                return Err(Error::invariant(
                    "repo.git_failed",
                    "git ls-tree emitted a malformed entry",
                ));
            };
            let mut fields = meta.split(' ');
            let (Some(mode), Some(_kind), Some(oid)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err(Error::invariant(
                    "repo.git_failed",
                    "git ls-tree emitted a malformed header",
                ));
            };
            files.push(HeadFile {
                path: path.to_string(),
                mode: mode.to_string(),
                oid: oid.to_string(),
            });
        }
        Ok(files)
    }

    /// `git -C <worktree> ls-tree -z <rev> -- <path>`. Exact-path entry, or `None`.
    ///
    /// `rev` is validated by [`validate_oid`]. `path` is relative, non-empty, and
    /// contains no `..`, NUL, or leading `-`.
    pub fn tree_file(&self, worktree: &Path, rev: &str, path: &str) -> Result<Option<HeadFile>> {
        validate_oid(rev)?;
        validate_tree_path(path)?;
        let args = [
            "-C".to_string(),
            safe_path_arg(worktree)?,
            "ls-tree".to_string(),
            "-z".to_string(),
            rev.to_string(),
            "--".to_string(),
            path.to_string(),
        ];
        let output = self.run(&args, None)?;
        if !output.status.success() {
            return Err(self.command_error(&args, &output));
        }
        let text = std::str::from_utf8(&output.stdout).map_err(|_| {
            Error::invariant("repo.git_failed", "git ls-tree emitted non-UTF-8 output")
        })?;
        for entry in text.split('\0').filter(|entry| !entry.is_empty()) {
            let Some((meta, found)) = entry.split_once('\t') else {
                return Err(Error::invariant(
                    "repo.git_failed",
                    "git ls-tree emitted a malformed entry",
                ));
            };
            if found != path {
                continue;
            }
            let mut fields = meta.split(' ');
            let (Some(mode), Some(_kind), Some(oid)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err(Error::invariant(
                    "repo.git_failed",
                    "git ls-tree emitted a malformed header",
                ));
            };
            return Ok(Some(HeadFile {
                path: found.to_string(),
                mode: mode.to_string(),
                oid: oid.to_string(),
            }));
        }
        Ok(None)
    }

    /// Changed tracked files (`git diff --name-status -z --no-ext-diff --no-textconv --no-renames <base_oid>`)
    /// plus untracked non-ignored files (`git ls-files -z --others --exclude-standard`).
    /// Returned entries are sorted by repo-relative POSIX path with no duplicates.
    pub fn worktree_diff_status(&self, worktree: &Path, base_oid: &str) -> Result<Vec<DiffEntry>> {
        validate_oid(base_oid)?;
        let worktree_arg = safe_path_arg(worktree)?;
        let diff_args = [
            "-C".to_string(),
            worktree_arg.clone(),
            "diff".to_string(),
            "--name-status".to_string(),
            "-z".to_string(),
            "--no-ext-diff".to_string(),
            "--no-textconv".to_string(),
            "--no-renames".to_string(),
            IGNORE_DIRTY_SUBMODULES.to_string(),
            base_oid.to_string(),
        ];
        let diff_out = self.run(&diff_args, None)?;
        if !diff_out.status.success() {
            return Err(self.command_error(&diff_args, &diff_out));
        }
        let mut map: BTreeMap<String, DiffStatus> = BTreeMap::new();
        for entry in parse_worktree_diff_name_status(&diff_out.stdout)? {
            map.insert(entry.path, entry.status);
        }
        for path in self.dirty_submodules(worktree)? {
            map.entry(path).or_insert(DiffStatus::Modified);
        }

        let ls_args = [
            "-C".to_string(),
            worktree_arg,
            "ls-files".to_string(),
            "-z".to_string(),
            "--others".to_string(),
            "--exclude-standard".to_string(),
        ];
        let ls_out = self.run(&ls_args, None)?;
        if !ls_out.status.success() {
            return Err(self.command_error(&ls_args, &ls_out));
        }
        for raw in ls_out.stdout.split(|byte| *byte == 0) {
            if raw.is_empty() {
                continue;
            }
            let path = String::from_utf8(raw.to_vec()).map_err(|_| {
                Error::invariant("repo.git_failed", "git ls-files path is not UTF-8")
            })?;
            match map.get(&path).copied() {
                Some(DiffStatus::Deleted) => {
                    map.insert(path, DiffStatus::Modified);
                }
                Some(_) => {}
                None => {
                    map.insert(path, DiffStatus::Untracked);
                }
            }
        }
        Ok(map
            .into_iter()
            .map(|(path, status)| DiffEntry { path, status })
            .collect())
    }

    fn path_exists_on_disk(&self, worktree: &Path, rel: &str) -> bool {
        let full = worktree.join(rel);
        self.host.fs.metadata(&full).is_ok() || self.host.fs.is_symlink(&full).unwrap_or(false)
    }

    /// Parse `git -C <worktree> status --porcelain=v1 -z -uall`.
    ///
    /// Marks `old_path` as [`PorcelainStatus::DeletedFromHead`] only on `R`
    /// (rename), never on `C` (copy). Ignores `AD` unless recreated on disk,
    /// checks disk presence for deleted-vs-recreated entries, and flags
    /// trailing-slash directory entries with `is_nested_dir: true`.
    pub fn porcelain_status(&self, worktree: &Path) -> Result<Vec<PorcelainEntry>> {
        let args = [
            "-C".to_string(),
            safe_path_arg(worktree)?,
            "status".to_string(),
            "--porcelain=v1".to_string(),
            "-z".to_string(),
            "-uall".to_string(),
            IGNORE_DIRTY_SUBMODULES.to_string(),
        ];
        let output = self.run(&args, None)?;
        if !output.status.success() {
            return Err(self.command_error(&args, &output));
        }
        let mut parts: Vec<&[u8]> = output.stdout.split(|byte| *byte == 0).collect();
        if parts.last().is_some_and(|part| part.is_empty()) {
            parts.pop();
        }
        let mut map: BTreeMap<String, PorcelainEntry> = BTreeMap::new();
        let insert_entry =
            |map: &mut BTreeMap<String, PorcelainEntry>, entry: PorcelainEntry| match map
                .get_mut(&entry.path)
            {
                Some(existing) => {
                    if entry.status == PorcelainStatus::ModifiedOrUntracked {
                        existing.status = PorcelainStatus::ModifiedOrUntracked;
                        existing.is_nested_dir |= entry.is_nested_dir;
                    }
                }
                None => {
                    map.insert(entry.path.clone(), entry);
                }
            };
        let mut index = 0;
        while index < parts.len() {
            let rec = parts[index];
            if rec.len() < 4 || rec[2] != b' ' {
                return Err(Error::invariant(
                    "repo.git_failed",
                    "git status emitted a malformed porcelain record",
                ));
            }
            let x = rec[0];
            let y = rec[1];
            let path = std::str::from_utf8(&rec[3..]).map_err(|_| {
                Error::invariant(
                    "session.snapshot_unsafe_path",
                    "git status path is not UTF-8",
                )
            })?;
            if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
                index += 1;
                if index >= parts.len() {
                    return Err(Error::invariant(
                        "repo.git_failed",
                        "git status rename/copy record was truncated",
                    ));
                }
                let old_path = std::str::from_utf8(parts[index]).map_err(|_| {
                    Error::invariant(
                        "session.snapshot_unsafe_path",
                        "git status path is not UTF-8",
                    )
                })?;
                let is_nested_dir = path.ends_with('/');
                if is_nested_dir {
                    insert_entry(
                        &mut map,
                        PorcelainEntry {
                            path: path.to_string(),
                            status: PorcelainStatus::ModifiedOrUntracked,
                            is_nested_dir: true,
                        },
                    );
                } else if y != b'D' || self.path_exists_on_disk(worktree, path) {
                    insert_entry(
                        &mut map,
                        PorcelainEntry {
                            path: path.to_string(),
                            status: PorcelainStatus::ModifiedOrUntracked,
                            is_nested_dir: false,
                        },
                    );
                }
                if x == b'R' || y == b'R' {
                    let old_nested = old_path.ends_with('/');
                    if old_nested {
                        insert_entry(
                            &mut map,
                            PorcelainEntry {
                                path: old_path.to_string(),
                                status: PorcelainStatus::ModifiedOrUntracked,
                                is_nested_dir: true,
                            },
                        );
                    } else {
                        let status = if self.path_exists_on_disk(worktree, old_path) {
                            PorcelainStatus::ModifiedOrUntracked
                        } else {
                            PorcelainStatus::DeletedFromHead
                        };
                        insert_entry(
                            &mut map,
                            PorcelainEntry {
                                path: old_path.to_string(),
                                status,
                                is_nested_dir: false,
                            },
                        );
                    }
                }
                index += 1;
                continue;
            }
            let is_nested_dir = path.ends_with('/');
            if x == b'!' && y == b'!' {
                index += 1;
                continue;
            }
            if x == b'?' && y == b'?' {
                insert_entry(
                    &mut map,
                    PorcelainEntry {
                        path: path.to_string(),
                        status: PorcelainStatus::ModifiedOrUntracked,
                        is_nested_dir,
                    },
                );
            } else if is_nested_dir {
                if !(x == b'A' && y == b'D' && !self.path_exists_on_disk(worktree, path)) {
                    insert_entry(
                        &mut map,
                        PorcelainEntry {
                            path: path.to_string(),
                            status: PorcelainStatus::ModifiedOrUntracked,
                            is_nested_dir: true,
                        },
                    );
                }
            } else if x == b'A' && y == b'D' {
                if self.path_exists_on_disk(worktree, path) {
                    insert_entry(
                        &mut map,
                        PorcelainEntry {
                            path: path.to_string(),
                            status: PorcelainStatus::ModifiedOrUntracked,
                            is_nested_dir: false,
                        },
                    );
                }
            } else if x == b'D' || y == b'D' {
                let status = if self.path_exists_on_disk(worktree, path) {
                    PorcelainStatus::ModifiedOrUntracked
                } else {
                    PorcelainStatus::DeletedFromHead
                };
                insert_entry(
                    &mut map,
                    PorcelainEntry {
                        path: path.to_string(),
                        status,
                        is_nested_dir: false,
                    },
                );
            } else if self.path_exists_on_disk(worktree, path) {
                insert_entry(
                    &mut map,
                    PorcelainEntry {
                        path: path.to_string(),
                        status: PorcelainStatus::ModifiedOrUntracked,
                        is_nested_dir: false,
                    },
                );
            } else if x != b'A' {
                insert_entry(
                    &mut map,
                    PorcelainEntry {
                        path: path.to_string(),
                        status: PorcelainStatus::DeletedFromHead,
                        is_nested_dir: false,
                    },
                );
            }
            index += 1;
        }
        for path in self.dirty_submodules(worktree)? {
            insert_entry(
                &mut map,
                PorcelainEntry {
                    path,
                    status: PorcelainStatus::ModifiedOrUntracked,
                    is_nested_dir: false,
                },
            );
        }
        Ok(map.into_values().collect())
    }

    /// Submodules with a checkout whose content differs from its own `HEAD`.
    ///
    /// Git would answer this by running itself inside each submodule, where
    /// the submodule's own config names drivers [`Self::driver_overrides`]
    /// never saw. Each one is checked through [`Self::command`] instead.
    fn dirty_submodules(&self, worktree: &Path) -> Result<Vec<String>> {
        let index = self.run_ok(
            &[
                "-C".to_string(),
                safe_path_arg(worktree)?,
                "ls-files".to_string(),
                "-z".to_string(),
                "--stage".to_string(),
            ],
            None,
        )?;
        let mut dirty = Vec::new();
        for entry in index
            .split('\0')
            .filter(|entry| entry.starts_with("160000 "))
        {
            let Some((_, path)) = entry.split_once('\t') else {
                continue;
            };
            let checkout = worktree.join(path);
            let git_dir = checkout.join(".git");
            if self.host.fs.is_symlink(&checkout).unwrap_or(false)
                || self.host.fs.metadata(&git_dir).is_err()
            {
                continue;
            }
            // An explicit git dir keeps a broken one from resolving to the
            // superproject.
            let status = self.run_ok(
                &[
                    format!("--git-dir={}", safe_path_arg(&git_dir)?),
                    format!("--work-tree={}", safe_path_arg(&checkout)?),
                    "status".to_string(),
                    "--porcelain".to_string(),
                    IGNORE_DIRTY_SUBMODULES.to_string(),
                ],
                Some(&checkout),
            )?;
            if !status.trim().is_empty() || !self.dirty_submodules(&checkout)?.is_empty() {
                dirty.push(path.to_string());
            }
        }
        Ok(dirty)
    }

    /// The default input set of a worktree: every existing tracked, untracked,
    /// and non-ignored file, NUL separated by git. Tracked files with unstaged
    /// deletions (`R`) and missing `skip-worktree` entries (`S`) are excluded
    /// so working-tree snapshots match what is present on disk. Used by
    /// `xqua run` and `xqua build|check|clippy|test` so the only place a git
    /// process is built stays this module.
    pub fn list_files(&self, worktree: &Path) -> Result<Vec<String>> {
        let output = self.run_ok(
            &[
                "-C".to_string(),
                safe_path_arg(worktree)?,
                "ls-files".to_string(),
                "-z".to_string(),
                "-t".to_string(),
                "--cached".to_string(),
                "--others".to_string(),
                "--deleted".to_string(),
                "--exclude-standard".to_string(),
            ],
            None,
        )?;
        let (mut paths, skip_worktree) = parse_ls_files_tagged(&output);
        for path in skip_worktree {
            let full = worktree.join(path);
            if self.host.fs.metadata(&full).is_ok()
                || self.host.fs.is_symlink(&full).unwrap_or(false)
            {
                paths.insert(path);
            }
        }
        Ok(paths.into_iter().map(str::to_string).collect())
    }

    /// Every file in HEAD's tree, recursive, with its git mode and blob id.
    pub fn head_files(&self, worktree: &Path) -> Result<Vec<HeadFile>> {
        self.ls_tree(worktree, "HEAD")
    }

    /// Every untracked, gitignored file path in `worktree`.
    pub fn list_ignored_untracked(&self, worktree: &Path) -> Result<BTreeSet<String>> {
        self.ls_files_nul(
            worktree,
            &[
                "ls-files",
                "--others",
                "--ignored",
                "--exclude-standard",
                "-z",
            ],
        )
        .map(|paths| paths.into_iter().collect())
    }

    /// Every untracked, non-ignored file path in `worktree`.
    pub fn list_untracked_non_ignored(&self, worktree: &Path) -> Result<Vec<String>> {
        self.ls_files_nul(
            worktree,
            &["ls-files", "--others", "--exclude-standard", "-z"],
        )
    }

    /// Every file path in `commit`'s tree, recursive.
    pub fn list_commit_paths(&self, worktree: &Path, commit: &str) -> Result<BTreeSet<String>> {
        validate_oid(commit)?;
        let args = [
            "-C".to_string(),
            safe_path_arg(worktree)?,
            "ls-tree".to_string(),
            "-r".to_string(),
            "--name-only".to_string(),
            "-z".to_string(),
            commit.to_string(),
        ];
        let output = self.run(&args, None)?;
        if !output.status.success() {
            return Err(self.command_error(&args, &output));
        }
        let text = std::str::from_utf8(&output.stdout).map_err(|_| {
            Error::invariant("repo.git_failed", "git ls-tree emitted non-UTF-8 output")
        })?;
        Ok(text
            .split('\0')
            .filter(|entry| !entry.is_empty())
            .map(str::to_string)
            .collect())
    }

    fn ls_files_nul(&self, worktree: &Path, extra_args: &[&str]) -> Result<Vec<String>> {
        let mut args = vec!["-C".to_string(), safe_path_arg(worktree)?];
        args.extend(extra_args.iter().map(|s| (*s).to_string()));
        let output = self.run(&args, None)?;
        if !output.status.success() {
            return Err(self.command_error(&args, &output));
        }
        let text = std::str::from_utf8(&output.stdout).map_err(|_| {
            Error::invariant("repo.git_failed", "git ls-files emitted non-UTF-8 output")
        })?;
        Ok(text
            .split('\0')
            .filter(|entry| !entry.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// Blob contents for `oids`, read with one `git cat-file --batch`.
    pub fn blobs(&self, worktree: &Path, oids: &[String]) -> Result<Vec<Vec<u8>>> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }
        for oid in oids {
            validate_oid(oid)?;
        }
        let mut command = self.command(
            &["cat-file".to_string(), "--batch".to_string()],
            Some(worktree),
        )?;
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(git_missing)?;
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::invariant(
                "repo.git_failed",
                "git cat-file pipe missing",
            ));
        };
        const MAX_STDERR_BYTES: u64 = 64 * 1024;
        let (read_result, write_result, stderr_bytes) = std::thread::scope(|scope| {
            let writer_handle = scope.spawn(move || -> io::Result<()> {
                let mut writer = BufWriter::new(stdin);
                for oid in oids {
                    writer.write_all(oid.as_bytes())?;
                    writer.write_all(b"\n")?;
                }
                writer.flush()
            });
            let stderr_handle = scope.spawn(move || -> Vec<u8> {
                let mut buf = Vec::new();
                let mut limited = stderr.take(MAX_STDERR_BYTES);
                let _ = limited.read_to_end(&mut buf);
                let mut rest = limited.into_inner();
                let _ = io::copy(&mut rest, &mut io::sink());
                buf
            });
            // `read_batch_blobs` owns `stdout` and drops it before thread joins,
            // delivering EPIPE/SIGPIPE to `git` on early protocol/entry error.
            let read_result = read_batch_blobs(stdout, oids.len());
            let write_result = match writer_handle.join() {
                Ok(res) => Ok(res),
                Err(_) => Err(Error::invariant(
                    "repo.git_stdin",
                    "git cat-file stdin writer panicked",
                )),
            };
            let stderr_bytes = stderr_handle.join().unwrap_or_default();
            (read_result, write_result, stderr_bytes)
        });
        let status = child
            .wait()
            .map_err(|e| Error::from_io("repo.git_wait", e))?;
        if let Err(BatchReadError::Protocol(err)) = read_result {
            return Err(err);
        }
        if !status.success() {
            return Err(Error::operational(
                "repo.git_failed",
                format!(
                    "git cat-file failed: {}",
                    String::from_utf8_lossy(&stderr_bytes).trim()
                ),
            ));
        }
        match write_result {
            Err(panic_err) => return Err(panic_err),
            Ok(Err(io_err)) => return Err(Error::from_io("repo.git_stdin", io_err)),
            Ok(Ok(())) => {}
        }
        match read_result {
            Ok(blobs) => Ok(blobs),
            Err(BatchReadError::EarlyEof(msg)) => Err(Error::invariant("repo.git_failed", msg)),
            Err(BatchReadError::Io(io_err)) => Err(Error::from_io("repo.git_wait", io_err)),
            Err(BatchReadError::Protocol(err)) => Err(err),
        }
    }

    /// True when git ignores the directory `rel` in this worktree
    /// (`git check-ignore`). The directory need not exist: the query carries
    /// a trailing slash, without which a `target/` rule does not match a
    /// missing `target`.
    pub fn is_dir_ignored(&self, worktree: &Path, rel: &str) -> Result<bool> {
        let args = [
            "check-ignore".to_string(),
            "-q".to_string(),
            "--no-index".to_string(),
            "--".to_string(),
            format!("{}/", rel.trim_end_matches('/')),
        ];
        let output = self.run(&args, Some(worktree))?;
        match output.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(self.command_error(&args, &output)),
        }
    }

    /// True when the worktree has no tracked, untracked, or deleted changes.
    pub fn is_clean(&self, worktree: &Path) -> Result<bool> {
        let status = self.run_ok(
            &[
                "status".to_string(),
                "--porcelain".to_string(),
                "--untracked-files=normal".to_string(),
                IGNORE_DIRTY_SUBMODULES.to_string(),
            ],
            Some(worktree),
        )?;
        Ok(status.trim().is_empty() && self.dirty_submodules(worktree)?.is_empty())
    }

    /// The tree id of a commit in the bare store.
    pub fn commit_tree(&self, repo: &RepoMeta, commit: &str) -> Result<String> {
        validate_oid(commit)?;
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        self.rev_parse(&bare, &format!("{commit}^{{tree}}"))?
            .ok_or_else(|| {
                Error::operational(
                    "repo.pin_unresolved",
                    format!("commit {commit} is not in repository {}", repo.repo_id),
                )
            })
    }

    /// Resolve `spec^{commit}` inside the bare store, if it exists.
    pub fn resolve_commit(&self, repo: &RepoMeta, spec: &str) -> Result<Option<String>> {
        validate_oid(spec)?;
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        self.rev_parse(&bare, &format!("{spec}^{{commit}}"))
    }

    /// Every local branch and its tip.
    pub fn branch_tips(&self, repo: &RepoMeta) -> Result<Vec<(String, String)>> {
        let id = Self::id_of(repo)?;
        self.list_refs(&id, "refs/heads/")
    }

    /// Delete a branch if it exists.
    pub fn delete_branch(&self, repo: &RepoMeta, branch: &str) -> Result<()> {
        let branch = GitRef::parse(branch.to_string())?;
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        if self
            .rev_parse(&bare, &format!("refs/heads/{branch}"))?
            .is_none()
        {
            return Ok(());
        }
        self.run_ok(
            &[
                format!("--git-dir={}", bare.display()),
                "branch".to_string(),
                "-D".to_string(),
                branch.to_string(),
            ],
            None,
        )?;
        Ok(())
    }

    /// Registered worktree paths.
    pub fn worktrees(&self, repo: &RepoMeta) -> Result<Vec<PathBuf>> {
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        let output = self.run_ok(
            &[
                format!("--git-dir={}", bare.display()),
                "worktree".to_string(),
                "list".to_string(),
                "--porcelain".to_string(),
            ],
            None,
        )?;
        Ok(output
            .lines()
            .filter_map(|line| line.strip_prefix("worktree "))
            .map(PathBuf::from)
            .collect())
    }

    /// The tip of `refs/heads/<name>`, if it exists.
    pub fn branch_tip(&self, repo: &RepoMeta, name: &str) -> Result<Option<String>> {
        let name = GitRef::parse(name.to_string())?;
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        self.rev_parse(&bare, &format!("refs/heads/{name}^{{commit}}"))
    }

    /// Create-only pin of `ref_name` (must start with `refs/xqua/snapshots/`
    /// or `refs/xqua/forks/`) to `oid` via `update-ref <ref_name> <oid> <zeros>`.
    pub fn pin_ref(&self, repo: &RepoMeta, ref_name: &str, oid: &str) -> Result<()> {
        validate_pin_ref(ref_name)?;
        validate_oid(oid)?;
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        let zeros = "0".repeat(oid.len());
        self.run_ok(
            &[
                format!("--git-dir={}", bare.display()),
                "update-ref".to_string(),
                ref_name.to_string(),
                oid.to_string(),
                zeros,
            ],
            None,
        )?;
        Ok(())
    }

    /// Delete `ref_name` (must start with `refs/xqua/snapshots/` or
    /// `refs/xqua/forks/`). Idempotent when missing.
    pub fn delete_ref(&self, repo: &RepoMeta, ref_name: &str) -> Result<()> {
        validate_pin_ref(ref_name)?;
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        self.run_ok(
            &[
                format!("--git-dir={}", bare.display()),
                "update-ref".to_string(),
                "-d".to_string(),
                ref_name.to_string(),
            ],
            None,
        )?;
        Ok(())
    }

    /// List `(ref_name, oid)` pairs under `prefix` (must start with
    /// `refs/xqua/snapshots/` or `refs/xqua/forks/`).
    ///
    /// Returns FULL `refs/...` refnames (does NOT strip `prefix`, unlike
    /// internal `list_refs`). Sorted ascending by refname.
    pub fn list_refs_with_prefix(
        &self,
        repo: &RepoMeta,
        prefix: &str,
    ) -> Result<Vec<(String, String)>> {
        validate_pin_prefix(prefix)?;
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        let output = self.run_ok(
            &[
                format!("--git-dir={}", bare.display()),
                "for-each-ref".to_string(),
                "--format=%(refname)\t%(objectname)".to_string(),
                prefix.to_string(),
            ],
            None,
        )?;
        let mut refs = Vec::new();
        for line in output.lines() {
            let Some((name, oid)) = line.split_once('\t') else {
                continue;
            };
            refs.push((name.to_string(), oid.trim().to_string()));
        }
        refs.sort();
        Ok(refs)
    }

    /// Delete every ref under `prefix` (must start with
    /// `refs/xqua/snapshots/` or `refs/xqua/forks/`). Returns count deleted.
    pub fn delete_refs_with_prefix(&self, repo: &RepoMeta, prefix: &str) -> Result<usize> {
        let refs = self.list_refs_with_prefix(repo, prefix)?;
        for (ref_name, _) in &refs {
            self.delete_ref(repo, ref_name)?;
        }
        Ok(refs.len())
    }

    /// Reset worktree branch `<branch>` to `<commit>` cleanly
    /// (`git -C <worktree> checkout -f -B <branch> <commit>`), reattaching
    /// even a detached-HEAD worktree to `refs/heads/<branch>`.
    pub fn reset_worktree_hard(&self, worktree: &Path, branch: &str, commit: &str) -> Result<()> {
        let branch = GitRef::parse(branch.to_string())?;
        validate_oid(commit)?;
        let worktree_arg = safe_path_arg(worktree)?;
        self.run_ok(
            &[
                "-C".to_string(),
                worktree_arg,
                "checkout".to_string(),
                "-f".to_string(),
                "-B".to_string(),
                branch.to_string(),
                commit.to_string(),
            ],
            None,
        )?;
        Ok(())
    }

    /// Remove untracked non-ignored files and empty untracked directories
    /// (`git -C <worktree> clean -fd`). Never passes `-x` or `-X`, preserving
    /// gitignored `target/` and `.xqua-engine/` caches.
    pub fn clean_untracked_non_ignored(&self, worktree: &Path) -> Result<()> {
        let worktree_arg = safe_path_arg(worktree)?;
        self.run_ok(
            &[
                "-C".to_string(),
                worktree_arg,
                "clean".to_string(),
                "-fd".to_string(),
            ],
            None,
        )?;
        Ok(())
    }

    /// Replay `upstream..branch` onto `onto` in `worktree` with hooks,
    /// signing, rerere, autostash, and ref updates off, committing as
    /// `xqua-queue`. A failed replay is aborted and reported as `Conflict`.
    pub fn rebase_onto(
        &self,
        worktree: &Path,
        branch: &str,
        upstream: &str,
        onto: &str,
    ) -> Result<RebaseOutcome> {
        let branch = GitRef::parse(branch.to_string())?;
        validate_oid(upstream)?;
        validate_oid(onto)?;
        let mut args = self.rebase_args(worktree)?;
        args.extend([
            "--no-autosquash".to_string(),
            "--no-rerere-autoupdate".to_string(),
            "--onto".to_string(),
            onto.to_string(),
            upstream.to_string(),
            branch.to_string(),
        ]);
        let output = self.run_env(&args, None, &REBASE_ENV)?;
        if output.status.success() {
            return Ok(RebaseOutcome::Rebased);
        }
        if self.rebase_in_progress(worktree)? {
            self.rebase_abort(worktree)?;
            return Ok(RebaseOutcome::Conflict);
        }
        Err(self.command_error(&args, &output))
    }

    /// True when `worktree` has an interrupted rebase (`rebase-merge` or
    /// `rebase-apply` exists under its git dir).
    pub fn rebase_in_progress(&self, worktree: &Path) -> Result<bool> {
        let output = self.run_ok(
            &[
                "-C".to_string(),
                safe_path_arg(worktree)?,
                "rev-parse".to_string(),
                "--git-path".to_string(),
                "rebase-merge".to_string(),
                "--git-path".to_string(),
                "rebase-apply".to_string(),
            ],
            None,
        )?;
        for line in output.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let path = Path::new(line);
            let path = if path.is_absolute() {
                path.to_path_buf()
            } else {
                worktree.join(path)
            };
            match self.host.fs.metadata(&path) {
                Ok(_) => return Ok(true),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(Error::from_io("repo.rebase_probe", error)),
            }
        }
        Ok(false)
    }

    /// Abort an interrupted rebase in `worktree`, restoring its branch.
    pub fn rebase_abort(&self, worktree: &Path) -> Result<()> {
        let mut args = self.rebase_args(worktree)?;
        args.push("--abort".to_string());
        let output = self.run_env(&args, None, &REBASE_ENV)?;
        if !output.status.success() {
            return Err(self.command_error(&args, &output));
        }
        Ok(())
    }

    /// `-C <worktree>` and the rebase `-c` set through `rebase`. Hooks,
    /// signing, and the file monitor are already off in [`Self::base_command`].
    fn rebase_args(&self, worktree: &Path) -> Result<Vec<String>> {
        let mut args = vec!["-C".to_string(), safe_path_arg(worktree)?];
        for config in [
            "rerere.enabled=false",
            "rebase.autoStash=false",
            "rebase.updateRefs=false",
        ] {
            args.push("-c".to_string());
            args.push(config.to_string());
        }
        args.push("rebase".to_string());
        Ok(args)
    }

    fn apply_identity(&self, meta: &mut RepoMeta, resolved: &ResolvedSource) -> Result<()> {
        if meta.repo_id.is_empty() {
            meta.repo_id = resolved.repo_id.clone();
            meta.kind = resolved.kind;
            meta.value = resolved.value.clone();
            meta.origin_key = resolved.origin_key.clone();
            meta.provisional = resolved.provisional;
            meta.git_version = self.git_version()?;
            meta.first_added = self.now();
            return Ok(());
        }
        if meta.repo_id != resolved.repo_id
            || meta.kind != resolved.kind
            || meta.value != resolved.value
        {
            return Err(Error::usage(
                "repo.id_mismatch",
                format!(
                    "source {} does not resolve to registered repository {}",
                    resolved.source_value, meta.repo_id
                ),
            ));
        }
        Ok(())
    }

    fn normalize_local(&self, path: &Path) -> Result<PathBuf> {
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| Error::from_io("repo.cwd", e))?
                .join(path)
        };
        Ok(canonicalize_lenient(
            self.host.fs,
            &normalize_absolute(&absolute),
        ))
    }

    fn ensure_git_repo(&self, path: &Path) -> Result<()> {
        let output = self.run(
            &[
                "-C".to_string(),
                safe_path_arg(path)?,
                "rev-parse".to_string(),
                "--git-dir".to_string(),
            ],
            None,
        )?;
        if !output.status.success() {
            return Err(Error::usage(
                "repo.not_git",
                format!("{} is not a git repository", path.display()),
            ));
        }
        Ok(())
    }

    fn root_commits(&self, path: &Path) -> Result<Vec<String>> {
        let output = self.run_ok(
            &[
                "-C".to_string(),
                safe_path_arg(path)?,
                "rev-list".to_string(),
                "--max-parents=0".to_string(),
                "--all".to_string(),
            ],
            None,
        )?;
        Ok(output
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// The canonical git directory that every worktree of the repository at `path`
    /// shares.
    pub fn git_common_dir(&self, path: &Path) -> Result<PathBuf> {
        let output = self.run_ok(
            &[
                "-C".to_string(),
                safe_path_arg(path)?,
                "rev-parse".to_string(),
                "--git-common-dir".to_string(),
            ],
            None,
        )?;
        let raw = PathBuf::from(output.trim());
        let absolute = if raw.is_absolute() {
            raw
        } else {
            path.join(raw)
        };
        Ok(canonicalize_lenient(
            self.host.fs,
            &normalize_absolute(&absolute),
        ))
    }

    fn origin_remote(&self, resolved: &ResolvedSource) -> Result<Option<String>> {
        let Some(path) = resolved.local_path.as_ref() else {
            return Ok(None);
        };
        let output = self.run(
            &[
                "-C".to_string(),
                safe_path_arg(path)?,
                "config".to_string(),
                "--get".to_string(),
                "remote.origin.url".to_string(),
            ],
            None,
        )?;
        if !output.status.success() {
            return Ok(None);
        }
        let target = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if target.is_empty() {
            return Ok(None);
        }
        match parse_source(&target)? {
            SourceInput::Origin { fetch_url, .. } => {
                validate_fetch_target(&fetch_url)?;
                Ok(Some(fetch_url))
            }
            SourceInput::Local { path: origin_path } => {
                let joined = if origin_path.is_absolute() {
                    origin_path
                } else {
                    path.join(origin_path)
                };
                let canonical = canonicalize_lenient(self.host.fs, &normalize_absolute(&joined));
                Ok(Some(safe_path_arg(&canonical)?))
            }
        }
    }

    fn ensure_bare(&self, repo_id: &RepoId) -> Result<()> {
        let bare = self.bare_path(repo_id);
        if self.host.fs.metadata(&bare).is_ok() {
            return Ok(());
        }
        self.host
            .fs
            .create_dir_all(&self.git_root())
            .map_err(|e| Error::from_io("repo.git_dir", e))?;
        self.run_ok(
            &[
                "init".to_string(),
                "--bare".to_string(),
                safe_path_arg(&bare)?,
            ],
            None,
        )?;
        Ok(())
    }

    fn bare_config_get(&self, bare: &Path, key: &str) -> Result<Option<String>> {
        let output = self.run(
            &[
                format!("--git-dir={}", bare.display()),
                "config".to_string(),
                "--local".to_string(),
                "--get".to_string(),
                "--".to_string(),
                key.to_string(),
            ],
            None,
        )?;
        if !output.status.success() {
            return Ok(None);
        }
        let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok((!value.is_empty()).then_some(value))
    }

    fn bare_config_set(&self, bare: &Path, key: &str, value: &str) -> Result<()> {
        self.run_ok(
            &[
                format!("--git-dir={}", bare.display()),
                "config".to_string(),
                "--local".to_string(),
                "--".to_string(),
                key.to_string(),
                value.to_string(),
            ],
            None,
        )?;
        Ok(())
    }

    fn configure_bare_origin(&self, repo_id: &RepoId, remote_url: Option<&str>) -> Result<()> {
        let Some(url) = remote_url else {
            return Ok(());
        };
        let bare = self.bare_path(repo_id);
        if self.bare_config_get(&bare, "remote.origin.url")?.is_some() {
            return Ok(());
        }
        validate_fetch_target(url)?;
        // Set remote.origin.url only (never remote.origin.fetch) so linked
        // worktrees can `git push origin` without polluting refs/remotes/*.
        self.bare_config_set(&bare, "remote.origin.url", url)
    }

    fn configure_bare_identity(
        &self,
        repo_id: &RepoId,
        meta: &RepoMeta,
        resolved: &ResolvedSource,
        explicit: Option<(&str, &str)>,
    ) -> Result<()> {
        let bare = self.bare_path(repo_id);
        let has_name = self.bare_config_get(&bare, "user.name")?.is_some();
        let has_email = self.bare_config_get(&bare, "user.email")?.is_some();
        if has_name && has_email {
            return Ok(());
        }
        let pair = if let Some((name, email)) = explicit {
            Some((name.to_string(), email.to_string()))
        } else if let Some(local_path) = resolved.local_path.as_deref() {
            match self.local_repo_identity(local_path)? {
                Some(pair) => Some(pair),
                None => self.global_identity()?,
            }
        } else {
            match self.cwd_matching_identity(meta.origin_key.as_deref())? {
                Some(pair) => Some(pair),
                None => self.global_identity()?,
            }
        };
        if let Some((name, email)) = pair {
            if !has_name {
                self.bare_config_set(&bare, "user.name", &name)?;
            }
            if !has_email {
                self.bare_config_set(&bare, "user.email", &email)?;
            }
        }
        Ok(())
    }

    fn local_repo_identity(&self, repo_dir: &Path) -> Result<Option<(String, String)>> {
        let Ok(path_arg) = safe_path_arg(repo_dir) else {
            return Ok(None);
        };
        let name = self.repo_local_config_get(&path_arg, "user.name")?;
        let email = self.repo_local_config_get(&path_arg, "user.email")?;
        Ok(match (name, email) {
            (Some(name), Some(email)) => Some((name, email)),
            _ => None,
        })
    }

    fn repo_local_config_get(&self, path_arg: &str, key: &str) -> Result<Option<String>> {
        let output = self.run(
            &[
                "-C".to_string(),
                path_arg.to_string(),
                "config".to_string(),
                "--local".to_string(),
                "--get".to_string(),
                "--".to_string(),
                key.to_string(),
            ],
            None,
        )?;
        if !output.status.success() {
            return Ok(None);
        }
        let raw = String::from_utf8_lossy(&output.stdout);
        let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
        Ok(validate_identity_value(trimmed).ok())
    }

    fn cwd_matching_identity(&self, origin_key: Option<&str>) -> Result<Option<(String, String)>> {
        let Some(expected) = origin_key else {
            return Ok(None);
        };
        let Ok(cwd) = std::env::current_dir() else {
            return Ok(None);
        };
        let Ok(cwd_arg) = safe_path_arg(&cwd) else {
            return Ok(None);
        };
        let output = self.run(
            &[
                "-C".to_string(),
                cwd_arg,
                "config".to_string(),
                "--get".to_string(),
                "remote.origin.url".to_string(),
            ],
            None,
        )?;
        if !output.status.success() {
            return Ok(None);
        }
        let url = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if url.is_empty() {
            return Ok(None);
        }
        match canonical_origin_key(&url) {
            Ok(Some(actual)) if actual == expected => self.local_repo_identity(&cwd),
            _ => Ok(None),
        }
    }

    fn global_identity(&self) -> Result<Option<(String, String)>> {
        let candidates = self.ambient_global_config_files();
        if candidates.is_empty() {
            return Ok(None);
        }
        let mut name = None;
        let mut email = None;
        for file in candidates {
            if self.host.fs.metadata(&file).is_err() {
                continue;
            }
            let Ok(file_arg) = safe_path_arg(&file) else {
                continue;
            };
            if name.is_none() {
                name = self.file_config_get(&file_arg, "user.name")?;
            }
            if email.is_none() {
                email = self.file_config_get(&file_arg, "user.email")?;
            }
            if name.is_some() && email.is_some() {
                break;
            }
        }
        Ok(match (name, email) {
            (Some(name), Some(email)) => Some((name, email)),
            _ => None,
        })
    }

    fn ambient_global_config_files(&self) -> Vec<PathBuf> {
        if let Some(val) = std::env::var_os("GIT_CONFIG_GLOBAL") {
            let text = val.to_string_lossy();
            if text.is_empty() || text == "/dev/null" || text.eq_ignore_ascii_case("nul") {
                return Vec::new();
            }
            return vec![PathBuf::from(val)];
        }
        let mut out = Vec::new();
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            let home_dir = PathBuf::from(home);
            out.push(home_dir.join(".gitconfig"));
            if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
                && !xdg.is_empty()
            {
                out.push(PathBuf::from(xdg).join("git/config"));
            } else {
                out.push(home_dir.join(".config/git/config"));
            }
        }
        out
    }

    fn file_config_get(&self, file_arg: &str, key: &str) -> Result<Option<String>> {
        let output = self.run(
            &[
                "config".to_string(),
                "--includes".to_string(),
                "--file".to_string(),
                file_arg.to_string(),
                "--get".to_string(),
                "--".to_string(),
                key.to_string(),
            ],
            None,
        )?;
        if !output.status.success() {
            return Ok(None);
        }
        let raw = String::from_utf8_lossy(&output.stdout);
        let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
        Ok(validate_identity_value(trimmed).ok())
    }

    fn fetch_source(&self, repo_id: &RepoId, source_id: &str, target: &str) -> Result<()> {
        validate_fetch_target(target)?;
        let bare = self.bare_path(repo_id);
        let heads = format!("+refs/heads/*:refs/xqua/sources/{source_id}/heads/*");
        let tags = format!("+refs/tags/*:refs/xqua/sources/{source_id}/tags/*");
        self.run_ok(
            &[
                format!("--git-dir={}", bare.display()),
                "fetch".to_string(),
                "--no-tags".to_string(),
                "--".to_string(),
                target.to_string(),
                heads,
                tags,
            ],
            None,
        )?;
        Ok(())
    }

    fn create_landing_branches(&self, repo_id: &RepoId, source_id: &str) -> Result<Vec<String>> {
        let bare = self.bare_path(repo_id);
        let heads = self.list_refs(repo_id, &format!("refs/xqua/sources/{source_id}/heads/"))?;
        let mut diverged = Vec::new();
        for (name, oid) in heads {
            let target = format!("refs/heads/{name}");
            validate_ref_full(&target)?;
            validate_oid(&oid)?;
            match self.rev_parse(&bare, &target)? {
                None => {
                    let zeros = "0".repeat(40);
                    self.run_ok(
                        &[
                            format!("--git-dir={}", bare.display()),
                            "update-ref".to_string(),
                            target,
                            oid,
                            zeros,
                        ],
                        None,
                    )?;
                }
                Some(existing) if existing != oid => {
                    if !self.is_ancestor_bare(&bare, &existing, &oid)? {
                        diverged.push(name);
                    }
                }
                Some(_) => {}
            }
        }
        Ok(diverged)
    }

    fn is_ancestor_bare(&self, bare: &Path, ancestor: &str, descendant: &str) -> Result<bool> {
        validate_oid(ancestor)?;
        validate_oid(descendant)?;
        let output = self.run(
            &[
                format!("--git-dir={}", bare.display()),
                "merge-base".to_string(),
                "--is-ancestor".to_string(),
                ancestor.to_string(),
                descendant.to_string(),
            ],
            None,
        )?;
        match output.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(self.command_error(&["merge-base".to_string()], &output)),
        }
    }

    fn list_refs(&self, repo_id: &RepoId, prefix: &str) -> Result<Vec<(String, String)>> {
        let bare = self.bare_path(repo_id);
        let output = self.run_ok(
            &[
                format!("--git-dir={}", bare.display()),
                "for-each-ref".to_string(),
                "--format=%(refname)\t%(objectname)".to_string(),
                prefix.to_string(),
            ],
            None,
        )?;
        let mut refs = Vec::new();
        for line in output.lines() {
            let Some((name, oid)) = line.split_once('\t') else {
                continue;
            };
            let short = name.strip_prefix(prefix).unwrap_or(name);
            refs.push((short.to_string(), oid.trim().to_string()));
        }
        refs.sort();
        Ok(refs)
    }

    fn rev_parse(&self, bare: &Path, spec: &str) -> Result<Option<String>> {
        let output = self.run(
            &[
                format!("--git-dir={}", bare.display()),
                "rev-parse".to_string(),
                "--verify".to_string(),
                "--quiet".to_string(),
                spec.to_string(),
            ],
            None,
        )?;
        if !output.status.success() {
            return Ok(None);
        }
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok((!text.is_empty()).then_some(text))
    }

    fn now(&self) -> String {
        self.host.clock.wall_ms().to_string()
    }

    /// Paths added, modified, deleted, or type-changed between two commits.
    ///
    /// Runs against the xqua bare store with `--no-renames`, so a rename is
    /// `D old` plus `A new` and copy detection cannot invent a second path.
    /// Compute the git merge-base commit of two commits inside `meta`.
    pub fn merge_base(&self, meta: &RepoMeta, a: &str, b: &str) -> Result<String> {
        validate_oid(a)?;
        validate_oid(b)?;
        if a == b {
            return Ok(a.to_string());
        }
        let id = Self::id_of(meta)?;
        let bare = self.bare_path(&id);
        let args = [
            format!("--git-dir={}", bare.display()),
            "merge-base".to_string(),
            a.to_string(),
            b.to_string(),
        ];
        let output = self.run(&args, None)?;
        if !output.status.success() {
            return Err(Error::operational(
                "git.merge_base",
                format!(
                    "git merge-base failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ));
        }
        let oid = String::from_utf8_lossy(&output.stdout).trim().to_string();
        validate_oid(&oid)?;
        Ok(oid)
    }

    pub fn diff_paths(
        &self,
        meta: &RepoMeta,
        base_commit: &str,
        head_commit: &str,
    ) -> Result<Vec<String>> {
        validate_oid(base_commit)?;
        validate_oid(head_commit)?;
        if base_commit == head_commit {
            return Ok(Vec::new());
        }
        let id = Self::id_of(meta)?;
        let bare = self.bare_path(&id);
        let args = [
            format!("--git-dir={}", bare.display()),
            "diff".to_string(),
            "--name-status".to_string(),
            "-z".to_string(),
            "--no-ext-diff".to_string(),
            "--no-textconv".to_string(),
            "--no-renames".to_string(),
            base_commit.to_string(),
            head_commit.to_string(),
        ];
        let output = self.run(&args, None)?;
        if !output.status.success() {
            return Err(self.command_error(&args, &output));
        }
        parse_diff_name_status(&output.stdout)
    }

    fn run_ok(&self, args: &[String], cwd: Option<&Path>) -> Result<String> {
        let output = self.run(args, cwd)?;
        if !output.status.success() {
            return Err(self.command_error(args, &output));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// Run `git` in `cwd` through [`Self::command`].
    ///
    /// Local fixture setup uses this so no other crate constructs
    /// `Command::new("git")`.
    pub fn run_in(&self, cwd: &Path, args: &[&str]) -> Result<Output> {
        let owned: Vec<String> = args.iter().copied().map(str::to_string).collect();
        self.run(&owned, Some(cwd))
    }

    /// The only place a git process is built.
    ///
    /// A repository's config and attributes are untrusted input: project code
    /// can write them, and git would run the programs they name outside any
    /// sandbox. Every call turns off the file monitor, hooks, signing,
    /// submodule recursion, and lazy fetches, and only `fetch` may use a
    /// transport. Settings whose key contains a repository-chosen name are
    /// looked up and overridden by [`Self::driver_overrides`].
    ///
    /// `ceiling: a process that rewrites the config between that lookup and the
    /// command wins the race, revisit: when git can ignore repository config`.
    fn command(&self, args: &[String], cwd: Option<&Path>) -> Result<Command> {
        let mut command = self.base_command(git_subcommand(args) == Some("fetch"))?;
        for setting in self.driver_overrides(args, cwd)? {
            command.arg("-c").arg(setting);
        }
        command.args(args);
        if let Some(cwd) = cwd {
            command.current_dir(cwd);
        }
        Ok(command)
    }

    /// The fixed part of [`Self::command`]. Command-line `-c` settings win over
    /// every config file, including worktree and included ones.
    fn base_command(&self, transport: bool) -> Result<Command> {
        // Hooks point at a path that must not exist.
        let no_hooks = self.git_root().join(".no-hooks");
        match self.host.fs.metadata(&no_hooks) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => {
                return Err(Error::invariant(
                    "repo.hooks_path_exists",
                    format!(
                        "{} must not exist: it disables git hooks",
                        no_hooks.display()
                    ),
                ));
            }
        }
        let mut command = Command::new("git");
        command.arg("--no-pager");
        for setting in [
            "protocol.ext.allow=never",
            "uploadpack.packObjectsHook=",
            "core.fsmonitor=false",
            "commit.gpgSign=false",
            "log.showSignature=false",
            "submodule.recurse=false",
        ] {
            command.arg("-c").arg(setting);
        }
        command
            .arg("-c")
            .arg(format!("core.hooksPath={}", safe_path_arg(&no_hooks)?))
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_GLOBAL", null_config())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            // `none` names no transport. Git versions without
            // GIT_NO_LAZY_FETCH then still cannot reach a promisor remote.
            .env(
                "GIT_ALLOW_PROTOCOL",
                if transport {
                    "https:ssh:git:file"
                } else {
                    "none"
                },
            )
            .env("LC_ALL", "C");
        Ok(command)
    }

    /// `-c` settings that disable every program the visible config attaches to
    /// a name of its own choosing: content filters, merge drivers, and
    /// config-defined hooks. Listing config runs nothing.
    fn driver_overrides(&self, args: &[String], cwd: Option<&Path>) -> Result<BTreeSet<String>> {
        let subcommand = git_subcommand(args);
        if subcommand.is_none_or(|name| NO_DRIVER_COMMANDS.contains(&name)) {
            return Ok(BTreeSet::new());
        }
        let mut command = self.base_command(false)?;
        command.args(&args[..subcommand_index(args)]);
        command.args(["config", "--list", "--name-only", "-z"]);
        if let Some(cwd) = cwd {
            command.current_dir(cwd);
        }
        let output = command.output().map_err(git_missing)?;
        if !output.status.success() {
            return Err(self.command_error(args, &output));
        }
        let read_only = matches!(subcommand, Some("status" | "diff"));
        config_overrides(&output.stdout, read_only)
    }

    fn run(&self, args: &[String], cwd: Option<&Path>) -> Result<Output> {
        self.run_env(args, cwd, &[])
    }

    fn run_env(&self, args: &[String], cwd: Option<&Path>, env: &[(&str, &str)]) -> Result<Output> {
        self.command(args, cwd)?
            .envs(env.iter().copied())
            .output()
            .map_err(git_missing)
    }

    fn command_error(&self, args: &[String], output: &Output) -> Error {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Error::operational(
            "repo.git_failed",
            format!("git {} failed: {stderr}", args.join(" ")),
        )
    }
}

/// Subcommands that never convert file content, merge, or run a worktree hook,
/// so the config lookup is skipped. Anything not listed pays for it.
const NO_DRIVER_COMMANDS: &[&str] = &[
    "branch",
    "cat-file",
    "check-ignore",
    "config",
    "fetch",
    "for-each-ref",
    "init",
    "log",
    "ls-files",
    "ls-tree",
    "merge-base",
    "rev-list",
    "rev-parse",
    "update-ref",
];

/// Index of the subcommand after git's own leading options.
fn subcommand_index(args: &[String]) -> usize {
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        match arg.as_str() {
            "-C" | "-c" => index += 2,
            other if other.starts_with('-') => index += 1,
            _ => break,
        }
    }
    index.min(args.len())
}

fn git_subcommand(args: &[String]) -> Option<&str> {
    args.get(subcommand_index(args)).map(String::as_str)
}

fn git_missing(error: io::Error) -> Error {
    Error::operational("repo.git_missing", format!("could not run git: {error}"))
}

/// Map the NUL-separated key list of `git config --list --name-only -z` to the
/// `-c` settings that disable every program those keys name.
fn config_overrides(keys: &[u8], read_only: bool) -> Result<BTreeSet<String>> {
    let refuse = |key: &str, why: &str| {
        Error::operational(
            "repo.config_unsafe",
            format!("git config key {key:?} {why}; remove it from the repository's git config"),
        )
    };
    let mut out = BTreeSet::new();
    for raw in keys.split(|byte| *byte == 0).filter(|raw| !raw.is_empty()) {
        let lossy = String::from_utf8_lossy(raw);
        let Some((section, rest)) = lossy.split_once('.') else {
            continue;
        };
        // A conditional include can bring in new drivers once the command
        // switches branch, after the keys were listed.
        if section == "includeif" && !read_only {
            return Err(refuse(&lossy, "is a conditional include"));
        }
        let Some((name, variable)) = rest.rsplit_once('.') else {
            continue;
        };
        let settings: &[&str] = match (section, variable) {
            ("filter", _) => &["clean=", "smudge=", "process=", "required=false"],
            // An empty driver would report a clean merge; `false` is a conflict.
            ("merge", "driver") => &["driver=false"],
            ("hook", _) => &["enabled=false"],
            _ => continue,
        };
        // `git -c` splits at the first `=`, so such a name cannot be overridden.
        if name.contains('=') || std::str::from_utf8(raw).is_err() {
            return Err(refuse(&lossy, "names a program and cannot be disabled"));
        }
        for setting in settings {
            out.insert(format!("{section}.{name}.{setting}"));
        }
    }
    Ok(out)
}

enum BatchReadError {
    /// EOF before reading `expected` complete records (for example child exited non-zero).
    EarlyEof(&'static str),
    /// Non-EOF stdout read failure.
    Io(io::Error),
    /// Deterministic protocol or entry-kind violation; wins over downstream SIGPIPE status.
    Protocol(Error),
}

fn read_batch_blobs(
    stdout: ChildStdout,
    expected: usize,
) -> std::result::Result<Vec<Vec<u8>>, BatchReadError> {
    let mut reader = BufReader::new(stdout);
    let mut header_buf = Vec::new();
    let mut out = Vec::with_capacity(expected);
    for _ in 0..expected {
        header_buf.clear();
        let n = reader
            .read_until(b'\n', &mut header_buf)
            .map_err(BatchReadError::Io)?;
        if n == 0 || !header_buf.ends_with(b"\n") {
            return Err(BatchReadError::EarlyEof("git cat-file output ended early"));
        }
        header_buf.pop();
        let header = std::str::from_utf8(&header_buf).map_err(|_| {
            BatchReadError::Protocol(Error::invariant(
                "repo.git_failed",
                "git cat-file emitted a non-UTF-8 header",
            ))
        })?;
        if let Some(oid) = header.strip_suffix(" missing") {
            return Err(BatchReadError::Protocol(Error::operational(
                "repo.object_missing",
                format!(
                    "git object {oid} is not in this clone, and xqua does not fetch from a remote named by repository config; for a partial clone run `git fetch --refetch --no-filter` and retry"
                ),
            )));
        }
        let mut fields = header.split(' ');
        let (Some(_oid), Some(kind), Some(size)) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(BatchReadError::Protocol(Error::invariant(
                "repo.git_failed",
                "git cat-file emitted a malformed header",
            )));
        };
        if kind != "blob" {
            return Err(BatchReadError::Protocol(Error::usage(
                "repo.unsupported_entry",
                format!("HEAD entry is a {kind}, not a blob"),
            )));
        }
        let size: usize = size.parse().map_err(|_| {
            BatchReadError::Protocol(Error::invariant(
                "repo.git_failed",
                "git cat-file emitted a bad size",
            ))
        })?;
        let mut blob = vec![0u8; size];
        if let Err(err) = reader.read_exact(&mut blob) {
            return Err(if err.kind() == io::ErrorKind::UnexpectedEof {
                BatchReadError::EarlyEof("git cat-file output ended inside a blob")
            } else {
                BatchReadError::Io(err)
            });
        }
        let mut lf = [0u8; 1];
        if let Err(err) = reader.read_exact(&mut lf) {
            return Err(if err.kind() == io::ErrorKind::UnexpectedEof {
                BatchReadError::EarlyEof("git cat-file output ended early")
            } else {
                BatchReadError::Io(err)
            });
        }
        if lf[0] != b'\n' {
            return Err(BatchReadError::Protocol(Error::invariant(
                "repo.git_failed",
                "git cat-file emitted a malformed blob terminator",
            )));
        }
        out.push(blob);
    }
    Ok(out)
}

/// Parse `git ls-files -z -t --cached --others --deleted --exclude-standard`.
/// Returns `(present_paths, skip_worktree_paths)` with unstaged deletions (`R`)
/// excluded and duplicate index stages deduplicated.
fn parse_ls_files_tagged(output: &str) -> (BTreeSet<&str>, BTreeSet<&str>) {
    let mut paths = BTreeSet::new();
    let mut deleted = BTreeSet::new();
    let mut skip_worktree = BTreeSet::new();
    for entry in output.split('\0').filter(|entry| !entry.is_empty()) {
        let Some((tag, path)) = entry.split_once(' ') else {
            continue;
        };
        if path.is_empty() {
            continue;
        }
        match tag {
            "R" => {
                deleted.insert(path);
            }
            "S" => {
                skip_worktree.insert(path);
            }
            _ => {
                paths.insert(path);
            }
        }
    }
    paths.retain(|path| !deleted.contains(path));
    skip_worktree.retain(|path| !deleted.contains(path));
    (paths, skip_worktree)
}

/// Parse `git diff --name-status -z` bytes. Non-UTF-8 paths fail closed.
pub(crate) fn parse_diff_name_status(stdout: &[u8]) -> Result<Vec<String>> {
    if stdout.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts: Vec<&[u8]> = stdout.split(|byte| *byte == 0).collect();
    if parts.last().is_some_and(|part| part.is_empty()) {
        parts.pop();
    }
    let mut paths = BTreeSet::new();
    let mut index = 0;
    while index < parts.len() {
        let status = std::str::from_utf8(parts[index]).map_err(|_| {
            Error::invariant(
                "session.diff_non_utf8",
                "git diff status token is not UTF-8",
            )
        })?;
        let kind = status.as_bytes().first().copied().unwrap_or(0);
        let scored = status.len() > 1
            && status.as_bytes()[1..]
                .iter()
                .all(|byte| byte.is_ascii_digit());
        let one = matches!(kind, b'A' | b'M' | b'D' | b'T' | b'U' | b'X') && status.len() == 1;
        let two = matches!(kind, b'R' | b'C') && scored;
        if !one && !two {
            return Err(Error::invariant(
                "session.diff_parse",
                format!("unexpected git diff status {status:?}"),
            ));
        }
        let needed = if two { 2 } else { 1 };
        if index + needed >= parts.len() {
            return Err(Error::invariant(
                "session.diff_parse",
                "git diff name-status record was truncated",
            ));
        }
        for offset in 1..=needed {
            paths.insert(diff_path(parts[index + offset])?);
        }
        index += 1 + needed;
    }
    Ok(paths.into_iter().collect())
}

fn diff_path(bytes: &[u8]) -> Result<String> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_| Error::invariant("session.diff_non_utf8", "git diff path is not UTF-8"))
}

/// Parse `git diff --name-status -z --no-renames` into typed status entries.
pub(crate) fn parse_worktree_diff_name_status(stdout: &[u8]) -> Result<Vec<DiffEntry>> {
    if stdout.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts: Vec<&[u8]> = stdout.split(|byte| *byte == 0).collect();
    if parts.last().is_some_and(|part| part.is_empty()) {
        parts.pop();
    }
    let mut out = Vec::new();
    let mut index = 0;
    while index < parts.len() {
        let status = std::str::from_utf8(parts[index]).map_err(|_| {
            Error::invariant("repo.git_failed", "git diff status token is not UTF-8")
        })?;
        let kind = status.as_bytes().first().copied().unwrap_or(0);
        let scored = status.len() > 1
            && status.as_bytes()[1..]
                .iter()
                .all(|byte| byte.is_ascii_digit());
        let one = matches!(kind, b'A' | b'M' | b'D' | b'T' | b'U' | b'X') && status.len() == 1;
        let two = matches!(kind, b'R' | b'C') && scored;
        if !one && !two {
            return Err(Error::invariant(
                "repo.git_failed",
                format!("unexpected git diff status {status:?}"),
            ));
        }
        let needed = if two { 2 } else { 1 };
        if index + needed >= parts.len() {
            return Err(Error::invariant(
                "repo.git_failed",
                "git diff name-status record was truncated",
            ));
        }
        if two {
            let old = diff_path(parts[index + 1])?;
            let new = diff_path(parts[index + 2])?;
            if kind == b'R' {
                out.push(DiffEntry {
                    path: old,
                    status: DiffStatus::Deleted,
                });
            }
            out.push(DiffEntry {
                path: new,
                status: DiffStatus::Added,
            });
        } else {
            let path = diff_path(parts[index + 1])?;
            let mapped = match kind {
                b'A' => DiffStatus::Added,
                b'D' => DiffStatus::Deleted,
                b'T' => DiffStatus::TypeChanged,
                _ => DiffStatus::Modified,
            };
            out.push(DiffEntry {
                path,
                status: mapped,
            });
        }
        index += 1 + needed;
    }
    Ok(out)
}

impl GitStore for Git<'_> {
    fn add_source(&self, meta: &mut RepoMeta, path_or_url: &str, fetch_origin: bool) -> Result<()> {
        self.add_source_report(meta, path_or_url, fetch_origin)
            .map(|_| ())
    }

    fn list_branches(&self, repo: &RepoMeta) -> Result<Vec<(String, String)>> {
        self.branch_tips(repo)
    }

    fn resolve(&self, repo: &RepoMeta, pin: &str) -> Result<String> {
        let pin = GitRef::parse(pin.to_string())?;
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        if let Some(source_id) = &repo.primary_source {
            let spec = format!("refs/xqua/sources/{source_id}/heads/{pin}^{{commit}}");
            validate_ref_full(&format!("refs/xqua/sources/{source_id}/heads/{pin}"))?;
            if let Some(oid) = self.rev_parse(&bare, &spec)? {
                return Ok(oid);
            }
        }
        if let Some(oid) = self.rev_parse(&bare, &format!("refs/heads/{pin}^{{commit}}"))? {
            return Ok(oid);
        }
        Err(Error::operational(
            "repo.pin_unresolved",
            format!("pin {pin} is not in repository {}", repo.repo_id),
        ))
    }

    fn worktree_add(&self, repo: &RepoMeta, path: &Path, branch: &str, base: &str) -> Result<()> {
        let branch = GitRef::parse(branch.to_string())?;
        validate_oid(base)?;
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        let path_arg = safe_path_arg(path)?;
        if let Some(parent) = path.parent() {
            self.host
                .fs
                .create_dir_all(parent)
                .map_err(|e| Error::from_io("repo.worktree_dir", e))?;
        }
        let exists = self
            .rev_parse(&bare, &format!("refs/heads/{branch}"))?
            .is_some();
        let mut args = vec![
            format!("--git-dir={}", bare.display()),
            "worktree".to_string(),
            "add".to_string(),
            path_arg,
        ];
        if exists {
            args.push(branch.to_string());
        } else {
            args.push("-b".to_string());
            args.push(branch.to_string());
            args.push(base.to_string());
        }
        self.run_ok(&args, None)?;
        Ok(())
    }

    fn worktree_remove(&self, repo: &RepoMeta, path: &Path, force: bool) -> Result<()> {
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        let mut args = vec![
            format!("--git-dir={}", bare.display()),
            "worktree".to_string(),
            "remove".to_string(),
        ];
        if force {
            args.push("--force".to_string());
        }
        args.push(safe_path_arg(path)?);
        self.run_ok(&args, None)?;
        Ok(())
    }

    fn is_ancestor(&self, repo: &RepoMeta, ancestor: &str, descendant: &str) -> Result<bool> {
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        self.is_ancestor_bare(&bare, ancestor, descendant)
    }

    fn update_ref(&self, repo: &RepoMeta, name: &str, new: &str, old: &str) -> Result<()> {
        validate_ref_full(name)?;
        validate_oid_or_zero(new)?;
        validate_oid_or_zero(old)?;
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        self.run_ok(
            &[
                format!("--git-dir={}", bare.display()),
                "update-ref".to_string(),
                name.to_string(),
                new.to_string(),
                old.to_string(),
            ],
            None,
        )?;
        Ok(())
    }

    fn prune(&self, repo: &RepoMeta) -> Result<()> {
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
        self.run_ok(
            &[
                format!("--git-dir={}", bare.display()),
                "worktree".to_string(),
                "prune".to_string(),
            ],
            None,
        )?;
        Ok(())
    }
}

fn validate_pin_ref(ref_name: &str) -> Result<()> {
    if !(ref_name.starts_with("refs/xqua/snapshots/") || ref_name.starts_with("refs/xqua/forks/")) {
        return Err(Error::usage(
            "git.bad_ref",
            format!("ref {ref_name:?} must start with refs/xqua/snapshots/ or refs/xqua/forks/"),
        ));
    }
    validate_ref_full(ref_name)
}

fn validate_pin_prefix(prefix: &str) -> Result<()> {
    if !(prefix.starts_with("refs/xqua/snapshots/") || prefix.starts_with("refs/xqua/forks/")) {
        return Err(Error::usage(
            "git.bad_ref",
            format!(
                "ref prefix {prefix:?} must start with refs/xqua/snapshots/ or refs/xqua/forks/"
            ),
        ));
    }
    if prefix.contains("//") {
        return Err(Error::usage(
            "git.bad_ref",
            format!("{prefix:?} is not a valid git reference: it has an empty component"),
        ));
    }
    validate_ref_full(prefix.trim_end_matches('/'))
}

fn validate_tree_path(path: &str) -> Result<()> {
    let bad = path.is_empty()
        || path.starts_with('-')
        || path.contains('\0')
        || path.contains("..")
        || path.starts_with('/')
        || path.ends_with('/');
    if bad {
        return Err(Error::usage(
            "git.bad_path",
            "a tree path is relative, non-empty, and contains no '..'",
        ));
    }
    Ok(())
}

fn parse_git_version(text: &str) -> Option<(u32, u32)> {
    let version = text
        .strip_prefix("git version ")
        .or_else(|| text.strip_prefix("git version"))?
        .trim();
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

fn validate_identity_value(value: &str) -> Result<String> {
    if value
        .chars()
        .any(|c| (c as u32) < 0x20 || (c as u32) == 0x7f)
    {
        return Err(Error::usage(
            "git.bad_arg",
            "git identity must not contain control characters",
        ));
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(Error::usage(
            "git.bad_arg",
            "git identity must not be empty",
        ));
    }
    if trimmed.len() > 256 {
        return Err(Error::usage(
            "git.bad_arg",
            "git identity must not exceed 256 bytes",
        ));
    }
    Ok(trimmed.to_string())
}

fn reconstruct_https_origin(origin_key: &str) -> Result<String> {
    let rest = origin_key.strip_prefix("remote/").ok_or_else(|| {
        Error::operational(
            "repo.invalid_source",
            format!("cannot reconstruct fetch URL from origin key {origin_key}"),
        )
    })?;
    let (host_part, path) = rest.split_once('/').ok_or_else(|| {
        Error::operational(
            "repo.invalid_source",
            format!("origin key {origin_key} is missing a repository path"),
        )
    })?;
    if host_part.is_empty() || path.is_empty() {
        return Err(Error::operational(
            "repo.invalid_source",
            format!("origin key {origin_key} has an empty host or path"),
        ));
    }
    let host_port = match host_part.rsplit_once('#') {
        Some((host, port)) if !host.is_empty() && !port.is_empty() => format!("{host}:{port}"),
        _ => host_part.to_string(),
    };
    let url = format!("https://{host_port}/{path}");
    validate_fetch_target(&url)?;
    Ok(url)
}

fn null_config() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

fn path_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn normalize_absolute(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(std::path::MAIN_SEPARATOR.to_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => out.push(name),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(std::path::MAIN_SEPARATOR.to_string());
    }
    out
}

fn canonicalize_lenient(fs: &dyn Fs, path: &Path) -> PathBuf {
    let mut existing = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while fs.metadata(&existing).is_err() {
        match existing.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                if !existing.pop() {
                    break;
                }
            }
            None => break,
        }
    }
    let mut out = existing;
    for name in tail.iter().rev() {
        out.push(name);
    }
    out
}

#[cfg(test)]
mod diff_paths_tests {
    use std::{fs, path::Path, process::Command};

    use xqua_home::{Home, MapEnv};
    use xqua_os::Host;

    use super::{config_overrides, parse_diff_name_status};
    use crate::{Git, GitStore, RepoId, RepoMeta};

    fn git(args: &[&str], cwd: Option<&Path>) -> String {
        let mut command = Command::new("git");
        command
            .args(args)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .env("LC_ALL", "C");
        if let Some(cwd) = cwd {
            command.current_dir(cwd);
        }
        let output = command.output().expect("run git");
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    #[test]
    fn config_overrides_cover_every_named_program() {
        let keys = b"core.bare\0filter.lfs.clean\0filter.lfs.process\0merge.m.a.driver\0merge.m.name\0hook.h.command\0includeif.onbranch:x.path\0";
        let got: Vec<String> = config_overrides(keys, true)
            .expect("overrides")
            .into_iter()
            .collect();
        assert_eq!(
            got,
            [
                "filter.lfs.clean=",
                "filter.lfs.process=",
                "filter.lfs.required=false",
                "filter.lfs.smudge=",
                "hook.h.enabled=false",
                "merge.m.a.driver=false",
            ]
        );
        for (bad, read_only) in [
            (&keys[..], false),
            (b"filter.a=b.clean\0", true),
            (b"hook.\xff.command\0", true),
        ] {
            let error = config_overrides(bad, read_only).expect_err("refused");
            assert_eq!(error.code, "repo.config_unsafe");
        }
    }

    #[test]
    fn diff_name_status_fails_closed_on_non_utf8() {
        let error = parse_diff_name_status(b"M\0\xff\xfe\0").expect_err("non-utf8 path");
        assert_eq!(error.code, "session.diff_non_utf8");
        let truncated = parse_diff_name_status(b"R100\0only-old\0").expect_err("truncated");
        assert_eq!(truncated.code, "session.diff_parse");
        let both = parse_diff_name_status(b"C100\0old\0new\0").expect("copy status");
        assert_eq!(both, vec!["new".to_string(), "old".to_string()]);
    }

    #[test]
    fn diff_paths_lists_add_modify_delete_rename_without_copy_detection() {
        let dir = xqua_test_support::scratch("diff-paths");
        let home_dir = dir.join("home");
        fs::create_dir_all(&home_dir).expect("home dir");
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let host = Host::real();
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let git_store = Git::new(&home, &host);

        let repo = dir.join("repo");
        fs::create_dir_all(&repo).expect("repo");
        git(&["init", "-b", "main"], Some(&repo));
        fs::write(repo.join("README.md"), "v1\n").expect("readme");
        fs::write(repo.join("keep.txt"), "keep\n").expect("keep");
        fs::write(repo.join("a file.txt"), "spaces\n").expect("spaces");
        fs::write(repo.join("unicodé.txt"), "unicode\n").expect("unicode");
        git(&["add", "."], Some(&repo));
        git(&["commit", "-m", "init"], Some(&repo));
        let base = git(&["rev-parse", "HEAD"], Some(&repo));

        let mut meta = RepoMeta::draft();
        git_store
            .add_source(&mut meta, repo.to_str().expect("utf8"), false)
            .expect("add source");
        let work = dir.join("work");
        git_store
            .worktree_add(&meta, &work, "session/scope/t", &base)
            .expect("worktree");

        fs::write(work.join("README.md"), "v2\n").expect("modify");
        fs::remove_file(work.join("keep.txt")).expect("delete");
        fs::write(work.join("new file.txt"), "added\n").expect("add");
        git(&["mv", "a file.txt", "renamed file.txt"], Some(&work));
        fs::copy(work.join("unicodé.txt"), work.join("copie.txt")).expect("copy");
        git(&["add", "-A"], Some(&work));
        git(&["commit", "-m", "change"], Some(&work));
        let head = git(&["rev-parse", "HEAD"], Some(&work));

        let same = git_store
            .diff_paths(&meta, &base, &base)
            .expect("empty diff");
        assert!(same.is_empty());

        let paths = git_store.diff_paths(&meta, &base, &head).expect("diff");
        assert_eq!(
            paths,
            vec![
                "README.md".to_string(),
                "a file.txt".to_string(),
                "copie.txt".to_string(),
                "keep.txt".to_string(),
                "new file.txt".to_string(),
                "renamed file.txt".to_string(),
            ]
        );
        assert!(
            !paths.iter().any(|path| path == "unicodé.txt"),
            "copy detection must not report the unchanged source"
        );
        let _ = RepoId::parse(meta.repo_id).expect("repo id");
    }

    #[test]
    fn reconstruct_https_origin_handles_default_and_custom_ports() {
        assert_eq!(
            super::reconstruct_https_origin("remote/github.com/intacht/xqua")
                .expect("default port"),
            "https://github.com/intacht/xqua"
        );
        assert_eq!(
            super::reconstruct_https_origin("remote/git.example.com#8443/org/repo")
                .expect("custom port"),
            "https://git.example.com:8443/org/repo"
        );
        assert!(super::reconstruct_https_origin("not-remote/foo/bar").is_err());
    }

    #[test]
    fn validate_identity_rejects_control_empty_and_oversized() {
        assert_eq!(
            super::validate_identity_value("  Alice Dev  ").expect("trimmed"),
            "Alice Dev"
        );
        assert_eq!(
            super::validate_identity_value("Bad\nName")
                .expect_err("newline")
                .code,
            "git.bad_arg"
        );
        assert_eq!(
            super::validate_identity_value("   ")
                .expect_err("empty")
                .code,
            "git.bad_arg"
        );
        let long = "a".repeat(257);
        assert_eq!(
            super::validate_identity_value(&long)
                .expect_err("too long")
                .code,
            "git.bad_arg"
        );
    }

    #[test]
    fn intel_git_helpers_cover_toplevel_rev_parse_ls_tree_and_worktree_diff() {
        let dir = xqua_test_support::scratch("intel-git-helpers");
        let home_dir = dir.join("home");
        fs::create_dir_all(&home_dir).expect("home");
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let host = Host::real();
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let git_store = Git::new(&home, &host);

        // Non-git directory returns None for toplevel and rev_parse_commit.
        let non_git = dir.join("not-a-repo");
        fs::create_dir_all(&non_git).expect("non_git");
        assert_eq!(git_store.toplevel(&non_git).expect("toplevel"), None);
        assert_eq!(
            git_store.rev_parse_commit(&non_git, "HEAD").expect("rev"),
            None
        );

        // Unborn repo has toplevel but HEAD resolves to None.
        let repo = dir.join("repo");
        fs::create_dir_all(&repo).expect("repo");
        git(&["init", "-b", "main"], Some(&repo));
        assert!(git_store.toplevel(&repo).expect("toplevel").is_some());
        assert_eq!(
            git_store.rev_parse_commit(&repo, "HEAD").expect("unborn"),
            None
        );

        // First commit.
        fs::write(repo.join(".gitignore"), "ignored.txt\n").expect("gitignore");
        fs::write(repo.join("keep.rs"), "pub fn a() {}\n").expect("keep");
        fs::write(repo.join("mod_me.rs"), "pub fn b() {}\n").expect("mod");
        fs::write(repo.join("del_me.rs"), "pub fn c() {}\n").expect("del");
        fs::write(repo.join("mv_old.rs"), "pub fn d() {}\n").expect("mv");
        git(&["add", "-A"], Some(&repo));
        git(&["commit", "-m", "c1"], Some(&repo));
        let (c1, t1) = git_store
            .rev_parse_commit(&repo, "HEAD")
            .expect("rev c1")
            .expect("some c1");
        assert_eq!(c1.len(), 40);
        assert_eq!(t1.len(), 40);

        // Bad ref fails cleanly to None; option injection fails with git.bad_arg.
        assert_eq!(
            git_store
                .rev_parse_commit(&repo, "nonexistent_ref")
                .expect("missing"),
            None
        );
        assert_eq!(
            git_store
                .rev_parse_commit(&repo, "--all")
                .expect_err("option")
                .code,
            "git.bad_arg"
        );

        let tree_files = git_store.ls_tree(&repo, &c1).expect("ls_tree");
        assert!(tree_files.iter().any(|f| f.path == "keep.rs"));

        // Dirty edits: modify, delete, git mv (rename split into D+A), staged add, untracked, ignored.
        fs::write(repo.join("mod_me.rs"), "pub fn b() -> i32 { 1 }\n").expect("edit");
        fs::remove_file(repo.join("del_me.rs")).expect("rm");
        git(&["mv", "mv_old.rs", "mv_new.rs"], Some(&repo));
        fs::write(repo.join("staged_new.rs"), "pub fn s() {}\n").expect("staged");
        git(&["add", "staged_new.rs"], Some(&repo));
        fs::write(repo.join("untracked.rs"), "pub fn u() {}\n").expect("untracked");
        fs::write(repo.join("ignored.txt"), "skip\n").expect("ignored");

        let diff = git_store
            .worktree_diff_status(&repo, &c1)
            .expect("worktree_diff_status");
        use super::{DiffEntry, DiffStatus};
        assert_eq!(
            diff,
            vec![
                DiffEntry {
                    path: "del_me.rs".into(),
                    status: DiffStatus::Deleted
                },
                DiffEntry {
                    path: "mod_me.rs".into(),
                    status: DiffStatus::Modified
                },
                DiffEntry {
                    path: "mv_new.rs".into(),
                    status: DiffStatus::Added
                },
                DiffEntry {
                    path: "mv_old.rs".into(),
                    status: DiffStatus::Deleted
                },
                DiffEntry {
                    path: "staged_new.rs".into(),
                    status: DiffStatus::Added
                },
                DiffEntry {
                    path: "untracked.rs".into(),
                    status: DiffStatus::Untracked
                },
            ]
        );
    }

    #[test]
    fn parse_ls_files_tagged_filters_deleted_and_deduplicates_stages() {
        let raw = "H keep.txt\0H  leading.txt\0H gone.txt\0R gone.txt\0M conflict.txt\0M conflict.txt\0M conflict_gone.txt\0R conflict_gone.txt\0S sparse.txt\0? new.txt\0";
        let (paths, skip_worktree) = super::parse_ls_files_tagged(raw);
        let paths: Vec<&str> = paths.into_iter().collect();
        let skip: Vec<&str> = skip_worktree.into_iter().collect();
        assert_eq!(
            paths,
            vec![" leading.txt", "conflict.txt", "keep.txt", "new.txt"]
        );
        assert_eq!(skip, vec!["sparse.txt"]);
    }

    #[test]
    fn list_files_excludes_unstaged_deletions_and_missing_skip_worktree() {
        let dir = xqua_test_support::scratch("list-files-deleted");
        let home_dir = dir.join("home");
        fs::create_dir_all(&home_dir).expect("home");
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let host = Host::real();
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let git_store = Git::new(&home, &host);

        let repo = dir.join("repo");
        fs::create_dir_all(repo.join("sub")).expect("repo");
        git(&["init", "-b", "main"], Some(&repo));
        fs::write(repo.join(".gitignore"), "ignored.txt\n").expect("gitignore");
        fs::write(repo.join("keep.txt"), "keep\n").expect("keep");
        fs::write(repo.join(" leading.txt"), "space\n").expect("leading");
        fs::write(repo.join("sub/doc.md"), "doc\n").expect("doc");
        fs::write(repo.join("sub/stay.md"), "stay\n").expect("stay");
        fs::write(repo.join("staged_del.txt"), "staged\n").expect("staged_del");
        fs::write(repo.join("skip_missing.txt"), "sm\n").expect("skip_missing");
        fs::write(repo.join("skip_present.txt"), "sp\n").expect("skip_present");
        git(&["add", "-A"], Some(&repo));
        git(&["commit", "-m", "init"], Some(&repo));

        // Unstaged deletion, staged deletion, skip-worktree missing/present, untracked, ignored.
        fs::remove_file(repo.join("sub/doc.md")).expect("rm doc");
        git(&["rm", "staged_del.txt"], Some(&repo));
        git(
            &["update-index", "--skip-worktree", "skip_missing.txt"],
            Some(&repo),
        );
        fs::remove_file(repo.join("skip_missing.txt")).expect("rm skip_missing");
        git(
            &["update-index", "--skip-worktree", "skip_present.txt"],
            Some(&repo),
        );
        fs::write(repo.join("untracked.txt"), "u\n").expect("untracked");
        fs::write(repo.join("ignored.txt"), "i\n").expect("ignored");

        let files = git_store.list_files(&repo).expect("list_files");
        assert_eq!(
            files,
            vec![
                " leading.txt".to_string(),
                ".gitignore".to_string(),
                "keep.txt".to_string(),
                "skip_present.txt".to_string(),
                "sub/stay.md".to_string(),
                "untracked.txt".to_string(),
            ]
        );

        let sub_files = git_store
            .list_files(&repo.join("sub"))
            .expect("list_files subdir");
        assert_eq!(sub_files, vec!["stay.md".to_string()]);
    }

    #[test]
    fn porcelain_status_refs_reset_and_clean() {
        let dir = xqua_test_support::scratch("porcelain-and-refs");
        let home_dir = dir.join("home");
        fs::create_dir_all(&home_dir).expect("home");
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let host = Host::real();
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let git_store = Git::new(&home, &host);

        let repo = dir.join("repo");
        fs::create_dir_all(&repo).expect("repo");
        git(&["init", "-b", "main"], Some(&repo));
        fs::write(repo.join(".gitignore"), "target/\n").expect("gitignore");
        fs::write(repo.join("mod.txt"), "v1\n").expect("mod");
        fs::write(repo.join("del.txt"), "del\n").expect("del");
        fs::write(repo.join("recreated.txt"), "orig\n").expect("recreated");
        fs::write(repo.join("mv_src.txt"), "move me\n").expect("mv_src");
        fs::write(repo.join("cp_src.txt"), "copy me\n").expect("cp_src");
        git(&["add", "-A"], Some(&repo));
        git(&["commit", "-m", "c1"], Some(&repo));
        let c1 = git(&["rev-parse", "HEAD"], Some(&repo));

        let mut meta = RepoMeta::draft();
        git_store
            .add_source(&mut meta, repo.to_str().expect("utf8"), false)
            .expect("add_source");

        // Snapshot & fork refs: create-only pin, list full refnames, idempotent delete, prefix delete.
        let snap_ref = "refs/xqua/snapshots/0123456789abcdef0123456789abcdef/s-1";
        let fork_ref = "refs/xqua/forks/fedcba9876543210fedcba9876543210/repo1";
        git_store.pin_ref(&meta, snap_ref, &c1).expect("pin snap");
        let dup_err = git_store
            .pin_ref(&meta, snap_ref, &c1)
            .expect_err("create-only");
        assert_eq!(dup_err.code, "repo.git_failed");
        git_store.pin_ref(&meta, fork_ref, &c1).expect("pin fork");
        let bad_prefix = git_store
            .pin_ref(&meta, "refs/heads/nope", &c1)
            .expect_err("bad prefix");
        assert_eq!(bad_prefix.code, "git.bad_ref");

        let listed = git_store
            .list_refs_with_prefix(
                &meta,
                "refs/xqua/snapshots/0123456789abcdef0123456789abcdef/",
            )
            .expect("list_refs_with_prefix");
        assert_eq!(listed, vec![(snap_ref.to_string(), c1.clone())]);
        assert_eq!(
            git_store
                .delete_refs_with_prefix(
                    &meta,
                    "refs/xqua/snapshots/0123456789abcdef0123456789abcdef/"
                )
                .expect("delete prefix"),
            1
        );
        git_store
            .delete_ref(&meta, snap_ref)
            .expect("idempotent delete");
        git_store
            .delete_ref(&meta, fork_ref)
            .expect("delete fork ref");

        // Worktree porcelain_status, reset_worktree_hard, clean_untracked_non_ignored.
        let wt = dir.join("wt");
        git_store
            .worktree_add(&meta, &wt, "session/s1/main", &c1)
            .expect("worktree_add");
        fs::create_dir_all(wt.join("target")).expect("target");
        fs::write(wt.join("target/keep.bin"), "warm").expect("warm target");

        fs::write(wt.join("mod.txt"), "v2\n").expect("modify");
        fs::remove_file(wt.join("del.txt")).expect("delete");
        git(&["rm", "recreated.txt"], Some(&wt));
        fs::write(wt.join("recreated.txt"), "new\n").expect("recreate");
        fs::write(wt.join("staged_then_del.txt"), "tmp\n").expect("ad");
        git(&["add", "staged_then_del.txt"], Some(&wt));
        fs::remove_file(wt.join("staged_then_del.txt")).expect("rm ad");
        git(&["mv", "mv_src.txt", "mv_dst.txt"], Some(&wt));
        fs::copy(wt.join("cp_src.txt"), wt.join("cp_dst.txt")).expect("copy");
        git(&["add", "cp_dst.txt"], Some(&wt));
        fs::write(wt.join("untracked.txt"), "u\n").expect("untracked");

        let nested = wt.join("nested");
        fs::create_dir_all(&nested).expect("nested");
        git(&["init", "-b", "main"], Some(&nested));
        fs::write(nested.join("inner.txt"), "inner").expect("inner");

        let status = git_store.porcelain_status(&wt).expect("porcelain_status");
        use super::{PorcelainEntry, PorcelainStatus};
        assert!(status.contains(&PorcelainEntry {
            path: "del.txt".into(),
            status: PorcelainStatus::DeletedFromHead,
            is_nested_dir: false,
        }));
        assert!(status.contains(&PorcelainEntry {
            path: "mv_src.txt".into(),
            status: PorcelainStatus::DeletedFromHead,
            is_nested_dir: false,
        }));
        assert!(status.contains(&PorcelainEntry {
            path: "mv_dst.txt".into(),
            status: PorcelainStatus::ModifiedOrUntracked,
            is_nested_dir: false,
        }));
        assert!(status.contains(&PorcelainEntry {
            path: "recreated.txt".into(),
            status: PorcelainStatus::ModifiedOrUntracked,
            is_nested_dir: false,
        }));
        assert!(status.contains(&PorcelainEntry {
            path: "nested/".into(),
            status: PorcelainStatus::ModifiedOrUntracked,
            is_nested_dir: true,
        }));
        assert!(!status.iter().any(|e| e.path == "staged_then_del.txt"));
        assert!(!status.iter().any(|e| e.path == "cp_src.txt"));

        fs::remove_dir_all(&nested).expect("remove nested");
        git_store
            .reset_worktree_hard(&wt, "session/s1/main", &c1)
            .expect("reset_worktree_hard");
        git_store
            .clean_untracked_non_ignored(&wt)
            .expect("clean_untracked_non_ignored");
        assert!(!wt.join("untracked.txt").exists());
        assert!(wt.join("target/keep.bin").exists());
        assert!(git_store.is_clean(&wt).expect("clean"));
    }

    #[test]
    fn tree_file_returns_mode_and_oid_rejects_bad_rev_and_path() {
        let dir = xqua_test_support::scratch("tree-file");
        let home_dir = dir.join("home");
        fs::create_dir_all(&home_dir).expect("home dir");
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let host = Host::real();
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let store = Git::new(&home, &host);

        let repo = dir.join("repo");
        fs::create_dir_all(&repo).expect("repo");
        git(&["init", "-b", "main"], Some(&repo));
        fs::write(repo.join("Cargo.lock"), "version = 3\n").expect("lock");
        git(&["add", "Cargo.lock"], Some(&repo));
        git(&["commit", "-m", "init"], Some(&repo));
        let rev = git(&["rev-parse", "HEAD"], Some(&repo));
        let oid = git(&["rev-parse", "HEAD:Cargo.lock"], Some(&repo));
        let found = store
            .tree_file(&repo, &rev, "Cargo.lock")
            .expect("tree file")
            .expect("entry");
        assert_eq!(found.mode, "100644");
        assert_eq!(found.oid, oid);
        assert_eq!(found.path, "Cargo.lock");
        assert!(
            store
                .tree_file(&repo, &rev, "missing.lock")
                .expect("missing")
                .is_none()
        );
        assert_eq!(
            store
                .tree_file(&repo, "HEAD", "Cargo.lock")
                .unwrap_err()
                .code,
            "git.bad_oid"
        );
        assert_eq!(
            store
                .tree_file(&repo, &rev, "../Cargo.lock")
                .unwrap_err()
                .code,
            "git.bad_path"
        );
        assert_eq!(
            store.tree_file(&repo, &rev, "-rf").unwrap_err().code,
            "git.bad_path"
        );
    }
}

#[cfg(test)]
mod rebase_tests {
    use std::{
        fs,
        path::{Path, PathBuf},
        process::Command,
    };

    use xqua_home::{Home, MapEnv};
    use xqua_os::Host;

    use super::RebaseOutcome;
    #[cfg(unix)]
    use crate::RepoId;
    use crate::{Git, GitStore, RepoMeta};

    fn git_output(args: &[&str], cwd: &Path) -> std::process::Output {
        Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .env("GIT_EDITOR", "true")
            .env("LC_ALL", "C")
            .output()
            .expect("run git")
    }

    fn git(args: &[&str], cwd: &Path) -> String {
        let output = git_output(args, cwd);
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    struct Fixture {
        dir: PathBuf,
        home: Home,
        meta: RepoMeta,
        base: String,
    }

    /// A registered repo whose `main` holds `a.txt` and `b.txt`.
    fn fixture(tag: &str, host: &Host) -> Fixture {
        let dir = xqua_test_support::scratch(tag);
        let home_dir = dir.join("home");
        fs::create_dir_all(&home_dir).expect("home");
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let home = Home::resolve(&env, host).expect("home");
        home.ensure(host).expect("ensure");
        let repo = dir.join("repo");
        fs::create_dir_all(&repo).expect("repo");
        git(&["init", "-b", "main"], &repo);
        fs::write(repo.join("a.txt"), "a1\n").expect("a");
        fs::write(repo.join("b.txt"), "b1\n").expect("b");
        git(&["add", "-A"], &repo);
        git(&["commit", "-m", "base"], &repo);
        let base = git(&["rev-parse", "HEAD"], &repo);
        let mut meta = RepoMeta::draft();
        Git::new(&home, host)
            .add_source(&mut meta, repo.to_str().expect("utf8"), false)
            .expect("add source");
        Fixture {
            dir,
            home,
            meta,
            base,
        }
    }

    /// A worktree on `branch` from `base` with one commit writing `file`.
    fn commit_on(
        store: &Git,
        f: &Fixture,
        name: &str,
        branch: &str,
        file: &str,
        body: &str,
    ) -> (PathBuf, String) {
        let wt = f.dir.join(name);
        store
            .worktree_add(&f.meta, &wt, branch, &f.base)
            .expect("worktree");
        fs::write(wt.join(file), body).expect("write");
        git(&["add", "-A"], &wt);
        git(&["commit", "-m", name], &wt);
        let head = git(&["rev-parse", "HEAD"], &wt);
        (wt, head)
    }

    #[test]
    fn rebase_onto_disjoint_rebased_conflict_aborts_head_restored() {
        let host = Host::real();
        let f = fixture("rebase-onto", &host);
        let store = Git::new(&f.home, &host);
        let (_, upstream) = commit_on(&store, &f, "up", "up", "b.txt", "b2\n");

        let (wt, from) = commit_on(&store, &f, "s1", "session/s1/main", "a.txt", "a2\n");
        assert!(!store.rebase_in_progress(&wt).expect("probe"));
        let outcome = store
            .rebase_onto(&wt, "session/s1/main", &f.base, &upstream)
            .expect("rebase");
        assert_eq!(outcome, RebaseOutcome::Rebased);
        let head = git(&["rev-parse", "HEAD"], &wt);
        assert_ne!(head, from);
        assert_eq!(git(&["rev-parse", "HEAD^"], &wt), upstream);
        assert_eq!(
            git(&["symbolic-ref", "HEAD"], &wt),
            "refs/heads/session/s1/main"
        );
        assert_eq!(fs::read_to_string(wt.join("a.txt")).expect("a"), "a2\n");
        assert_eq!(fs::read_to_string(wt.join("b.txt")).expect("b"), "b2\n");
        assert!(store.is_clean(&wt).expect("clean"));
        assert_eq!(
            store.diff_paths(&f.meta, &upstream, &head).expect("diff"),
            ["a.txt"]
        );

        // Both sides touch a.txt: the replay fails, is aborted, and HEAD is restored.
        let (_, other) = commit_on(&store, &f, "up2", "up2", "a.txt", "theirs\n");
        let (wt2, from2) = commit_on(&store, &f, "s2", "session/s2/main", "a.txt", "ours\n");
        let outcome = store
            .rebase_onto(&wt2, "session/s2/main", &f.base, &other)
            .expect("conflict is an outcome");
        assert_eq!(outcome, RebaseOutcome::Conflict);
        assert_eq!(git(&["rev-parse", "HEAD"], &wt2), from2);
        assert_eq!(
            git(&["symbolic-ref", "HEAD"], &wt2),
            "refs/heads/session/s2/main"
        );
        assert!(!store.rebase_in_progress(&wt2).expect("probe"));
        assert!(store.is_clean(&wt2).expect("clean"));
        assert_eq!(fs::read_to_string(wt2.join("a.txt")).expect("a"), "ours\n");

        // Bad arguments never reach git.
        let bad = store
            .rebase_onto(&wt2, "session/s2/main", "--exec=x", &other)
            .expect_err("bad upstream");
        assert_eq!(bad.code, "git.bad_oid");
    }

    #[cfg(unix)]
    #[test]
    fn rebase_hooks_never_run_and_committer_is_xqua_queue() {
        use std::os::unix::fs::PermissionsExt;

        let host = Host::real();
        let f = fixture("rebase-hooks", &host);
        let store = Git::new(&f.home, &host);
        let marker = f.dir.join("hook-ran");
        let hook = format!("#!/bin/sh\necho \"$0\" >> '{}'\n", marker.display());
        let bare = store.bare_path(&RepoId::parse(f.meta.repo_id.clone()).expect("id"));
        let custom = f.dir.join("custom-hooks");
        for hooks in [bare.join("hooks"), custom.clone()] {
            fs::create_dir_all(&hooks).expect("hooks dir");
            for name in [
                "pre-rebase",
                "post-rewrite",
                "post-checkout",
                "post-commit",
                "pre-commit",
                "prepare-commit-msg",
                "commit-msg",
                "reference-transaction",
            ] {
                let path = hooks.join(name);
                fs::write(&path, &hook).expect("hook");
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
            }
        }
        let (_, upstream) = commit_on(&store, &f, "up", "up", "b.txt", "b2\n");
        let (wt, from) = commit_on(&store, &f, "s1", "session/s1/main", "a.txt", "a2\n");
        let _ = fs::remove_file(&marker);
        git(
            &["config", "core.hooksPath", custom.to_str().expect("utf8")],
            &wt,
        );

        // `.no-hooks` present: refused before git runs, HEAD unchanged.
        let no_hooks = store.git_root().join(".no-hooks");
        fs::create_dir_all(&no_hooks).expect("no-hooks");
        let refused = store
            .rebase_onto(&wt, "session/s1/main", &f.base, &upstream)
            .expect_err("hooks path exists");
        assert_eq!(refused.code, "repo.hooks_path_exists");
        assert_eq!(refused.exit, xqua_os::EXIT_INVARIANT);
        assert_eq!(git(&["rev-parse", "HEAD"], &wt), from);
        fs::remove_dir(&no_hooks).expect("remove no-hooks");

        let outcome = store
            .rebase_onto(&wt, "session/s1/main", &f.base, &upstream)
            .expect("rebase");
        assert_eq!(outcome, RebaseOutcome::Rebased);
        assert!(!marker.exists(), "a hook ran during the queue rebase");
        assert_eq!(
            git(&["log", "-1", "--format=%cn <%ce>|%an <%ae>"], &wt),
            "xqua-queue <queue@xqua.invalid>|Tester <tester@example.com>"
        );

        // Control: the same hooks do fire for an ordinary commit.
        git(&["commit", "--allow-empty", "-m", "control"], &wt);
        assert!(marker.exists(), "control commit must run the hooks");
    }

    #[test]
    fn rebase_in_progress_detect_and_abort() {
        let host = Host::real();
        let f = fixture("rebase-progress", &host);
        let store = Git::new(&f.home, &host);
        let (_, other) = commit_on(&store, &f, "up", "up", "a.txt", "theirs\n");
        let (wt, from) = commit_on(&store, &f, "s1", "session/s1/main", "a.txt", "ours\n");
        assert!(!store.rebase_in_progress(&wt).expect("probe"));

        let output = git_output(
            &["rebase", "--onto", &other, &f.base, "session/s1/main"],
            &wt,
        );
        assert!(
            !output.status.success(),
            "the replay must stop on a conflict"
        );
        assert!(store.rebase_in_progress(&wt).expect("probe"));

        store.rebase_abort(&wt).expect("abort");
        assert!(!store.rebase_in_progress(&wt).expect("probe"));
        assert_eq!(git(&["rev-parse", "HEAD"], &wt), from);
        assert!(store.is_clean(&wt).expect("clean"));

        // Nothing to abort is a git failure, not a silent success.
        let none = store.rebase_abort(&wt).expect_err("no rebase");
        assert_eq!(none.code, "repo.git_failed");
    }
}
