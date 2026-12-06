//! The git driver behind the `GitStore` trait.
//!
//! Every call runs the installed `git` binary with optional locks and terminal
//! prompts off, a null global config, and an explicit `--git-dir`. Reads of a
//! user's clone use upload-pack only; no ref, index, or object in that clone is
//! written.

use std::{
    io::Write,
    path::{Component, Path, PathBuf},
    process::{Command, Output, Stdio},
};

use xqua_cas::hash;
use xqua_home::Home;
use xqua_os::{Error, FileMode, Fs, Host, Result, atomic_write};

use crate::{
    ids::{
        GitRef, RepoId, safe_path_arg, validate_fetch_target, validate_oid, validate_oid_or_zero,
        validate_ref_full,
    },
    meta::{RepoKind, RepoMeta, SourceRef},
    origin::{SourceInput, parse_source},
};

/// One file in HEAD's tree, as `git ls-tree -r` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadFile {
    /// Relative path, `/` separated.
    pub path: String,
    /// Git mode: `100644`, `100755`, `120000`, or `160000`.
    pub mode: String,
    /// Blob object id.
    pub oid: String,
}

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
                    let repo_id = hash::repo_id("root", &oid);
                    let value = path_string(&path);
                    Ok(ResolvedSource {
                        repo_id,
                        kind: RepoKind::Root,
                        value: oid,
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
        let resolved = self.resolve_input(path_or_url)?;
        self.apply_identity(meta, &resolved)?;
        if resolved.provisional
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
        let id = Self::id_of(meta)?;
        let source_id = hash::source_id(id.as_str(), &resolved.source_value);
        self.ensure_bare(&id)?;
        let fetch_target = if fetch_origin {
            self.origin_remote(&resolved)?
                .unwrap_or_else(|| resolved.fetch_target.clone())
        } else {
            resolved.fetch_target.clone()
        };
        validate_fetch_target(&fetch_target)?;
        // A known source is fetched again, so adding it a second time picks up
        // branches and commits made since the first add. Existing landing
        // branches never move here; a different tip is reported as diverged.
        self.fetch_source(&id, &source_id, &fetch_target)?;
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

    /// The default input set of a worktree: every tracked, untracked, and
    /// non-ignored file, NUL separated by git. Used by `xqua run` so the only
    /// place a git process is built stays this module.
    pub fn list_files(&self, worktree: &Path) -> Result<Vec<String>> {
        let output = self.run_ok(
            &[
                "-C".to_string(),
                safe_path_arg(worktree)?,
                "ls-files".to_string(),
                "-z".to_string(),
                "--cached".to_string(),
                "--others".to_string(),
                "--exclude-standard".to_string(),
            ],
            None,
        )?;
        Ok(output
            .split('\0')
            .filter(|path| !path.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// Every file in HEAD's tree, recursive, with its git mode and blob id.
    pub fn head_files(&self, worktree: &Path) -> Result<Vec<HeadFile>> {
        let output = self.run_ok(
            &[
                "-C".to_string(),
                safe_path_arg(worktree)?,
                "ls-tree".to_string(),
                "-r".to_string(),
                "-z".to_string(),
                "HEAD".to_string(),
            ],
            None,
        )?;
        let mut files = Vec::new();
        for entry in output.split('\0').filter(|entry| !entry.is_empty()) {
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

    /// Blob contents for `oids`, read with one `git cat-file --batch`.
    pub fn blobs(&self, worktree: &Path, oids: &[String]) -> Result<Vec<Vec<u8>>> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }
        let mut command = self.base_command();
        command
            .current_dir(worktree)
            .arg("cat-file")
            .arg("--batch")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = command.spawn().map_err(|error| {
            Error::operational("repo.git_missing", format!("could not run git: {error}"))
        })?;
        if let Some(stdin) = child.stdin.as_mut() {
            for oid in oids {
                stdin
                    .write_all(oid.as_bytes())
                    .and_then(|()| stdin.write_all(b"\n"))
                    .map_err(|e| Error::from_io("repo.git_stdin", e))?;
            }
        }
        let output = child
            .wait_with_output()
            .map_err(|e| Error::from_io("repo.git_wait", e))?;
        if !output.status.success() {
            return Err(Error::operational(
                "repo.git_failed",
                format!(
                    "git cat-file failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ));
        }
        let bytes = output.stdout;
        let mut cursor = 0usize;
        let mut out = Vec::with_capacity(oids.len());
        for _ in oids {
            let line_end = bytes[cursor..]
                .iter()
                .position(|byte| *byte == b'\n')
                .map(|offset| cursor + offset)
                .ok_or_else(|| {
                    Error::invariant("repo.git_failed", "git cat-file output ended early")
                })?;
            let header = std::str::from_utf8(&bytes[cursor..line_end]).map_err(|_| {
                Error::invariant("repo.git_failed", "git cat-file emitted a non-UTF-8 header")
            })?;
            cursor = line_end + 1;
            let mut fields = header.split(' ');
            let (Some(_oid), Some(kind), Some(size)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err(Error::invariant(
                    "repo.git_failed",
                    "git cat-file emitted a malformed header",
                ));
            };
            if kind != "blob" {
                return Err(Error::usage(
                    "repo.unsupported_entry",
                    format!("HEAD entry is a {kind}, not a blob"),
                ));
            }
            let size: usize = size.parse().map_err(|_| {
                Error::invariant("repo.git_failed", "git cat-file emitted a bad size")
            })?;
            let end = cursor.checked_add(size).filter(|end| *end <= bytes.len());
            let Some(end) = end else {
                return Err(Error::invariant(
                    "repo.git_failed",
                    "git cat-file output ended inside a blob",
                ));
            };
            out.push(bytes[cursor..end].to_vec());
            cursor = end;
            if bytes.get(cursor) == Some(&b'\n') {
                cursor += 1;
            }
        }
        Ok(out)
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
            ],
            Some(worktree),
        )?;
        Ok(status.trim().is_empty())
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

    fn git_common_dir(&self, path: &Path) -> Result<PathBuf> {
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
                Some(existing) if existing != oid => diverged.push(name),
                Some(_) => {}
            }
        }
        Ok(diverged)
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

    fn run_ok(&self, args: &[String], cwd: Option<&Path>) -> Result<String> {
        let output = self.run(args, cwd)?;
        if !output.status.success() {
            return Err(self.command_error(args, &output));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// The only place a git process is built. Every call inherits the transport
    /// allowlist, the disabled external and pack-object hooks, no system or
    /// global config, and optional locks off, so no call site can forget.
    fn base_command(&self) -> Command {
        let mut command = Command::new("git");
        command
            .arg("-c")
            .arg("protocol.ext.allow=never")
            .arg("-c")
            .arg("uploadpack.packObjectsHook=");
        command
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_GLOBAL", null_config())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", "https:ssh:git:file")
            .env("LC_ALL", "C");
        command
    }

    fn run(&self, args: &[String], cwd: Option<&Path>) -> Result<Output> {
        let mut command = self.base_command();
        command.args(args);
        if let Some(cwd) = cwd {
            command.current_dir(cwd);
        }
        command.output().map_err(|error| {
            Error::operational("repo.git_missing", format!("could not run git: {error}"))
        })
    }

    fn command_error(&self, args: &[String], output: &Output) -> Error {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Error::operational(
            "repo.git_failed",
            format!("git {} failed: {stderr}", args.join(" ")),
        )
    }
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
        validate_oid(ancestor)?;
        validate_oid(descendant)?;
        let id = Self::id_of(repo)?;
        let bare = self.bare_path(&id);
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
