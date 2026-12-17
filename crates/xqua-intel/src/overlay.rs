//! In-memory `WorktreeOverlay`, `GitTreeFs`-backed commit indexing (R2),
//! `diff_base` resolution (R3), and worktree symlink/file scanning.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use xqua_git::{DiffEntry, DiffStatus, Git, HeadFile};
use xqua_home::{Config, Home};
use xqua_os::{Error, Host, Result};

use crate::{
    go_index::{
        is_go_config_path, is_go_path, parse_go_file_bytes, symlink_go_file_index,
        too_large_go_file_index,
    },
    graph,
    model::{BaseIndexPayload, FileIndex, IndexedExternalDep, normalize_fs_path, to_workspace_rel},
    parse::{parse_rust_bytes, symlink_file_index, too_large_file_index},
    parse_js::{
        is_js_ts_path, parse_js_file_bytes, symlink_js_file_index, too_large_js_file_index,
    },
    py_index::{is_py_path, parse_py_file_bytes, symlink_py_file_index, too_large_py_file_index},
    store::{self, BaseLoad},
    tree_fs::GitTreeFs,
};

/// Resolved git context for a Cargo workspace root.
pub struct WorkspaceGit {
    pub ws_root: PathBuf,
    /// Git worktree toplevel if inside a git repository.
    pub repo_root: Option<PathBuf>,
    /// Repo-relative POSIX path from `repo_root` to `ws_root` (`"."` when equal).
    pub workspace_rel: String,
    /// `(commit_oid, tree_oid)` for `HEAD` when present.
    pub head: Option<(String, String)>,
}

/// Discover Cargo/JS/Polyglot workspace root and read-only git metadata.
pub fn resolve_workspace_git(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
) -> Result<WorkspaceGit> {
    let detected = xqua_eco_js::discover_workspace(host, start_dir, None, None).map_err(|e| {
        if e.code == "eco.not_workspace" {
            Error::operational("intel.not_workspace", e.message)
        } else {
            e
        }
    })?;
    let ws_root_raw = if detected.kind == xqua_eco_js::EcosystemKind::Rust {
        xqua_eco_rust::manifest::discover_root(host, Some(start_dir))?.0
    } else {
        detected.root
    };
    let ws_root = normalize_fs_path(&host.fs.canonicalize(&ws_root_raw).unwrap_or(ws_root_raw));
    let git = Git::new(home, host);
    let repo_root = git
        .toplevel(&ws_root)?
        .map(|p| normalize_fs_path(&host.fs.canonicalize(&p).unwrap_or(p)));
    let workspace_rel = match &repo_root {
        Some(top) => to_workspace_rel(top, &ws_root).unwrap_or_else(|| ".".to_string()),
        None => ".".to_string(),
    };
    let head = if let Some(top) = &repo_root {
        git.rev_parse_commit(top, "HEAD")?
    } else {
        None
    };
    Ok(WorkspaceGit {
        ws_root,
        repo_root,
        workspace_rel,
        head,
    })
}

/// Result of building a commit's [`BaseIndexPayload`] purely from `GitTreeFs` (R2).
pub enum CommitPayloadOutcome {
    Built(Box<BaseIndexPayload>),
    FileCapExceeded,
}

/// Build a [`BaseIndexPayload`] strictly from a git commit's tree blobs via `GitTreeFs` (R2).
#[allow(clippy::too_many_arguments)]
pub fn build_commit_payload(
    git: &Git<'_>,
    host: &Host<'_>,
    repo_root: &Path,
    ws_root: &Path,
    workspace_rel: &str,
    commit_oid: &str,
    config: &Config,
    fail_on_file_cap: bool,
) -> Result<CommitPayloadOutcome> {
    let entries = git
        .ls_tree(repo_root, commit_oid)
        .map_err(|e| Error::operational("intel.git_failed", e.message))?;

    // Identify workspace source files (.rs, JS/TS, .py/.pyi, .go)
    // and manifest/config files, explicitly skipping node_modules/ and vendor/.
    let mut ws_source_entries: Vec<(&HeadFile, String)> = Vec::new();
    let mut blob_targets: Vec<(String, String)> = Vec::new();
    for entry in &entries {
        if entry.mode == "160000" || is_in_node_modules(&entry.path) || is_in_vendor(&entry.path) {
            continue;
        }
        let ws_rel = repo_path_to_workspace_rel(&entry.path, workspace_rel);
        let is_cargo_toml = entry.path == "Cargo.toml" || entry.path.ends_with("/Cargo.toml");
        let is_cfg = is_repo_or_ws_config(&entry.path, ws_rel.as_deref());
        let is_ws_src = ws_rel.as_deref().is_some_and(|p| {
            p.ends_with(".rs") || is_js_ts_path(p) || is_py_path(p) || is_go_path(p)
        });

        if is_ws_src {
            ws_source_entries.push((entry, ws_rel.expect("checked")));
        }
        if entry.mode != "120000" && (is_cargo_toml || is_cfg || is_ws_src) {
            blob_targets.push((entry.path.clone(), entry.oid.clone()));
        }
    }

    if ws_source_entries.len() > config.intel_max_files as usize {
        if fail_on_file_cap {
            return Err(Error::operational(
                "intel.workspace_too_large",
                format!(
                    "workspace has {} source files, exceeding intel.max_files ({})",
                    ws_source_entries.len(),
                    config.intel_max_files
                ),
            ));
        }
        return Ok(CommitPayloadOutcome::FileCapExceeded);
    }

    let oids: Vec<String> = blob_targets.iter().map(|(_, oid)| oid.clone()).collect();
    let raw_blobs = git
        .blobs(repo_root, &oids)
        .map_err(|e| Error::operational("intel.git_failed", e.message))?;
    if raw_blobs.len() != blob_targets.len() {
        return Err(Error::operational(
            "intel.git_failed",
            "git cat-file returned an unexpected blob count",
        ));
    }

    let mut blobs_by_repo_path: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for ((repo_path, _), bytes) in blob_targets.into_iter().zip(raw_blobs) {
        blobs_by_repo_path.insert(repo_path, bytes);
    }

    let mut files: BTreeMap<String, FileIndex> = BTreeMap::new();
    for (entry, ws_rel) in ws_source_entries {
        if entry.mode == "120000" {
            // R7: git symlink blob is never parsed as source.
            let fidx = if ws_rel.ends_with(".rs") {
                symlink_file_index(entry.oid.as_bytes())
            } else if is_py_path(&ws_rel) {
                symlink_py_file_index(&ws_rel, entry.oid.as_bytes()).file
            } else if is_go_path(&ws_rel) {
                symlink_go_file_index(&ws_rel, entry.oid.as_bytes()).file
            } else {
                symlink_js_file_index(&ws_rel, entry.oid.as_bytes())
            };
            files.insert(ws_rel, fidx);
            continue;
        }
        if let Some(bytes) = blobs_by_repo_path.get(&entry.path) {
            let parsed = if ws_rel.ends_with(".rs") {
                parse_rust_bytes(&ws_rel, bytes, config.intel_max_file_bytes)
            } else if is_py_path(&ws_rel) {
                parse_py_file_bytes(&ws_rel, bytes, config.intel_max_file_bytes).file
            } else if is_go_path(&ws_rel) {
                parse_go_file_bytes(&ws_rel, bytes, config.intel_max_file_bytes).file
            } else {
                parse_js_file_bytes(&ws_rel, bytes, config.intel_max_file_bytes)
            };
            files.insert(ws_rel, parsed);
        }
    }

    // R2: construct GitTreeFs backed solely by commit tree blobs.
    let tree_fs = GitTreeFs::from_tree(repo_root, &entries, blobs_by_repo_path);
    let tree_host = Host::new(&tree_fs, host.clock, host.fp);
    let payload = graph::build_payload_from_fs(&tree_host, ws_root, files)?;
    Ok(CommitPayloadOutcome::Built(Box::new(payload)))
}

/// Load or build a commit's cached [`BaseIndexFile`] via `store` + `GitTreeFs`.
#[allow(clippy::too_many_arguments)]
pub fn load_commit_index(
    home: &Home,
    host: &Host<'_>,
    config: &Config,
    repo_root: &Path,
    ws_root: &Path,
    workspace_rel: &str,
    commit_oid: &str,
    tree_oid: &str,
    rebuild: bool,
    fail_on_file_cap: bool,
) -> Result<Option<BaseLoad>> {
    let git = Git::new(home, host);
    let mut cap_exceeded = false;
    let res = store::load_or_build_base(
        home,
        host,
        config,
        commit_oid,
        tree_oid,
        workspace_rel,
        rebuild,
        || match build_commit_payload(
            &git,
            host,
            repo_root,
            ws_root,
            workspace_rel,
            commit_oid,
            config,
            fail_on_file_cap,
        )? {
            CommitPayloadOutcome::Built(payload) => Ok(*payload),
            CommitPayloadOutcome::FileCapExceeded => {
                cap_exceeded = true;
                Err(Error::operational(
                    "intel.file_cap_sentinel",
                    "file cap exceeded",
                ))
            }
        },
    );
    match res {
        Ok(loaded) => Ok(Some(loaded)),
        Err(err) if cap_exceeded && err.code == "intel.file_cap_sentinel" => Ok(None),
        Err(err) => Err(err),
    }
}

/// Effective workspace state combining an optional immutable base index with
/// in-memory worktree edits.
pub struct EffectiveWorkspace {
    pub payload: BaseIndexPayload,
    pub base_commit: Option<String>,
    pub base_tree: Option<String>,
    pub index_key: Option<String>,
    pub cached: bool,
    pub rebuilt_from_corrupt: bool,
    pub overlay_replaced: BTreeSet<String>,
    pub worktree_symlinks: BTreeSet<String>,
    pub file_cap_exceeded: bool,
}

/// Load the effective workspace view (`HEAD` base index + live in-memory overlay,
/// or live worktree scan when no git `HEAD` exists).
pub fn load_effective_workspace(
    home: &Home,
    host: &Host<'_>,
    config: &Config,
    ws_git: &WorkspaceGit,
    rebuild: bool,
    fail_on_file_cap: bool,
) -> Result<EffectiveWorkspace> {
    let git = Git::new(home, host);
    let (Some(repo_root), Some((head_commit, head_tree))) = (&ws_git.repo_root, &ws_git.head)
    else {
        // No git repo or unborn HEAD: scan live worktree in memory.
        let (files, symlinks, cap_exceeded) =
            scan_worktree_source_files(host, &ws_git.ws_root, config, fail_on_file_cap)?;
        if cap_exceeded {
            let empty_payload =
                graph::build_payload_from_fs(host, &ws_git.ws_root, BTreeMap::new())?;
            return Ok(EffectiveWorkspace {
                payload: empty_payload,
                base_commit: None,
                base_tree: None,
                index_key: None,
                cached: false,
                rebuilt_from_corrupt: false,
                overlay_replaced: BTreeSet::new(),
                worktree_symlinks: symlinks,
                file_cap_exceeded: true,
            });
        }
        let overlay_replaced: BTreeSet<String> = files.keys().cloned().collect();
        let payload = graph::build_payload_from_fs(host, &ws_git.ws_root, files)?;
        return Ok(EffectiveWorkspace {
            payload,
            base_commit: None,
            base_tree: None,
            index_key: None,
            cached: false,
            rebuilt_from_corrupt: false,
            overlay_replaced,
            worktree_symlinks: symlinks,
            file_cap_exceeded: false,
        });
    };

    let Some(base_load) = load_commit_index(
        home,
        host,
        config,
        repo_root,
        &ws_git.ws_root,
        &ws_git.workspace_rel,
        head_commit,
        head_tree,
        rebuild,
        fail_on_file_cap,
    )?
    else {
        let empty_payload = graph::build_payload_from_fs(host, &ws_git.ws_root, BTreeMap::new())?;
        return Ok(EffectiveWorkspace {
            payload: empty_payload,
            base_commit: Some(head_commit.clone()),
            base_tree: Some(head_tree.clone()),
            index_key: Some(store::base_index_key(head_tree, &ws_git.workspace_rel)),
            cached: false,
            rebuilt_from_corrupt: false,
            overlay_replaced: BTreeSet::new(),
            worktree_symlinks: BTreeSet::new(),
            file_cap_exceeded: true,
        });
    };

    // Compute in-memory worktree overlay relative to HEAD.
    let head_diff = git
        .worktree_diff_status(repo_root, head_commit)
        .map_err(|e| Error::operational("intel.git_failed", e.message))?;

    let mut files = base_load.file.payload.files.clone();
    let mut overlay_replaced = BTreeSet::new();
    let mut worktree_symlinks = BTreeSet::new();
    let mut need_manifest_reload = false;
    let mut need_module_rewalk = false;

    for entry in &head_diff {
        let clean_repo = entry.path.replace('\\', "/");
        if is_in_node_modules(&clean_repo) || is_in_vendor(&clean_repo) {
            continue;
        }
        if clean_repo == "Cargo.toml" || clean_repo.ends_with("/Cargo.toml") {
            need_manifest_reload = true;
            continue;
        }
        let Some(ws_rel) = repo_path_to_workspace_rel(&entry.path, &ws_git.workspace_rel) else {
            continue;
        };
        if is_js_or_workspace_manifest_path(&ws_rel)
            || is_py_config_path(&ws_rel)
            || is_go_config_path(&ws_rel)
        {
            need_manifest_reload = true;
            continue;
        }
        let abs = join_ws_path(&ws_git.ws_root, &ws_rel);
        if entry.status != DiffStatus::Deleted && is_worktree_symlink(host, &abs) {
            worktree_symlinks.insert(ws_rel.clone());
        }
        if !ws_rel.ends_with(".rs")
            && !is_js_ts_path(&ws_rel)
            && !is_py_path(&ws_rel)
            && !is_go_path(&ws_rel)
        {
            continue;
        }
        if is_py_path(&ws_rel) || is_go_path(&ws_rel) {
            need_manifest_reload = true;
        }
        match entry.status {
            DiffStatus::Deleted => {
                files.remove(&ws_rel);
                need_manifest_reload = true;
            }
            DiffStatus::Added | DiffStatus::Untracked | DiffStatus::TypeChanged => {
                let parsed = read_and_parse_worktree_source(host, &abs, &ws_rel, config);
                files.insert(ws_rel.clone(), parsed);
                overlay_replaced.insert(ws_rel);
                need_manifest_reload = true;
            }
            DiffStatus::Modified => {
                let parsed = read_and_parse_worktree_source(host, &abs, &ws_rel, config);
                files.insert(ws_rel.clone(), parsed);
                overlay_replaced.insert(ws_rel);
                need_module_rewalk = true;
            }
        }
    }

    if files.len() > config.intel_max_files as usize {
        if fail_on_file_cap {
            return Err(Error::operational(
                "intel.workspace_too_large",
                format!(
                    "workspace has {} source files, exceeding intel.max_files ({})",
                    files.len(),
                    config.intel_max_files
                ),
            ));
        }
        let empty_payload = graph::build_payload_from_fs(host, &ws_git.ws_root, BTreeMap::new())?;
        return Ok(EffectiveWorkspace {
            payload: empty_payload,
            base_commit: Some(head_commit.clone()),
            base_tree: Some(head_tree.clone()),
            index_key: Some(base_load.file.key),
            cached: base_load.cached,
            rebuilt_from_corrupt: base_load.rebuilt_from_corrupt,
            overlay_replaced,
            worktree_symlinks,
            file_cap_exceeded: true,
        });
    }

    let payload = if need_manifest_reload {
        graph::build_payload_from_fs(host, &ws_git.ws_root, files)?
    } else {
        let mut p = base_load.file.payload;
        p.files = files;
        if need_module_rewalk {
            graph::refresh_target_ownership(&mut p.packages, &p.files);
            graph::refresh_js_project_status(&mut p);
        }
        p
    };

    Ok(EffectiveWorkspace {
        payload,
        base_commit: Some(head_commit.clone()),
        base_tree: Some(head_tree.clone()),
        index_key: Some(base_load.file.key),
        cached: base_load.cached,
        rebuilt_from_corrupt: base_load.rebuilt_from_corrupt,
        overlay_replaced,
        worktree_symlinks,
        file_cap_exceeded: false,
    })
}

/// Convert repo-relative git diff entries into workspace-relative entries,
/// matching paths outside `workspace_rel` against ancestor config files and
/// reachable `external_deps` (R7), and detecting worktree symlinks.
#[allow(clippy::too_many_arguments)]
pub fn relativize_diff_entries(
    host: &Host<'_>,
    repo_root: &Path,
    ws_root: &Path,
    workspace_rel: &str,
    current_externals: &[IndexedExternalDep],
    base_externals: &[IndexedExternalDep],
    entries: &[DiffEntry],
    symlinks: &mut BTreeSet<String>,
) -> Vec<DiffEntry> {
    let mut out = Vec::new();
    for entry in entries {
        if is_in_node_modules(&entry.path) || is_in_vendor(&entry.path) {
            continue;
        }
        if let Some(ws_rel) = repo_path_to_workspace_rel(&entry.path, workspace_rel) {
            if entry.status != DiffStatus::Deleted {
                let abs = join_ws_path(ws_root, &ws_rel);
                if is_worktree_symlink(host, &abs) {
                    symlinks.insert(ws_rel.clone());
                }
            }
            out.push(DiffEntry {
                path: ws_rel,
                status: entry.status,
            });
            continue;
        }

        // R7: when `workspace_rel != "."`, match paths outside the workspace
        // against ancestor config files and reachable non-member path deps.
        let rel_from_ws = repo_path_to_ws_relative(&entry.path, workspace_rel);
        let is_ancestor_cfg = is_ancestor_config_for_workspace(&entry.path, workspace_rel);
        let matches_ext = current_externals
            .iter()
            .chain(base_externals.iter())
            .any(|ext| graph::path_inside_dir(&rel_from_ws, &ext.dir));

        if is_ancestor_cfg || matches_ext {
            if entry.status != DiffStatus::Deleted {
                let abs = join_ws_path(repo_root, &entry.path);
                if is_worktree_symlink(host, &abs) {
                    symlinks.insert(rel_from_ws.clone());
                }
            }
            out.push(DiffEntry {
                path: rel_from_ws,
                status: entry.status,
            });
        }
    }
    out
}

/// Convert a repo-relative POSIX path to a workspace-relative POSIX path.
pub fn repo_path_to_workspace_rel(repo_path: &str, workspace_rel: &str) -> Option<String> {
    let clean = repo_path.replace('\\', "/");
    if workspace_rel == "." || workspace_rel.is_empty() {
        return Some(clean);
    }
    let prefix = format!("{}/", workspace_rel.trim_end_matches('/'));
    clean.strip_prefix(&prefix).map(str::to_string)
}

/// Convert any repo-relative POSIX path to a workspace-relative POSIX path,
/// emitting leading `../` segments when the path lies outside `workspace_rel`.
pub fn repo_path_to_ws_relative(repo_path: &str, workspace_rel: &str) -> String {
    let clean = repo_path.replace('\\', "/");
    if workspace_rel == "." || workspace_rel.is_empty() {
        return clean;
    }
    let ws_segs: Vec<&str> = workspace_rel
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let path_segs: Vec<&str> = clean
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let common = ws_segs
        .iter()
        .zip(path_segs.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let mut parts: Vec<&str> =
        Vec::with_capacity((ws_segs.len() - common) + (path_segs.len() - common));
    parts.resize(ws_segs.len() - common, "..");
    parts.extend_from_slice(&path_segs[common..]);
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

/// True when `repo_path` is a workspace config file in a strict ancestor
/// directory of `workspace_rel`.
pub fn is_ancestor_config_for_workspace(repo_path: &str, workspace_rel: &str) -> bool {
    if workspace_rel == "." || workspace_rel.is_empty() {
        return false;
    }
    let clean = repo_path.replace('\\', "/");
    if graph::is_workspace_config_file(&clean) {
        return true;
    }
    let ws_segs: Vec<&str> = workspace_rel
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    for depth in 1..ws_segs.len() {
        let prefix = format!("{}/", ws_segs[..depth].join("/"));
        if let Some(rest) = clean.strip_prefix(&prefix)
            && graph::is_workspace_config_file(rest)
        {
            return true;
        }
    }
    false
}

/// Join a workspace-relative POSIX path onto `ws_root`.
pub fn join_ws_path(ws_root: &Path, ws_rel: &str) -> PathBuf {
    let mut out = ws_root.to_path_buf();
    for seg in ws_rel.split('/').filter(|s| !s.is_empty() && *s != ".") {
        out.push(seg);
    }
    out
}

/// Detect whether a live worktree path is a symlink purely through `host.fs`.
pub fn is_worktree_symlink(host: &Host<'_>, abs: &Path) -> bool {
    if host.fs.metadata(abs).is_err() {
        return false;
    }
    let Ok(canon_file) = host.fs.canonicalize(abs) else {
        // metadata() uses symlink_metadata so a dangling symlink succeeds metadata()
        // but fails canonicalize().
        return true;
    };
    let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) else {
        return false;
    };
    let Ok(canon_parent) = host.fs.canonicalize(parent) else {
        return false;
    };
    normalize_fs_path(&canon_file) != normalize_fs_path(&canon_parent.join(name))
}

pub(crate) fn is_in_node_modules(path: &str) -> bool {
    let clean = path.replace('\\', "/");
    clean == "node_modules"
        || clean.starts_with("node_modules/")
        || clean.contains("/node_modules/")
}

pub(crate) fn is_in_vendor(path: &str) -> bool {
    let clean = path.replace('\\', "/");
    clean == "vendor" || clean.starts_with("vendor/") || clean.contains("/vendor/")
}

pub(crate) fn is_py_config_path(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    matches!(
        base,
        "pyproject.toml"
            | "uv.lock"
            | "pylock.toml"
            | "setup.cfg"
            | "tox.ini"
            | "pytest.ini"
            | "ruff.toml"
            | ".ruff.toml"
            | "pyrightconfig.json"
            | "mypy.ini"
    )
}

pub(crate) fn is_js_or_workspace_manifest_path(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    base == "package.json"
        || base == "package-lock.json"
        || base == "tsconfig.json"
        || (base.starts_with("tsconfig.") && base.ends_with(".json"))
        || base == "xqua.toml"
}

fn is_repo_or_ws_config(repo_path: &str, ws_rel: Option<&str>) -> bool {
    if is_js_or_workspace_manifest_path(repo_path) || is_go_config_path(repo_path) {
        return true;
    }
    ws_rel.is_some_and(|path| is_js_or_workspace_manifest_path(path) || is_go_config_path(path))
}

pub(crate) fn read_and_parse_worktree_source(
    host: &Host<'_>,
    abs: &Path,
    ws_rel: &str,
    config: &Config,
) -> FileIndex {
    let is_rs = ws_rel.ends_with(".rs");
    let is_py = is_py_path(ws_rel);
    let is_go = is_go_path(ws_rel);
    if is_worktree_symlink(host, abs) {
        return if is_rs {
            symlink_file_index(ws_rel.as_bytes())
        } else if is_py {
            symlink_py_file_index(ws_rel, ws_rel.as_bytes()).file
        } else if is_go {
            symlink_go_file_index(ws_rel, ws_rel.as_bytes()).file
        } else {
            symlink_js_file_index(ws_rel, ws_rel.as_bytes())
        };
    }
    if let Ok(meta) = host.fs.metadata(abs)
        && meta.len > config.intel_max_file_bytes
    {
        return if is_rs {
            too_large_file_index(&meta.len.to_le_bytes())
        } else if is_py {
            too_large_py_file_index(ws_rel, &meta.len.to_le_bytes()).file
        } else if is_go {
            too_large_go_file_index(ws_rel, &meta.len.to_le_bytes()).file
        } else {
            too_large_js_file_index(ws_rel, &meta.len.to_le_bytes())
        };
    }
    match host.fs.read(abs) {
        Ok(bytes) => {
            if is_rs {
                parse_rust_bytes(ws_rel, &bytes, config.intel_max_file_bytes)
            } else if is_py {
                parse_py_file_bytes(ws_rel, &bytes, config.intel_max_file_bytes).file
            } else if is_go {
                parse_go_file_bytes(ws_rel, &bytes, config.intel_max_file_bytes).file
            } else {
                parse_js_file_bytes(ws_rel, &bytes, config.intel_max_file_bytes)
            }
        }
        Err(_) => {
            if is_rs {
                parse_rust_bytes(ws_rel, &[], config.intel_max_file_bytes)
            } else if is_py {
                parse_py_file_bytes(ws_rel, &[], config.intel_max_file_bytes).file
            } else if is_go {
                parse_go_file_bytes(ws_rel, &[], config.intel_max_file_bytes).file
            } else {
                parse_js_file_bytes(ws_rel, &[], config.intel_max_file_bytes)
            }
        }
    }
}

/// Scan all `.rs` and JS/TS files in a live worktree (used when no git repository or unborn `HEAD`),
/// explicitly skipping `.git`, `target`, and `node_modules`.
fn scan_worktree_source_files(
    host: &Host<'_>,
    ws_root: &Path,
    config: &Config,
    fail_on_file_cap: bool,
) -> Result<(BTreeMap<String, FileIndex>, BTreeSet<String>, bool)> {
    let mut files = BTreeMap::new();
    let mut symlinks = BTreeSet::new();
    let mut stack = vec![ws_root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = host.fs.read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            if matches!(
                entry.name.as_str(),
                ".git"
                    | "target"
                    | "node_modules"
                    | ".venv"
                    | "venv"
                    | "__pycache__"
                    | ".pytest_cache"
                    | ".mypy_cache"
                    | ".ruff_cache"
                    | "vendor"
            ) || (dir == ws_root && matches!(entry.name.as_str(), "dist" | "build"))
            {
                continue;
            }
            let path = dir.join(&entry.name);
            let is_link = is_worktree_symlink(host, &path);
            if entry.is_dir && !is_link {
                stack.push(path);
                continue;
            }
            let Some(ws_rel) = to_workspace_rel(ws_root, &path) else {
                continue;
            };
            let is_src = ws_rel.ends_with(".rs")
                || is_js_ts_path(&ws_rel)
                || is_py_path(&ws_rel)
                || is_go_path(&ws_rel);
            if is_link {
                symlinks.insert(ws_rel.clone());
                if is_src {
                    if files.len() >= config.intel_max_files as usize {
                        if fail_on_file_cap {
                            return Err(Error::operational(
                                "intel.workspace_too_large",
                                format!(
                                    "workspace exceeds intel.max_files ({})",
                                    config.intel_max_files
                                ),
                            ));
                        }
                        return Ok((files, symlinks, true));
                    }
                    let fidx = if ws_rel.ends_with(".rs") {
                        symlink_file_index(ws_rel.as_bytes())
                    } else if is_py_path(&ws_rel) {
                        symlink_py_file_index(&ws_rel, ws_rel.as_bytes()).file
                    } else if is_go_path(&ws_rel) {
                        symlink_go_file_index(&ws_rel, ws_rel.as_bytes()).file
                    } else {
                        symlink_js_file_index(&ws_rel, ws_rel.as_bytes())
                    };
                    files.insert(ws_rel, fidx);
                }
                continue;
            }
            if is_src {
                if files.len() >= config.intel_max_files as usize {
                    if fail_on_file_cap {
                        return Err(Error::operational(
                            "intel.workspace_too_large",
                            format!(
                                "workspace exceeds intel.max_files ({})",
                                config.intel_max_files
                            ),
                        ));
                    }
                    return Ok((files, symlinks, true));
                }
                let parsed = read_and_parse_worktree_source(host, &path, &ws_rel, config);
                files.insert(ws_rel, parsed);
            }
        }
    }

    Ok((files, symlinks, false))
}
