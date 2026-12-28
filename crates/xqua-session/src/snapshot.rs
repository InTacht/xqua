//! O(dirty) CAS session snapshots, path containment, and worktree overlay materialization.

use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};
use xqua_cas::{BlobKey, Cas, canonical_json, validate_tree_entry_path};
use xqua_git::{Git, PorcelainStatus, RepoId};
use xqua_os::{Error, FileMode, Fs, Host, Result};

use crate::model::{RepoRecord, RepoSnapshot};

/// Maximum snapshots allowed per session.
pub const MAX_SNAPSHOTS_PER_SESSION: usize = 1_024;
/// Maximum dirty/untracked/deleted entries per repository in a snapshot.
pub const MAX_SNAPSHOT_ENTRIES_PER_REPO: usize = 100_000;
/// Maximum total regular-file bytes per repository in a snapshot (512 MiB).
pub const MAX_SNAPSHOT_OVERLAY_BYTES_PER_REPO: u64 = 512 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OverlayEntry {
    File {
        path: String,
        blob: BlobKey,
        size: u64,
        exec: bool,
    },
    Symlink {
        path: String,
        target: String,
    },
}

impl OverlayEntry {
    pub(crate) fn path(&self) -> &str {
        match self {
            OverlayEntry::File { path, .. } | OverlayEntry::Symlink { path, .. } => path,
        }
    }
}

fn unsafe_path(path: &str, why: &str) -> Error {
    Error::invariant(
        "session.snapshot_unsafe_path",
        format!("unsafe snapshot path {path:?}: {why}"),
    )
}

fn is_forbidden_git_component(component: &str) -> bool {
    let trimmed = component.trim_end_matches(['.', ' ']);
    if trimmed.eq_ignore_ascii_case(".git") {
        return true;
    }
    let bytes = trimmed.as_bytes();
    bytes.len() > 4
        && bytes[..4].eq_ignore_ascii_case(b"git~")
        && bytes[4..].iter().all(|b| b.is_ascii_digit())
}

/// Validate a repo-relative path for snapshot capture/restore.
pub(crate) fn validate_overlay_path(path: &str) -> Result<Vec<&str>> {
    let components = validate_tree_entry_path(path).map_err(|why| unsafe_path(path, why))?;
    for &component in &components {
        if is_forbidden_git_component(component) {
            return Err(unsafe_path(path, ".git path component is forbidden"));
        }
    }
    Ok(components)
}

/// Validate a symlink target relative to `link_path`'s parent directory.
///
/// Forbids absolute targets, backslashes, control characters, drive prefixes,
/// `.git` traversal, escaping above the worktree root, and `..` after any
/// normal segment (preventing chained symlink escapes).
pub(crate) fn validate_symlink_target(link_path: &str, target: &str) -> Result<()> {
    let link_components = validate_overlay_path(link_path)?;
    let parent_depth = link_components.len().saturating_sub(1);
    if target.is_empty()
        || target.starts_with('/')
        || target.contains('\\')
        || target.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(unsafe_path(link_path, "symlink target is unsafe"));
    }
    let bytes = target.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(unsafe_path(link_path, "symlink target has drive prefix"));
    }
    let mut leading_parents = 0usize;
    let mut seen_normal = false;
    let parts: Vec<&str> = target.split('/').collect();
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            if idx + 1 == parts.len() && idx > 0 {
                continue;
            }
            return Err(unsafe_path(link_path, "symlink target has empty component"));
        }
        if *part == "." {
            continue;
        }
        if *part == ".." {
            if seen_normal {
                return Err(unsafe_path(
                    link_path,
                    "symlink target cannot contain '..' after a normal path segment",
                ));
            }
            leading_parents += 1;
            if leading_parents > parent_depth {
                return Err(unsafe_path(
                    link_path,
                    "symlink target escapes worktree root",
                ));
            }
            continue;
        }
        if is_forbidden_git_component(part) {
            return Err(unsafe_path(
                link_path,
                "symlink target traverses forbidden .git component",
            ));
        }
        seen_normal = true;
    }
    Ok(())
}

fn check_prefix_collisions<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let set: BTreeSet<&str> = paths.into_iter().collect();
    for path in &set {
        for (idx, _) in path.match_indices('/') {
            let prefix = &path[..idx];
            if set.contains(prefix) {
                return Err(unsafe_path(
                    path,
                    &format!("collides with overlay entry {prefix:?}"),
                ));
            }
        }
    }
    Ok(())
}

fn find_symlink_ancestor<'a>(
    fs: &dyn Fs,
    worktree: &Path,
    components: &[&'a str],
) -> Result<Option<&'a str>> {
    let mut cur = worktree.to_path_buf();
    for &component in components.iter().take(components.len().saturating_sub(1)) {
        cur.push(component);
        match fs.is_symlink(&cur) {
            Ok(true) => return Ok(Some(component)),
            Ok(false) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                return Err(Error::usage(
                    "session.snapshot_unsupported_entry",
                    format!("symlinks are unsupported on this seam: {}", cur.display()),
                ));
            }
            Err(err) => return Err(Error::from_io("session.snapshot_path", err)),
        }
    }
    Ok(None)
}

fn ensure_no_symlink_ancestors(fs: &dyn Fs, worktree: &Path, components: &[&str]) -> Result<()> {
    if let Some(component) = find_symlink_ancestor(fs, worktree, components)? {
        return Err(unsafe_path(
            &components.join("/"),
            &format!("parent directory {component:?} is a symlink"),
        ));
    }
    Ok(())
}

pub(crate) fn render_overlay_manifest(entries: &[OverlayEntry]) -> Result<Vec<u8>> {
    let json_entries: Vec<Value> = entries
        .iter()
        .map(|entry| match entry {
            OverlayEntry::File {
                path,
                blob,
                size,
                exec,
            } => json!({
                "kind": "file",
                "path": path,
                "blob": blob.as_str(),
                "size": size,
                "exec": exec,
            }),
            OverlayEntry::Symlink { path, target } => json!({
                "kind": "symlink",
                "path": path,
                "target": target,
            }),
        })
        .collect();
    canonical_json(&json!({
        "v": 1,
        "entries": json_entries,
    }))
}

pub(crate) fn parse_overlay_manifest(bytes: &[u8]) -> Result<Vec<OverlayEntry>> {
    let corrupt = |msg: String| Error::invariant("cas.corrupt", msg);
    let value: Value = serde_json::from_slice(bytes).map_err(|e| corrupt(e.to_string()))?;
    let v = value
        .get("v")
        .and_then(Value::as_u64)
        .ok_or_else(|| corrupt("overlay tree manifest missing v".to_string()))?;
    if v != 1 {
        return Err(corrupt(format!("unsupported overlay tree version {v}")));
    }
    let arr = value
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| corrupt("overlay tree manifest missing entries".to_string()))?;
    if arr.len() > MAX_SNAPSHOT_ENTRIES_PER_REPO {
        return Err(Error::operational(
            "session.snapshot_too_large",
            format!("overlay entry count exceeds {MAX_SNAPSHOT_ENTRIES_PER_REPO}"),
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = BTreeSet::new();
    let mut total_bytes = 0u64;
    for item in arr {
        let path = item
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| corrupt("overlay entry missing path".to_string()))?
            .to_string();
        validate_overlay_path(&path)?;
        if !seen.insert(path.clone()) {
            return Err(corrupt(format!("duplicate overlay entry {path:?}")));
        }
        let kind = item
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| corrupt(format!("overlay entry {path:?} missing kind")))?;
        match kind {
            "file" => {
                let blob_str = item
                    .get("blob")
                    .and_then(Value::as_str)
                    .ok_or_else(|| corrupt(format!("file entry {path:?} missing blob")))?;
                let blob = BlobKey::parse(blob_str.to_string()).map_err(|e| corrupt(e.message))?;
                let size = item
                    .get("size")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| corrupt(format!("file entry {path:?} missing size")))?;
                let exec = item
                    .get("exec")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| corrupt(format!("file entry {path:?} missing exec")))?;
                total_bytes = total_bytes.saturating_add(size);
                if total_bytes > MAX_SNAPSHOT_OVERLAY_BYTES_PER_REPO {
                    return Err(Error::operational(
                        "session.snapshot_too_large",
                        format!("overlay bytes exceed {MAX_SNAPSHOT_OVERLAY_BYTES_PER_REPO}"),
                    ));
                }
                out.push(OverlayEntry::File {
                    path,
                    blob,
                    size,
                    exec,
                });
            }
            "symlink" => {
                let target = item
                    .get("target")
                    .and_then(Value::as_str)
                    .ok_or_else(|| corrupt(format!("symlink entry {path:?} missing target")))?
                    .to_string();
                validate_symlink_target(&path, &target)?;
                out.push(OverlayEntry::Symlink { path, target });
            }
            other => {
                return Err(corrupt(format!("unknown overlay entry kind {other:?}")));
            }
        }
    }
    check_prefix_collisions(out.iter().map(OverlayEntry::path))?;
    Ok(out)
}

/// Capture dirty, untracked, and deleted working-tree entries for one repo into CAS.
pub(crate) fn capture_repo_overlay(
    cas: &Cas<'_>,
    git: &Git<'_>,
    fs: &dyn Fs,
    repo: &RepoRecord,
) -> Result<RepoSnapshot> {
    let wt = PathBuf::from(&repo.worktree);
    let (head_commit, head_tree) = git.head(&wt)?;
    let porcelain = git.porcelain_status(&wt)?;

    let mut entries: Vec<OverlayEntry> = Vec::new();
    let mut seen_overlay: BTreeSet<String> = BTreeSet::new();
    let mut deleted_set: BTreeSet<String> = BTreeSet::new();
    let mut overlay_bytes: u64 = 0;

    for item in porcelain {
        if item.is_nested_dir {
            let trimmed = item.path.strip_suffix('/').unwrap_or(&item.path);
            let _ = validate_overlay_path(trimmed)?;
            return Err(Error::usage(
                "session.snapshot_unsupported_entry",
                format!(
                    "nested git repository or directory entry {} is not supported",
                    item.path
                ),
            ));
        }
        let components = validate_overlay_path(&item.path)?;
        let full = wt.join(&item.path);
        match item.status {
            PorcelainStatus::DeletedFromHead => {
                if find_symlink_ancestor(fs, &wt, &components)?.is_some() {
                    deleted_set.insert(item.path);
                    continue;
                }
                match fs.is_symlink(&full) {
                    Ok(true) => {}
                    Ok(false) => match fs.metadata(&full) {
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            deleted_set.insert(item.path);
                        }
                        Ok(_) => {}
                        Err(err) => return Err(Error::from_io("session.snapshot_stat", err)),
                    },
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        deleted_set.insert(item.path);
                    }
                    Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                        return Err(Error::usage(
                            "session.snapshot_unsupported_entry",
                            format!("file kind check unsupported for {}", item.path),
                        ));
                    }
                    Err(err) => return Err(Error::from_io("session.snapshot_stat", err)),
                }
            }
            PorcelainStatus::ModifiedOrUntracked => {
                ensure_no_symlink_ancestors(fs, &wt, &components)?;
                if !seen_overlay.insert(item.path.clone()) {
                    continue;
                }
                match fs.is_symlink(&full) {
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        seen_overlay.remove(&item.path);
                        continue;
                    }
                    Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                        return Err(Error::usage(
                            "session.snapshot_unsupported_entry",
                            format!("symlink check unsupported for {}", item.path),
                        ));
                    }
                    Err(err) => return Err(Error::from_io("session.snapshot_stat", err)),
                    Ok(true) => {
                        let target_pb = fs.read_link(&full).map_err(|err| {
                            if err.kind() == io::ErrorKind::Unsupported {
                                Error::usage(
                                    "session.snapshot_unsupported_entry",
                                    format!("symlinks are not supported: {}", item.path),
                                )
                            } else {
                                Error::from_io("session.snapshot_readlink", err)
                            }
                        })?;
                        let target = target_pb
                            .to_str()
                            .ok_or_else(|| unsafe_path(&item.path, "non-UTF-8 symlink target"))?
                            .to_string();
                        validate_symlink_target(&item.path, &target)?;
                        entries.push(OverlayEntry::Symlink {
                            path: item.path,
                            target,
                        });
                    }
                    Ok(false) => {
                        let is_reg = fs.is_regular_file(&full).map_err(|err| {
                            if err.kind() == io::ErrorKind::Unsupported {
                                Error::usage(
                                    "session.snapshot_unsupported_entry",
                                    format!("file kind check unsupported: {}", item.path),
                                )
                            } else {
                                Error::from_io("session.snapshot_stat", err)
                            }
                        })?;
                        if !is_reg {
                            return Err(Error::usage(
                                "session.snapshot_unsupported_entry",
                                format!("unsupported non-regular worktree entry {}", item.path),
                            ));
                        }
                        let bytes = fs
                            .read(&full)
                            .map_err(|err| Error::from_io("session.snapshot_read", err))?;
                        let size = bytes.len() as u64;
                        overlay_bytes = overlay_bytes.saturating_add(size);
                        if overlay_bytes > MAX_SNAPSHOT_OVERLAY_BYTES_PER_REPO {
                            return Err(Error::operational(
                                "session.snapshot_too_large",
                                format!(
                                    "repository {} dirty bytes exceed {MAX_SNAPSHOT_OVERLAY_BYTES_PER_REPO}",
                                    repo.repo_id
                                ),
                            ));
                        }
                        let exec =
                            matches!(fs.file_mode(&full), Ok(Some(bits)) if bits & 0o111 != 0);
                        let blob = cas.put_blob(&bytes)?;
                        entries.push(OverlayEntry::File {
                            path: item.path,
                            blob,
                            size,
                            exec,
                        });
                    }
                }
            }
        }
        if entries.len().saturating_add(deleted_set.len()) > MAX_SNAPSHOT_ENTRIES_PER_REPO {
            return Err(Error::operational(
                "session.snapshot_too_large",
                format!(
                    "repository {} dirty entries exceed {MAX_SNAPSHOT_ENTRIES_PER_REPO}",
                    repo.repo_id
                ),
            ));
        }
    }

    for path in &seen_overlay {
        deleted_set.remove(path);
    }
    entries.sort_by(|a, b| a.path().cmp(b.path()));
    check_prefix_collisions(entries.iter().map(OverlayEntry::path))?;
    let deleted: Vec<String> = deleted_set.into_iter().collect();
    let dirty_files = entries.len() + deleted.len();
    let overlay_tree = if entries.is_empty() {
        None
    } else {
        let manifest = render_overlay_manifest(&entries)?;
        Some(cas.put_tree(&manifest)?)
    };

    Ok(RepoSnapshot {
        repo_id: repo.repo_id.clone(),
        head_commit,
        head_tree,
        overlay_tree,
        deleted,
        dirty_files,
        overlay_bytes,
    })
}

/// Phase A pre-flight verification for a repo snapshot: checks commit/tree in bare store,
/// deleted paths, overlay manifest, symlink containment, and every blob hash in CAS
/// without buffering blob contents across Phase A -> Phase B.
pub(crate) fn verify_repo_snapshot_preflight(
    cas: &Cas<'_>,
    git: &Git<'_>,
    repo_snap: &RepoSnapshot,
) -> Result<Vec<OverlayEntry>> {
    let repo_id = RepoId::parse(repo_snap.repo_id.clone())?;
    let meta = git.open_meta(&repo_id)?;
    let actual_tree = git
        .commit_tree(&meta, &repo_snap.head_commit)
        .map_err(|err| {
            if err.code == "repo.pin_unresolved" {
                Error::invariant("session.snapshot_missing_commit", err.message)
            } else {
                err
            }
        })?;
    if actual_tree != repo_snap.head_tree {
        return Err(Error::invariant(
            "session.snapshot_missing_commit",
            format!(
                "commit {} tree {actual_tree} does not match snapshot tree {}",
                repo_snap.head_commit, repo_snap.head_tree
            ),
        ));
    }
    for rel in &repo_snap.deleted {
        validate_overlay_path(rel)?;
    }
    let Some(tree_hash) = &repo_snap.overlay_tree else {
        return Ok(Vec::new());
    };
    let manifest_bytes = cas.get_tree(tree_hash)?;
    let entries = parse_overlay_manifest(&manifest_bytes)?;
    if entries.len().saturating_add(repo_snap.deleted.len()) > MAX_SNAPSHOT_ENTRIES_PER_REPO {
        return Err(Error::operational(
            "session.snapshot_too_large",
            format!(
                "repository {} dirty entries exceed {MAX_SNAPSHOT_ENTRIES_PER_REPO}",
                repo_snap.repo_id
            ),
        ));
    }
    for entry in &entries {
        if let OverlayEntry::File {
            blob, size, path, ..
        } = entry
        {
            let bytes = cas.get_blob(blob)?;
            if bytes.len() as u64 != *size {
                return Err(Error::invariant(
                    "cas.corrupt",
                    format!(
                        "blob {} length {} does not match manifest size {} for {}",
                        blob.as_str(),
                        bytes.len(),
                        size,
                        path
                    ),
                ));
            }
        }
    }
    Ok(entries)
}

fn paths_collide(a: &str, b: &str) -> bool {
    a == b
        || (b.len() > a.len() && b.starts_with(a) && b.as_bytes()[a.len()] == b'/')
        || (a.len() > b.len() && a.starts_with(b) && a.as_bytes()[b.len()] == b'/')
}

/// Refuse restoring a snapshot if any currently-ignored file would be overwritten
/// by the snapshot's commit or overlay, or deleted by its deleted list.
pub(crate) fn check_ignored_conflicts(
    pre_ignored: &BTreeSet<String>,
    commit_paths: &BTreeSet<String>,
    deleted: &[String],
    overlay_entries: &[OverlayEntry],
) -> Result<()> {
    if pre_ignored.is_empty() {
        return Ok(());
    }
    let mut conflicts = BTreeSet::new();
    for ignored in pre_ignored {
        let collides = commit_paths.iter().any(|p| paths_collide(ignored, p))
            || deleted.iter().any(|p| paths_collide(ignored, p))
            || overlay_entries
                .iter()
                .any(|e| paths_collide(ignored, e.path()));
        if collides {
            conflicts.insert(ignored.as_str());
        }
    }
    if !conflicts.is_empty() {
        let list: Vec<&str> = conflicts.into_iter().collect();
        return Err(Error::operational(
            "session.restore_ignored_conflict",
            format!(
                "restore refused: would overwrite or delete ignored path(s): {}",
                list.join(", ")
            ),
        ));
    }
    Ok(())
}

/// Phase B idempotent worktree materialization: resets to `start_commit`, cleans
/// untracked non-ignored files (preserving `pre_ignored` and gitignored caches),
/// deletes `deleted`, and writes `overlay_entries` one blob at a time.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_repo_overlay(
    host: &Host<'_>,
    cas: &Cas<'_>,
    git: &Git<'_>,
    worktree: &Path,
    branch: &str,
    start_commit: &str,
    deleted: &[String],
    overlay_entries: &[OverlayEntry],
    pre_ignored: &BTreeSet<String>,
) -> Result<()> {
    let fs = host.fs;
    git.reset_worktree_hard(worktree, branch, start_commit)?;
    for rel in git.list_untracked_non_ignored(worktree)? {
        if pre_ignored.contains(&rel) {
            continue;
        }
        let components = validate_overlay_path(&rel)?;
        ensure_no_symlink_ancestors(fs, worktree, &components)?;
        let full = worktree.join(&rel);
        remove_deleted_target(fs, &full)?;
        prune_empty_parents(fs, worktree, &full)?;
    }

    for rel in deleted {
        let components = validate_overlay_path(rel)?;
        ensure_no_symlink_ancestors(fs, worktree, &components)?;
        let full = worktree.join(rel);
        remove_deleted_target(fs, &full)?;
        prune_empty_parents(fs, worktree, &full)?;
    }

    for entry in overlay_entries {
        let components = validate_overlay_path(entry.path())?;
        ensure_no_symlink_ancestors(fs, worktree, &components)?;
        let full = worktree.join(entry.path());
        let parent = full.parent().unwrap_or(worktree);
        fs.create_dir_all(parent)
            .map_err(|err| Error::from_io("session.restore_mkdir", err))?;

        match entry {
            OverlayEntry::File { blob, exec, .. } => {
                remove_entry_conflict(fs, &full, entry.path(), false)?;
                let bytes = cas.get_blob(blob)?;
                let rand = xqua_os::random_16_hex()
                    .map_err(|err| Error::from_io("session.restore_tmp", err))?;
                let temp = parent.join(format!(".xqua-restore-{rand}.tmp"));
                let write_res = write_temp_and_rename(fs, &temp, &full, &bytes, *exec);
                if let Err(err) = write_res {
                    let _ = fs.set_readonly(&temp, false);
                    let _ = fs.remove_file(&temp);
                    return Err(err);
                }
                fs.sync_dir(parent)
                    .map_err(|err| Error::from_io("session.restore_sync", err))?;
            }
            OverlayEntry::Symlink { path, target } => {
                remove_entry_conflict(fs, &full, path, true)?;
                fs.create_symlink(Path::new(target), &full).map_err(|err| {
                    if err.kind() == io::ErrorKind::Unsupported {
                        Error::usage(
                            "session.snapshot_unsupported_entry",
                            format!("symlinks are not supported on this platform: {path}"),
                        )
                    } else {
                        Error::from_io("session.restore_symlink", err)
                    }
                })?;
                fs.sync_dir(parent)
                    .map_err(|err| Error::from_io("session.restore_sync", err))?;
            }
        }
    }

    Ok(())
}

fn write_temp_and_rename(
    fs: &dyn Fs,
    temp: &Path,
    dst: &Path,
    bytes: &[u8],
    exec: bool,
) -> Result<()> {
    fs.write_new(temp, bytes, FileMode::Private)
        .map_err(|err| Error::from_io("session.restore_write", err))?;
    fs.sync_file(temp)
        .map_err(|err| Error::from_io("session.restore_sync", err))?;
    let bits = if exec { 0o755 } else { 0o644 };
    fs.set_file_mode(temp, bits)
        .map_err(|err| Error::from_io("session.restore_chmod", err))?;
    if let Err(first) = fs.rename(temp, dst) {
        if fs.metadata(dst).is_ok() {
            let _ = fs.set_readonly(dst, false);
            let _ = fs.remove_file(dst);
            fs.rename(temp, dst)
                .map_err(|err| Error::from_io("session.restore_rename", err))?;
        } else {
            return Err(Error::from_io("session.restore_rename", first));
        }
    }
    Ok(())
}

fn remove_deleted_target(fs: &dyn Fs, full: &Path) -> Result<()> {
    match fs.is_symlink(full) {
        Ok(true) => fs
            .remove_file(full)
            .map_err(|err| Error::from_io("session.restore_delete", err)),
        Ok(false) => match fs.metadata(full) {
            Ok(meta) if meta.is_dir => fs
                .remove_dir_all(full)
                .map_err(|err| Error::from_io("session.restore_delete", err)),
            Ok(_) => {
                let _ = fs.set_readonly(full, false);
                fs.remove_file(full)
                    .map_err(|err| Error::from_io("session.restore_delete", err))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(Error::from_io("session.restore_delete", err)),
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::Unsupported => match fs.metadata(full) {
            Ok(meta) if meta.is_dir => fs
                .remove_dir_all(full)
                .map_err(|e| Error::from_io("session.restore_delete", e)),
            Ok(_) => {
                let _ = fs.set_readonly(full, false);
                fs.remove_file(full)
                    .map_err(|e| Error::from_io("session.restore_delete", e))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::from_io("session.restore_delete", e)),
        },
        Err(err) => Err(Error::from_io("session.restore_delete", err)),
    }
}

fn prune_empty_parents(fs: &dyn Fs, worktree: &Path, removed_file: &Path) -> Result<()> {
    let mut cur = removed_file.parent();
    while let Some(dir) = cur {
        if dir == worktree || !dir.starts_with(worktree) {
            break;
        }
        if matches!(fs.is_symlink(dir), Ok(true)) {
            break;
        }
        match fs.read_dir(dir) {
            Ok(entries) if entries.is_empty() => {
                fs.remove_dir_all(dir)
                    .map_err(|err| Error::from_io("session.restore_prune", err))?;
                cur = dir.parent();
            }
            _ => break,
        }
    }
    Ok(())
}

fn remove_empty_dir_conflict(fs: &dyn Fs, full: &Path, rel: &str) -> Result<()> {
    match fs.read_dir(full) {
        Ok(entries) if entries.is_empty() => fs
            .remove_dir_all(full)
            .map_err(|err| Error::from_io("session.restore_conflict", err)),
        Ok(_) => Err(unsafe_path(
            rel,
            "cannot replace non-empty directory with overlay entry",
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(Error::from_io("session.restore_conflict", err)),
    }
}

fn remove_entry_conflict(fs: &dyn Fs, full: &Path, rel: &str, remove_regular: bool) -> Result<()> {
    match fs.is_symlink(full) {
        Ok(true) => {
            return fs
                .remove_file(full)
                .map_err(|err| Error::from_io("session.restore_conflict", err));
        }
        Ok(false) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) if err.kind() == io::ErrorKind::Unsupported => {}
        Err(err) => return Err(Error::from_io("session.restore_conflict", err)),
    }
    match fs.metadata(full) {
        Ok(meta) if meta.is_dir => remove_empty_dir_conflict(fs, full, rel),
        Ok(_) if remove_regular => {
            let _ = fs.set_readonly(full, false);
            fs.remove_file(full)
                .map_err(|err| Error::from_io("session.restore_conflict", err))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(Error::from_io("session.restore_conflict", err)),
    }
}
