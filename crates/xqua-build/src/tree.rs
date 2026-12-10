//! Build canonical CAS tree manifests for declared inputs and outputs.
//!
//! A manifest is `{"v":1,"entries":[...]}` sorted by path bytes. File entries
//! carry `path`, `kind`, `size`, `blob`, and `exec`; symlink entries carry
//! `target` instead of `blob`. Directories are implied, never listed.

use std::path::Path;

use serde_json::json;
use xqua_cas::{Cas, TreeHash, canonical_json};
use xqua_os::{Error, Fs, Result};

use crate::action::RelPath;

/// One explicit input entry, used when the bytes come from git blobs rather
/// than the worktree.
pub enum TreeInput {
    /// A regular file with its bytes and executable bit.
    File {
        /// Relative path.
        path: RelPath,
        /// File bytes.
        bytes: Vec<u8>,
        /// Executable bit.
        exec: bool,
    },
    /// A symbolic link with its target.
    Symlink {
        /// Relative path.
        path: RelPath,
        /// Link target text.
        target: String,
    },
}

/// Hash explicit entries into one tree and store it in the CAS. This is the
/// gate path: the input tree is built from committed blob content, not from
/// whatever the worktree currently holds.
pub fn tree_from_inputs(cas: &Cas<'_>, inputs: &[TreeInput]) -> Result<TreeHash> {
    let mut entries = Vec::new();
    for input in inputs {
        match input {
            TreeInput::File { path, bytes, exec } => {
                let blob = cas.put_blob(bytes)?;
                entries.push(json!({
                    "path": path.as_str(),
                    "kind": "file",
                    "size": bytes.len() as u64,
                    "blob": blob.as_str(),
                    "exec": exec,
                }));
            }
            TreeInput::Symlink { path, target } => {
                entries.push(json!({
                    "path": path.as_str(),
                    "kind": "symlink",
                    "size": 0u64,
                    "target": target,
                    "exec": false,
                }));
            }
        }
    }
    store_manifest(cas, &mut entries)
}

/// Hash the contents of `rel_paths` under `root` into one input tree and store
/// it in the CAS. Missing paths are refused. Blobs are published by up to
/// eight threads (each publish fsyncs); the manifest and the first error in
/// path order are the same as a serial walk.
pub fn tree_from_paths(
    fs: &dyn Fs,
    cas: &Cas<'_>,
    root: &Path,
    rel_paths: &[RelPath],
) -> Result<TreeHash> {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8);
    let chunk = rel_paths.len().div_ceil(threads).max(1);
    let results: Vec<Result<Vec<Option<serde_json::Value>>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = rel_paths
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    part.iter()
                        .map(|rel| path_entry(fs, cas, root, rel))
                        .collect::<Result<Vec<_>>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle.join().unwrap_or_else(|_| {
                    Err(Error::invariant("tree.worker", "a tree worker panicked"))
                })
            })
            .collect()
    });
    let mut entries = Vec::new();
    for part in results {
        entries.extend(part?.into_iter().flatten());
    }
    store_manifest(cas, &mut entries)
}

/// One worktree path's manifest entry; `None` for a directory.
fn path_entry(
    fs: &dyn Fs,
    cas: &Cas<'_>,
    root: &Path,
    rel: &RelPath,
) -> Result<Option<serde_json::Value>> {
    let absolute = root.join(rel.as_str());
    let symlink = std::fs::symlink_metadata(&absolute)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    if symlink {
        let target =
            std::fs::read_link(&absolute).map_err(|e| Error::from_io("tree.symlink", e))?;
        return Ok(Some(json!({
            "path": rel.as_str(),
            "kind": "symlink",
            "size": 0u64,
            "target": target.to_string_lossy(),
            "exec": false,
        })));
    }
    let meta = fs
        .metadata(&absolute)
        .map_err(|e| Error::operational("tree.missing", format!("{}: {}", rel.as_str(), e)))?;
    if meta.is_dir {
        return Ok(None);
    }
    let bytes = fs
        .read(&absolute)
        .map_err(|e| Error::from_io("tree.read", e))?;
    let blob = cas.put_blob(&bytes)?;
    Ok(Some(json!({
        "path": rel.as_str(),
        "kind": "file",
        "size": bytes.len() as u64,
        "blob": blob.as_str(),
        "exec": is_executable(&absolute),
    })))
}

/// Hash declared output paths into one tree. A missing declared output is
/// refused; a directory is walked recursively.
pub fn outputs_tree(
    fs: &dyn Fs,
    cas: &Cas<'_>,
    root: &Path,
    outputs: &[RelPath],
) -> Result<TreeHash> {
    let mut paths: Vec<RelPath> = Vec::new();
    for rel in outputs {
        collect_outputs(root, rel, &mut paths)?;
    }
    paths.sort();
    tree_from_paths(fs, cas, root, &paths)
}

fn collect_outputs(root: &Path, rel: &RelPath, out: &mut Vec<RelPath>) -> Result<()> {
    let absolute = root.join(rel.as_str());
    let meta = std::fs::symlink_metadata(&absolute).map_err(|e| {
        Error::operational("run.output_missing", format!("{}: {}", rel.as_str(), e))
    })?;
    if meta.is_dir() {
        let mut stack = vec![absolute];
        while let Some(dir) = stack.pop() {
            let entries =
                std::fs::read_dir(&dir).map_err(|e| Error::from_io("run.output_dir", e))?;
            for entry in entries {
                let entry = entry.map_err(|e| Error::from_io("run.output_dir", e))?;
                let path = entry.path();
                let file_type = entry
                    .file_type()
                    .map_err(|e| Error::from_io("run.output_dir", e))?;
                if file_type.is_dir() {
                    stack.push(path);
                } else {
                    let relative = path.strip_prefix(root).map_err(|_| {
                        Error::invariant("run.output_escape", "an output left the action root")
                    })?;
                    out.push(RelPath::parse(
                        relative.to_string_lossy().replace('\\', "/"),
                    )?);
                }
            }
        }
        return Ok(());
    }
    out.push(rel.clone());
    Ok(())
}

fn store_manifest(cas: &Cas<'_>, entries: &mut [serde_json::Value]) -> Result<TreeHash> {
    entries.sort_by(|a, b| {
        let left = a.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let right = b.get("path").and_then(|v| v.as_str()).unwrap_or("");
        left.as_bytes().cmp(right.as_bytes())
    });
    let manifest = canonical_json(&json!({"v": 1, "entries": entries}))?;
    cas.put_tree(&manifest)
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}
