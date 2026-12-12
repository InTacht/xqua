//! Bridge directories leave through `state/trash/build/<wall ms>-<label>` and
//! are deleted once older than the GC grace window. The wall time is in the
//! name because a rename keeps the directory's own mtime.
//!
//! `ceiling: std remove_dir_all outside the Fs seam, revisit: when the seam
//! gains directory removal` (shared with `xqua-fetch`).

use std::path::{Path, PathBuf};

use xqua_home::Home;
use xqua_os::{Error, Host, Result};

pub(crate) fn trash_root(home: &Home) -> PathBuf {
    home.path("state/trash/build")
}

/// Summed size of regular files under `path` (symlinks not followed).
pub fn tree_bytes(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return if meta.file_type().is_symlink() {
            0
        } else {
            meta.len()
        };
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(next) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&next) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                stack.push(entry.path());
            } else if !kind.is_symlink()
                && let Ok(m) = entry.metadata()
            {
                total += m.len();
            }
        }
    }
    total
}

/// Move `path` into the bridge trash and return the staged trash path, or
/// `None` if `path` did not exist.
pub fn trash_now(
    host: &Host<'_>,
    home: &Home,
    path: &Path,
    label: &str,
) -> Result<Option<PathBuf>> {
    if host.fs.metadata(path).is_err() {
        return Ok(None);
    }
    host.barrier()?;
    let root = trash_root(home);
    host.fs
        .create_dir_all(&root)
        .map_err(|e| Error::from_io("build.trash", e))?;
    let stamp = xqua_os::random_16_hex().map_err(|e| Error::from_io("build.trash", e))?;
    let dst = root.join(format!("{}-{label}-{}", host.clock.wall_ms(), &stamp[..8]));
    host.fs
        .rename(path, &dst)
        .map_err(|e| Error::from_io("build.trash", e))?;
    Ok(Some(dst))
}

/// Move `path` into the bridge trash. A missing path is success.
pub(crate) fn trash(host: &Host<'_>, home: &Home, path: &Path, label: &str) -> Result<()> {
    trash_now(host, home, path, label).map(|_| ())
}

/// Delete trashed bridge entries older than `grace_ms`. Returns `(count, bytes)`.
pub fn purge_trash(
    host: &Host<'_>,
    home: &Home,
    grace_ms: u64,
    dry_run: bool,
) -> Result<(usize, u64)> {
    let root = trash_root(home);
    let Ok(entries) = host.fs.read_dir(&root) else {
        return Ok((0, 0));
    };
    let now = host.clock.wall_ms();
    let mut removed = 0usize;
    let mut bytes = 0u64;
    for entry in entries {
        let Some(ms) = entry
            .name
            .split('-')
            .next()
            .and_then(|stamp| stamp.parse::<u64>().ok())
        else {
            continue;
        };
        if now.saturating_sub(ms) < grace_ms {
            continue;
        }
        let path = root.join(&entry.name);
        if !path.starts_with(&root) {
            continue;
        }
        bytes = bytes.saturating_add(tree_bytes(&path));
        removed += 1;
        if !dry_run {
            host.barrier()?;
            remove_tree(&path);
        }
    }
    Ok((removed, bytes))
}

/// Delete trashed bridge entries older than `grace_ms`. Read-only vendor trees
/// are made writable first.
pub(crate) fn purge(host: &Host<'_>, home: &Home, grace_ms: u64) -> Result<()> {
    purge_trash(host, home, grace_ms, false).map(|_| ())
}

/// Make a tree owner-writable and remove it. Errors are ignored: a leftover is
/// retried on the next pass.
pub fn remove_tree(path: &Path) {
    make_writable(path);
    if path.is_dir() {
        let _ = std::fs::remove_dir_all(path);
    } else {
        let _ = std::fs::remove_file(path);
    }
}

fn make_writable(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if !meta.is_dir() {
        #[cfg(windows)]
        {
            let mut permissions = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            let _ = std::fs::set_permissions(path, permissions);
        }
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() | 0o700;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let mut permissions = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        let _ = std::fs::set_permissions(path, permissions);
    }
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            make_writable(&entry.path());
        }
    }
}
