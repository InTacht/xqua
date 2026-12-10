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

/// Move `path` into the bridge trash. A missing path is success.
pub(crate) fn trash(host: &Host<'_>, home: &Home, path: &Path, label: &str) -> Result<()> {
    if host.fs.metadata(path).is_err() {
        return Ok(());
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
        .map_err(|e| Error::from_io("build.trash", e))
}

/// Delete trashed bridge entries older than `grace_ms`. Read-only vendor trees
/// are made writable first.
pub(crate) fn purge(host: &Host<'_>, home: &Home, grace_ms: u64) -> Result<()> {
    let root = trash_root(home);
    let Ok(entries) = host.fs.read_dir(&root) else {
        return Ok(());
    };
    let now = host.clock.wall_ms();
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
        host.barrier()?;
        remove_tree(&path);
    }
    Ok(())
}

/// Make a tree owner-writable and remove it. Errors are ignored: a leftover is
/// retried on the next pass.
pub(crate) fn remove_tree(path: &Path) {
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
