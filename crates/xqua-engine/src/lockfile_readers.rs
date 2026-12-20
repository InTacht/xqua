//! Workspace `Cargo.lock` ReadPatch reader cache for `--affected` C1 guarding.
//!
//! When a workspace unit's `ReadPatch` records reading `Cargo.lock`, we persist
//! the workspace member name under `build/engine/cfg/lockfile-readers-<hex>.json`
//! so subsequent `xqua check|clippy|lint|fix --affected` runs widen instead of
//! narrowing across a `Cargo.lock` delta.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use xqua_cas::hash::{hash, hex_encode};
use xqua_home::Home;
use xqua_os::{Host, Result, atomic_write_mode, simplify_windows_verbatim};

/// Compute the persistent file path recording `Cargo.lock` readers for `workspace_root`.
fn lockfile_readers_path(host: &Host<'_>, home: &Home, workspace_root: &Path) -> PathBuf {
    let canonical = simplify_windows_verbatim(
        host.fs
            .canonicalize(workspace_root)
            .unwrap_or_else(|_| workspace_root.to_path_buf()),
    );
    let root_str = canonical.to_string_lossy();
    let digest = hash("xqua/lockfile-readers/v1", &[root_str.as_bytes()]);
    home.path("build/engine/cfg")
        .join(format!("lockfile-readers-{}.json", hex_encode(&digest)))
}

/// Read the sorted list of workspace member names observed reading `Cargo.lock`.
///
/// Best-effort read: returns an empty list on missing or malformed cache files.
pub fn workspace_lockfile_readers(
    host: &Host<'_>,
    home: &Home,
    workspace_root: &Path,
) -> Vec<String> {
    let path = lockfile_readers_path(host, home, workspace_root);
    let Ok(bytes) = host.fs.read(&path) else {
        return Vec::new();
    };
    serde_json::from_slice::<Vec<String>>(&bytes).unwrap_or_default()
}

/// Merge `readers` into the workspace's recorded `Cargo.lock` reader set.
///
/// Returns `Ok(false)` with zero disk I/O when `readers` is empty or already
/// recorded.
pub fn record_workspace_lockfile_readers(
    host: &Host<'_>,
    home: &Home,
    workspace_root: &Path,
    readers: &BTreeSet<String>,
) -> Result<bool> {
    if readers.is_empty() {
        return Ok(false);
    }
    let mut merged: BTreeSet<String> = workspace_lockfile_readers(host, home, workspace_root)
        .into_iter()
        .collect();
    let before_len = merged.len();
    for reader in readers {
        merged.insert(reader.clone());
    }
    if merged.len() == before_len {
        return Ok(false);
    }
    let sorted: Vec<&str> = merged.iter().map(String::as_str).collect();
    let bytes = serde_json::to_vec(&sorted).map_err(|e| {
        xqua_os::Error::operational("engine.lockfile_readers_encode", e.to_string())
    })?;
    let path = lockfile_readers_path(host, home, workspace_root);
    atomic_write_mode(host.fs, &home.cas_tmp(), &path, &bytes, 0o644)
        .map_err(|e| xqua_os::Error::from_io("engine.lockfile_readers_write", e))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn temp_home(tag: &str) -> (PathBuf, Home) {
        let dir = xqua_test_support::scratch(tag);
        let _ = std::fs::remove_dir_all(&dir);
        let home_dir = dir.join("home");
        let host = Host::real();
        let env = xqua_home::MapEnv::new().with_var("XQUA_HOME", home_dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("resolve home");
        home.ensure(&host).expect("ensure home");
        (dir, home)
    }

    #[test]
    fn test_record_and_read_workspace_lockfile_readers() {
        let (dir, home) = temp_home("lockfile-readers");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).expect("ws dir");
        let host = Host::real();

        assert!(workspace_lockfile_readers(&host, &home, &ws).is_empty());

        let empty = BTreeSet::new();
        assert!(
            !record_workspace_lockfile_readers(&host, &home, &ws, &empty).expect("empty no-op")
        );
        assert!(!lockfile_readers_path(&host, &home, &ws).exists());

        let first = BTreeSet::from(["beta".to_string(), "alpha".to_string()]);
        assert!(record_workspace_lockfile_readers(&host, &home, &ws, &first).expect("first write"));
        assert_eq!(
            workspace_lockfile_readers(&host, &home, &ws),
            vec!["alpha".to_string(), "beta".to_string()]
        );

        assert!(
            !record_workspace_lockfile_readers(&host, &home, &ws, &first)
                .expect("idempotent second write")
        );

        let extra = BTreeSet::from(["beta".to_string(), "gamma".to_string()]);
        assert!(record_workspace_lockfile_readers(&host, &home, &ws, &extra).expect("merge write"));
        assert_eq!(
            workspace_lockfile_readers(&host, &home, &ws),
            vec!["alpha".to_string(), "beta".to_string(), "gamma".to_string()]
        );
    }
}
