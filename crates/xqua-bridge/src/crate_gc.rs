//! Removal of crate directories. A crate leaves `build/vendor/c` only when its
//! tree is in no `vendor-*` root. Rank 20 is held meanwhile, and such a root
//! goes only under the exclusive rank 21 lock of its set, so a crate that a
//! run holds always stays.

use std::{collections::BTreeSet, path::PathBuf};

use serde_json::{Value, json};
use xqua_cas::RootsGuard;
use xqua_home::Home;
use xqua_os::{Host, LockMode, Result, try_lock_with};

use crate::{crate_dir, trash};

/// Name prefix of a staged crate below `build/vendor/staging`.
pub(crate) const STAGE_PREFIX: &str = "c-";

fn measure_path(home: &Home) -> PathBuf {
    home.path("build/vendor/crates.measured")
}

/// Drop the measured size, because a crate is about to be added or removed.
pub(crate) fn forget_measure(host: &Host<'_>, home: &Home) {
    let _ = host.fs.remove_file(&measure_path(home));
}

/// The size measured last, unless that was `interval_secs` ago or a crate was
/// added or removed since.
fn recorded_bytes(host: &Host<'_>, home: &Home, interval_secs: u64) -> Option<u64> {
    let bytes = host.fs.read(&measure_path(home)).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let at = value.get("measured_ms")?.as_u64()?;
    let age = host.clock.wall_ms().checked_sub(at)?;
    if age >= interval_secs.saturating_mul(1000) {
        return None;
    }
    value.get("bytes")?.as_u64()
}

/// True when [`crates_bytes`] would read the crate directories.
pub(crate) fn measure_due(host: &Host<'_>, home: &Home, interval_secs: u64) -> bool {
    recorded_bytes(host, home, interval_secs).is_none()
        && host.fs.metadata(&crate_dir::crates_root(home)).is_ok()
}

/// The bytes of all crate directories. A warm run takes the recorded size, so
/// it does not read them; `now` measures in any case.
pub(crate) fn crates_bytes(host: &Host<'_>, home: &Home, interval_secs: u64, now: bool) -> u64 {
    if let Some(bytes) = recorded_bytes(host, home, interval_secs)
        && !now
    {
        return bytes;
    }
    if host.fs.metadata(&crate_dir::crates_root(home)).is_err() {
        return 0;
    }
    let bytes = measure(host, home);
    let body = json!({"measured_ms": host.clock.wall_ms(), "bytes": bytes}).to_string();
    let _ = xqua_os::replace_unsynced(
        host.raw_fs(),
        &home.cas_tmp(),
        &measure_path(home),
        body.as_bytes(),
    );
    bytes
}

/// The bytes of all crate directories, read from their markers now.
pub(crate) fn measure(host: &Host<'_>, home: &Home) -> u64 {
    let root = crate_dir::crates_root(home);
    ids(host, home)
        .iter()
        .filter_map(|id| crate_dir::read_marker(host, &root.join(id), id))
        .map(|facts| facts.bytes)
        .sum()
}

fn ids(host: &Host<'_>, home: &Home) -> Vec<String> {
    host.fs
        .read_dir(&crate_dir::crates_root(home))
        .map(|entries| {
            entries
                .into_iter()
                .filter(|entry| entry.is_dir && crate_dir::is_id(&entry.name))
                .map(|entry| entry.name)
                .collect()
        })
        .unwrap_or_default()
}

/// Move every crate whose tree is in no `vendor-*` root to the trash, and
/// return where each went. `roots` proves that rank 20 is held.
///
/// `ceiling: a crate directory whose marker was edited names no tree to look
/// up, so it stays until a run repairs it, revisit: if such directories pile up`.
pub(crate) fn sweep(
    host: &Host<'_>,
    home: &Home,
    roots: &RootsGuard<'_>,
) -> Result<Vec<(PathBuf, u64)>> {
    let mut live = BTreeSet::new();
    for root in roots.list_with_prefix("vendor-")? {
        // An unreadable root protects trees that nobody can name.
        let Ok(keys) = roots.keys(&root) else {
            return Ok(Vec::new());
        };
        live.extend(keys);
    }
    let top = crate_dir::crates_root(home);
    let mut gone = Vec::new();
    for id in ids(host, home) {
        let dir = top.join(&id);
        let Some(facts) = crate_dir::read_marker(host, &dir, &id) else {
            continue;
        };
        if live.contains(&facts.tree) {
            continue;
        }
        if let Some(trashed) = trash::trash_now(host, home, &dir, &format!("crate-{id}"))? {
            gone.push((trashed, facts.bytes));
        }
    }
    if !gone.is_empty() {
        forget_measure(host, home);
    }
    Ok(gone)
}

/// Remove staged crates of dead runs, unless a run uses crates now.
pub(crate) fn clean_staging(host: &Host<'_>, home: &Home) -> Result<()> {
    if staged(host, home).is_empty() {
        return Ok(());
    }
    let path = crate_dir::crates_lock_path(home);
    let Some(lock) = try_lock_with(host.fs, &path, LockMode::Exclusive)? else {
        return Ok(());
    };
    remove_staging(host, home)?;
    drop(lock);
    Ok(())
}

fn staged(host: &Host<'_>, home: &Home) -> Vec<PathBuf> {
    let dir = home.path("build/vendor/staging");
    host.fs
        .read_dir(&dir)
        .map(|entries| {
            entries
                .into_iter()
                .filter(|entry| entry.name.starts_with(STAGE_PREFIX))
                .map(|entry| dir.join(entry.name))
                .collect()
        })
        .unwrap_or_default()
}

/// Remove every staged crate. The caller holds rank 16 exclusive, so no run
/// that writes one is alive.
pub(crate) fn remove_staging(host: &Host<'_>, home: &Home) -> Result<()> {
    let staged = staged(host, home);
    if !staged.is_empty() {
        host.barrier()?;
    }
    for dir in staged {
        trash::remove_tree(&dir);
    }
    Ok(())
}
