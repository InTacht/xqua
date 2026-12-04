//! The per-checkout cargo build dir (`CARGO_BUILD_BUILD_DIR`), its rank 27
//! lock, its owner sidecar, the changed-checksum reset, and the gate
//! fingerprint rule.
//!
//! One checkout owns one build dir per toolchain, target, and flags digest;
//! no other checkout ever uses it. Dev runs hold the lock shared and accept
//! cargo's mtime freshness exactly as plain cargo does. Gate runs hold it
//! exclusive and remove every path-package fingerprint first, so gate evidence
//! never rests on an mtime comparison for workspace code. If the fingerprint
//! layout is not recognized the gate starts from a fresh empty build dir;
//! never a silent skip.
//!
//! `ceiling: registry deps recompile per checkout, revisit: build engine slice`;
//! `ceiling: dev runs use cargo mtime freshness, revisit: build engine slice`.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use xqua_cas::canonical_json;
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, LockHandle, LockMode, Result, atomic_write, lock_with};

use crate::{Note, Plan, trash};

/// The owner sidecar, rewritten atomically before and after each run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Owner {
    pub(crate) v: u32,
    pub(crate) checkout_id: String,
    pub(crate) root: String,
    pub(crate) session: Option<String>,
    pub(crate) toolchain_id: String,
    pub(crate) target: String,
    pub(crate) last_used_ms: u64,
    pub(crate) bytes: u64,
    pub(crate) packages: BTreeMap<String, String>,
}

pub(crate) fn owner_path(home: &Home, buildkey: &str) -> PathBuf {
    home.path("build/cargo/owners")
        .join(format!("{buildkey}.json"))
}

pub(crate) fn read_owner(host: &Host<'_>, home: &Home, buildkey: &str) -> Option<Owner> {
    let bytes = host.fs.read(&owner_path(home, buildkey)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub(crate) fn write_owner(
    host: &Host<'_>,
    home: &Home,
    buildkey: &str,
    owner: &Owner,
) -> Result<()> {
    let body = canonical_json(owner)?;
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &owner_path(home, buildkey),
        &body,
        FileMode::Private,
    )
    .map_err(|e| Error::from_io("build.owner_write", e))
}

/// Locked build dir plus what preparing it did.
pub(crate) struct BuildHold {
    /// Held for its drop; never read.
    pub(crate) _lock: Box<dyn LockHandle>,
    /// Path-package fingerprint entries removed by a gate run.
    pub(crate) fingerprints_removed: usize,
}

/// True when a shared `<name> <version>` has a different checksum now.
fn checksum_changed(owner: &Owner, packages: &BTreeMap<String, String>) -> bool {
    owner
        .packages
        .iter()
        .any(|(id, checksum)| packages.get(id).is_some_and(|now| now != checksum))
}

/// Lock the build dir (shared for dev, exclusive for a gate), reset it on a
/// changed registry checksum, apply the gate fingerprint rule, and record the
/// current packages in the owner file.
pub(crate) fn prepare(
    host: &Host<'_>,
    home: &Home,
    plan: &Plan,
    notes: &mut Vec<Note>,
) -> Result<BuildHold> {
    let lock_path = crate::build_lock_path(home, &plan.buildkey);
    let mode = if plan.is_gate() {
        LockMode::Exclusive
    } else {
        LockMode::Shared
    };
    let take = |mode: LockMode| {
        lock_with(
            host.fs,
            &lock_path,
            mode,
            home.lock_deadline_ns(),
            host.clock,
        )
    };
    let mut handle = take(mode)?;
    let needs_reset = |host: &Host<'_>| {
        read_owner(host, home, &plan.buildkey)
            .is_some_and(|owner| checksum_changed(&owner, &plan.packages))
    };
    if needs_reset(host) {
        if mode == LockMode::Shared {
            handle
                .release()
                .map_err(|e| Error::from_io("lock.failure", e))?;
            drop(handle);
            let exclusive = take(LockMode::Exclusive)?;
            if needs_reset(host) {
                reset(host, home, plan, notes, "checksum_changed")?;
            }
            drop(exclusive);
            handle = take(LockMode::Shared)?;
        } else {
            reset(host, home, plan, notes, "checksum_changed")?;
        }
    }
    let fingerprints_removed = if plan.is_gate() {
        match invalidate_path_fingerprints(&plan.build_dir, &plan.path_packages)? {
            Fingerprints::Removed(count) => count,
            Fingerprints::Empty => 0,
            Fingerprints::Unrecognized => {
                reset(host, home, plan, notes, "fingerprint_layout")?;
                0
            }
        }
    } else {
        0
    };
    let previous = read_owner(host, home, &plan.buildkey);
    write_owner(
        host,
        home,
        &plan.buildkey,
        &Owner {
            v: 1,
            checkout_id: plan.ctx.checkout_id.clone(),
            root: plan.ctx.root.to_string_lossy().into_owned(),
            session: plan.ctx.session.clone(),
            toolchain_id: plan.toolchain.identity.id.clone(),
            target: plan.target.clone(),
            last_used_ms: host.clock.wall_ms(),
            bytes: previous.map(|owner| owner.bytes).unwrap_or(0),
            packages: plan.packages.clone(),
        },
    )?;
    Ok(BuildHold {
        _lock: handle,
        fingerprints_removed,
    })
}

fn reset(
    host: &Host<'_>,
    home: &Home,
    plan: &Plan,
    notes: &mut Vec<Note>,
    reason: &str,
) -> Result<()> {
    trash::trash(
        host,
        home,
        &plan.build_dir,
        &format!("build-{}", plan.buildkey),
    )?;
    let _ = host.fs.remove_file(&owner_path(home, &plan.buildkey));
    notes.push(Note {
        kind: "build.dir_reset",
        data: json!({"buildkey": plan.buildkey, "reason": reason}),
    });
    Ok(())
}

/// What the gate fingerprint rule found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fingerprints {
    /// No build dir or an empty one: cargo compiles everything anyway.
    Empty,
    /// This many path-package fingerprint entries were removed.
    Removed(usize),
    /// Not the layout probed on cargo 1.97.1: the build dir has content but
    /// no `.fingerprint` dir, a `.fingerprint` entry is not a
    /// `<name>-<16 hex>` directory, or a `.fingerprint` dir has no entry for
    /// a known path package. Nothing was removed; the gate resets the dir.
    Unrecognized,
}

/// The `<name>` of a `<name>-<16 hex>` entry, the probed layout.
fn entry_package(entry: &str) -> Option<&str> {
    let (name, hash) = entry.rsplit_once('-')?;
    (!name.is_empty() && hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(name)
}

/// Remove every `<name>-<16 hex>` entry for a path package from each
/// `.fingerprint` directory at depth 3 or less under `build_dir`, including
/// the `<triple>/debug/.fingerprint` dirs of a `--target` build. Every
/// `.fingerprint` dir is checked before anything is removed: any entry of an
/// unknown shape, or a path package without an entry in a `.fingerprint` dir
/// that exists, is `Unrecognized`, so a layout change can never leave a stale
/// path-package fingerprint behind. A build that covered only some path
/// packages (`-p`, or the host dir of a `--target` build) therefore resets
/// too; that costs a rebuild, never soundness.
pub(crate) fn invalidate_path_fingerprints(
    build_dir: &Path,
    names: &[String],
) -> Result<Fingerprints> {
    let io = |e: std::io::Error| Error::from_io("build.fingerprint", e);
    let entries = match std::fs::read_dir(build_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Fingerprints::Empty),
        Err(e) => return Err(io(e)),
    };
    if entries.count() == 0 {
        return Ok(Fingerprints::Empty);
    }
    let mut fingerprint_dirs = Vec::new();
    let mut stack = vec![(build_dir.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        for entry in std::fs::read_dir(&dir).map_err(io)? {
            let entry = entry.map_err(io)?;
            if !entry.file_type().map_err(io)?.is_dir() {
                continue;
            }
            let path = entry.path();
            if entry.file_name() == ".fingerprint" {
                fingerprint_dirs.push(path);
            } else if depth + 1 < 3 {
                stack.push((path, depth + 1));
            }
        }
    }
    if fingerprint_dirs.is_empty() {
        return Ok(Fingerprints::Unrecognized);
    }
    let mut doomed = Vec::new();
    for dir in &fingerprint_dirs {
        let mut seen = vec![false; names.len()];
        for entry in std::fs::read_dir(dir).map_err(io)? {
            let entry = entry.map_err(io)?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str().and_then(entry_package) else {
                return Ok(Fingerprints::Unrecognized);
            };
            if !entry.file_type().map_err(io)?.is_dir() {
                return Ok(Fingerprints::Unrecognized);
            }
            if let Some(index) = names.iter().position(|known| known == name) {
                seen[index] = true;
                doomed.push(entry.path());
            }
        }
        if seen.contains(&false) {
            return Ok(Fingerprints::Unrecognized);
        }
    }
    for path in &doomed {
        std::fs::remove_dir_all(path).map_err(io)?;
    }
    Ok(Fingerprints::Removed(doomed.len()))
}

/// Summed size of regular files under `dir`.
pub(crate) fn tree_bytes(dir: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total += meta.len();
            }
        }
    }
    total
}
