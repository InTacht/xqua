//! Engine GC, called with no lock held, before ranks 20 and 21:
//! (1) engine dirs whose root is gone, then over `engine_dir_budget_bytes`
//! least recently used first; (1b) the shared store GC (ranks
//! 19 and 23 released at its end, then its trash deleted); (2) the bridge GC
//! for bridge build dirs and vendor dirs; (3) the joint ceiling over engine,
//! bridge, and shared bytes, which leaves the shared store half of the limit;
//! (4) low disk: the incremental folders of the pending engine dir (rank 26, released
//! before the next step), then `build.disk_full`. Steps 3 and 4 evict engine dirs
//! (rank 26 each) before shared entries (a `23x` try). Busy means skip; the
//! pending enginekey is never a candidate.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use xqua_bridge::{Keep, Note, remove_tree, trash_now, tree_bytes};
use xqua_cas::Cas;
use xqua_home::{Config, Home};
use xqua_os::{Error, FileMode, Host, LockMode, Result, atomic_write};

use crate::{
    keys,
    plan::EnginePlan,
    receipt::{Owner, owner_path},
    shared::{self, Store},
};

/// Every engine dir's owner, least recently used first. Recency is the
/// later of `last_used_ms` and the file's mtime (a run that executed
/// nothing only refreshes the mtime). An unparsable owner file
/// (torn, empty) still names an eviction candidate: recency 0, bytes
/// re-walked, root unknown (`None`), never invisible.
fn owners(home: &Home) -> Vec<(String, Owner, Option<String>)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(home.path("build/engine/owners")) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(key) = name.strip_suffix(".json") else {
            continue;
        };
        let mtime_ms = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_millis() as u64);
        match std::fs::read(entry.path())
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Owner>(&bytes).ok())
        {
            Some(mut owner) => {
                owner.last_used_ms = owner.last_used_ms.max(mtime_ms);
                let root = Some(owner.root.clone());
                out.push((key.to_string(), owner, root));
            }
            None => {
                let dir = home.path("build/engine/dirs").join(key);
                let owner = Owner {
                    v: 1,
                    checkout_id: String::new(),
                    root: String::new(),
                    toolchain_id: String::new(),
                    target: String::new(),
                    last_used_ms: 0,
                    bytes: crate::receipt::tree_bytes(&dir),
                };
                out.push((key.to_string(), owner, None));
            }
        }
    }
    out.sort_by(|a, b| {
        a.1.last_used_ms
            .cmp(&b.1.last_used_ms)
            .then_with(|| a.0.cmp(&b.0))
    });
    out
}

/// Evict one engine dir under its own try-locked rank 26. False when busy.
fn evict(
    host: &Host<'_>,
    home: &Home,
    key: &str,
    reason: &str,
    notes: &mut Vec<Note>,
) -> Result<bool> {
    let lock = home.path("build/engine/locks").join(format!("{key}.lock"));
    let Some(guard) = xqua_os::try_lock_with(host.fs, &lock, LockMode::Exclusive)? else {
        return Ok(false);
    };
    host.barrier()?;
    let dir = home.path("build/engine/dirs").join(key);
    xqua_bridge::trash_dir(host, home, &dir, &format!("engine-{key}"))?;
    let _ = std::fs::remove_file(owner_path(home, key));
    drop(guard);
    notes.push(Note {
        kind: "build.evicted",
        data: json!({"kind": "engine", "enginekey": key, "reason": reason}),
    });
    Ok(true)
}

/// The engine preflight GC for `plan`.
pub fn preflight_gc(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    plan: &EnginePlan,
    config: &Config,
) -> Result<Vec<Note>> {
    collect(
        host,
        home,
        cas,
        &plan.enginekey,
        &plan.inputs.vendor_id,
        config,
    )
}

pub(crate) fn collect(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    pending: &str,
    vendor_id: &str,
    config: &Config,
) -> Result<Vec<Note>> {
    let mut notes = Vec::new();
    // (1) root gone, then the engine budget.
    let mut live: Vec<(String, Owner)> = Vec::new();
    for (key, owner, root) in owners(home) {
        if key != pending
            && root.is_some_and(|root| !std::path::Path::new(&root).exists())
            && evict(host, home, &key, "root_gone", &mut notes)?
        {
            continue;
        }
        live.push((key, owner));
    }
    let mut engine_bytes: u64 = live.iter().map(|(_, o)| o.bytes).sum();
    let evict_lru = |live: &mut Vec<(String, Owner)>,
                     engine_bytes: &mut u64,
                     notes: &mut Vec<Note>,
                     reason: &str,
                     done: &dyn Fn(u64) -> bool|
     -> Result<()> {
        let mut index = 0;
        while index < live.len() && !done(*engine_bytes) {
            if live[index].0 != pending && evict(host, home, &live[index].0, reason, notes)? {
                *engine_bytes = engine_bytes.saturating_sub(live[index].1.bytes);
                live.remove(index);
            } else {
                index += 1;
            }
        }
        Ok(())
    };
    let budget = config.effective_engine_dir_budget_bytes();
    evict_lru(
        &mut live,
        &mut engine_bytes,
        &mut notes,
        "over_budget",
        &|b| b <= budget,
    )?;
    // (1b) the shared store: entered by a 23x try, or forced.
    let store = Store::open(home)?;
    if let Some(hold) = shared::gc_enter(host, &store, config, &mut notes)? {
        let shared_budget = config.effective_shared_budget_bytes();
        let target_budget = if store.ledger_bytes().is_some_and(|b| b > shared_budget) {
            shared_budget.saturating_mul(85) / 100
        } else {
            shared_budget
        };
        shared::gc_passes(
            host,
            &store,
            &hold,
            target_budget,
            "over_budget",
            &mut notes,
        )?;
        drop(hold);
    }
    store.empty_trash(host)?;
    // (2) bridge build dirs and vendor dirs, their bridge budgets and locks.
    notes.extend(xqua_bridge::gc_preflight(
        host,
        home,
        cas,
        Keep {
            vendor_id: Some(vendor_id),
            buildkey: None,
            fail_on_low_disk: false,
        },
    )?);
    // (3) the joint ceiling: engine dirs, then shared entries. The pending
    // engine dir stays, so emptying the shared store may never reach the
    // ceiling: it keeps up to half of it. A store already that small is not
    // walked, so a run that stays over the ceiling is still a cheap no-op.
    let bridge_bytes = xqua_bridge::build_dir_bytes(host, home)?;
    let joint = config.effective_joint_dir_budget_bytes();
    // The ledger: the shared store's overshoot bound covers this ceiling too.
    let shared_bytes = store.ledger_bytes().unwrap_or_else(|| store.bytes());
    if engine_bytes
        .saturating_add(bridge_bytes)
        .saturating_add(shared_bytes)
        > joint
    {
        evict_lru(
            &mut live,
            &mut engine_bytes,
            &mut notes,
            "joint_budget",
            &|b| b.saturating_add(bridge_bytes).saturating_add(shared_bytes) <= joint,
        )?;
        let keep = joint
            .saturating_sub(engine_bytes.saturating_add(bridge_bytes))
            .max(joint / 2);
        if shared_bytes > keep
            && let Some(hold) = shared::gc_try(&store)?
        {
            shared::gc_evict(host, &store, &hold, "joint_budget", &mut notes, &|s| {
                s <= keep
            })?;
            drop(hold);
            store.empty_trash(host)?;
        }
    }
    // (4) low disk: 23x try first, engine dirs, then shared entries.
    let low = config.build_low_disk_bytes;
    let free = || xqua_os::free_bytes(home.root()).ok().flatten();
    if free().is_some_and(|f| f < low) {
        // The pending engine dir stays, but its incremental folders only save time.
        let lock = home
            .path("build/engine/locks")
            .join(format!("{pending}.lock"));
        let dir = home.path("build/engine/dirs").join(pending);
        if dir.is_dir()
            && let Some(guard) = xqua_os::try_lock_with(host.fs, &lock, LockMode::Exclusive)?
        {
            crate::generations::drop_incremental(host, &dir)?;
            drop(guard);
        }
        let hold = shared::gc_try(&store)?;
        evict_lru(
            &mut live,
            &mut engine_bytes,
            &mut notes,
            "low_disk",
            &|_| free().is_none_or(|f| f >= low),
        )?;
        if let Some(hold) = &hold {
            shared::gc_evict(host, &store, hold, "low_disk", &mut notes, &|_| {
                free().is_none_or(|f| f >= low)
            })?;
        }
        drop(hold);
        store.empty_trash(host)?;
    }
    if let Some(f) = free()
        && f < low
    {
        return Err(Error::operational(
            "build.disk_full",
            format!("{f} bytes free is under build.low_disk_bytes = {low} after eviction"),
        ));
    }
    let _ = clean_staged_scratch(host, home, config.gc_grace_secs, false)?;
    Ok(notes)
}

/// Scope for [`clean`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CleanScope {
    /// Clean caches belonging to one workspace checkout.
    Workspace { checkout_id: String, root: PathBuf },
    /// Clean caches across the entire xqua home.
    All,
}

/// Options for [`clean`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanOptions {
    pub scope: CleanScope,
    pub keep_latest: Option<usize>,
    pub dry_run: bool,
}

/// Per-area accounting from [`clean`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanAreaReport {
    pub removed: usize,
    pub bytes: u64,
    pub skipped_busy: usize,
}

/// Combined clean report for engine, shared store, bridge cargo, vendor, and JS caches.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanReport {
    pub engine: CleanAreaReport,
    pub shared: CleanAreaReport,
    pub cargo: CleanAreaReport,
    pub vendor: CleanAreaReport,
    /// `<home>/build/js/dirs` entries reclaimed for this scope.
    #[serde(default)]
    pub js_dirs: CleanAreaReport,
    /// `<home>/build/js/nm` trees reclaimed for this scope.
    #[serde(default)]
    pub js_nm: CleanAreaReport,
    /// `<home>/build/js/store` packages reclaimed by `xqua clean --all`.
    #[serde(default)]
    pub js_store: CleanAreaReport,
    /// `<home>/build/js/trash` entries reclaimed by `xqua clean --all`.
    #[serde(default)]
    pub js_trash: CleanAreaReport,
    /// `<home>/build/py/dirs` entries reclaimed for this scope.
    #[serde(default)]
    pub py_dirs: CleanAreaReport,
    /// `<home>/build/py/envs` trees reclaimed for this scope.
    #[serde(default)]
    pub py_envs: CleanAreaReport,
    /// `<home>/build/py/store` and unreferenced `store/pypi` trees.
    #[serde(default)]
    pub py_store: CleanAreaReport,
    /// `<home>/build/py/trash` entries reclaimed by `xqua clean --all`.
    #[serde(default)]
    pub py_trash: CleanAreaReport,
    /// `<home>/build/go/dirs` entries reclaimed for this scope.
    #[serde(default)]
    pub go_dirs: CleanAreaReport,
    /// `<home>/build/go/modcache` trees reclaimed for this scope.
    #[serde(default)]
    pub go_modcache: CleanAreaReport,
    /// `<home>/build/go/store` and unreferenced `store/go` trees.
    #[serde(default)]
    pub go_store: CleanAreaReport,
    /// `<home>/build/go/trash` entries reclaimed by `xqua clean --all`.
    #[serde(default)]
    pub go_trash: CleanAreaReport,
    /// `<home>/bridge-workspaces/<ws_key>` trees reclaimed by `xqua clean --all`.
    #[serde(default)]
    pub bridge_workspaces: CleanAreaReport,
    /// `<home>/build/scratch/staged/*` entries older than `gc.grace_secs`.
    #[serde(default)]
    pub staged_scratch: CleanAreaReport,
}

fn dir_mtime_ms(path: &Path) -> u64 {
    std::fs::symlink_metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_millis() as u64)
}

fn roots_match(host: &Host<'_>, owner_root: &str, scope_root: &Path) -> bool {
    if owner_root.is_empty() {
        return false;
    }
    let owner_path = Path::new(owner_root);
    if owner_path == scope_root {
        return true;
    }
    let a = host
        .fs
        .canonicalize(owner_path)
        .unwrap_or_else(|_| owner_path.to_path_buf());
    let b = host
        .fs
        .canonicalize(scope_root)
        .unwrap_or_else(|_| scope_root.to_path_buf());
    a == b
}

fn engine_clean_candidates(home: &Home) -> Vec<(String, Owner, bool)> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (key, owner, _) in owners(home) {
        seen.insert(key.clone());
        out.push((key, owner, true));
    }
    if let Ok(entries) = std::fs::read_dir(home.path("build/engine/dirs")) {
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let key = entry.file_name().to_string_lossy().into_owned();
            if seen.contains(&key) {
                continue;
            }
            let dir = entry.path();
            out.push((
                key,
                Owner {
                    v: 1,
                    checkout_id: String::new(),
                    root: String::new(),
                    toolchain_id: String::new(),
                    target: String::new(),
                    last_used_ms: dir_mtime_ms(&dir),
                    bytes: tree_bytes(&dir),
                },
                false,
            ));
        }
    }
    // Newest first.
    out.sort_by(|a, b| {
        b.1.last_used_ms
            .cmp(&a.1.last_used_ms)
            .then_with(|| a.0.cmp(&b.0))
    });
    out
}

fn evict_engine_dir_now(
    host: &Host<'_>,
    home: &Home,
    key: &str,
    dir: &Path,
    has_owner: bool,
    dry_run: bool,
) -> Result<(bool, bool, u64)> {
    let size = tree_bytes(dir);
    let owner_file = owner_path(home, key);
    if dry_run {
        let exists = dir.exists() || (has_owner && owner_file.exists());
        return Ok((exists, false, if exists { size } else { 0 }));
    }
    let lock = home.path("build/engine/locks").join(format!("{key}.lock"));
    let Some(guard) = xqua_os::try_lock_with(host.fs, &lock, LockMode::Exclusive)? else {
        return Ok((false, true, 0));
    };
    let trashed = trash_now(host, home, dir, &format!("engine-{key}"))?;
    let owner_existed = owner_file.exists();
    let _ = std::fs::remove_file(&owner_file);
    drop(guard);
    let had_dir = trashed.is_some();
    if let Some(trashed) = trashed {
        remove_tree(&trashed);
    }
    let removed = had_dir || owner_existed;
    Ok((removed, false, if removed { size } else { 0 }))
}

fn shared_total_bytes(root: &Path) -> u64 {
    ["u", "r", "tmp", "scratch", "trash"]
        .into_iter()
        .map(|sub| tree_bytes(&root.join(sub)))
        .sum()
}

/// Clean engine dirs, shared build store, bridge build dirs, and vendor dirs
/// according to `options`. Busy locks are skipped rather than blocking.
pub fn clean(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &CleanOptions,
) -> Result<CleanReport> {
    let mut report = CleanReport::default();
    let home_config = if matches!(options.scope, CleanScope::All) {
        Some(home.config(host)?)
    } else {
        None
    };

    // 1. Shared store (home-wide only).
    if matches!(options.scope, CleanScope::All) {
        let shared_root = home.path("build/shared");
        let budget = if options.keep_latest.is_some_and(|n| n > 0) {
            home_config
                .as_ref()
                .expect("home_config")
                .effective_shared_budget_bytes()
        } else {
            0
        };
        if options.dry_run {
            let (removed, bytes) = shared::preview_clean(&shared_root, budget);
            report.shared.removed = removed;
            report.shared.bytes = bytes;
        } else if shared_root.exists() {
            let store = Store::open(home)?;
            let before = shared_total_bytes(&shared_root);
            if let Some(hold) = shared::gc_try(&store)? {
                let mut gc_notes = Vec::new();
                shared::gc_passes(host, &store, &hold, budget, "clean", &mut gc_notes)?;
                drop(hold);
                store.empty_trash(host)?;
                let after = shared_total_bytes(&shared_root);
                report.shared.removed = gc_notes.len();
                report.shared.bytes = before.saturating_sub(after);
            } else {
                report.shared.skipped_busy += 1;
            }
        }
    }

    // 2. Engine dirs.
    let candidates = engine_clean_candidates(home);
    let in_scope = |owner: &Owner| -> bool {
        match &options.scope {
            CleanScope::All => true,
            CleanScope::Workspace { checkout_id, root } => {
                (!owner.checkout_id.is_empty() && owner.checkout_id == *checkout_id)
                    || roots_match(host, &owner.root, root)
            }
        }
    };
    let matching: Vec<(String, Owner, bool)> = candidates
        .into_iter()
        .filter(|(_, owner, _)| in_scope(owner))
        .collect();

    let evict_all_matching = options.keep_latest.is_none_or(|n| n == 0);
    for (idx, (key, mut owner, has_owner)) in matching.into_iter().enumerate() {
        let dir = home.path("build/engine/dirs").join(&key);
        let should_evict_whole = evict_all_matching
            || match (&options.scope, options.keep_latest) {
                (CleanScope::All, Some(n)) => idx >= n,
                _ => false,
            };
        if should_evict_whole {
            let (removed, busy, bytes) =
                evict_engine_dir_now(host, home, &key, &dir, has_owner, options.dry_run)?;
            if busy {
                report.engine.skipped_busy += 1;
            } else if removed {
                report.engine.removed += 1;
                report.engine.bytes = report.engine.bytes.saturating_add(bytes);
            }
            continue;
        }
        let Some(keep_n) = options.keep_latest else {
            continue;
        };
        if keep_n == 0 || !dir.is_dir() {
            continue;
        }
        if options.dry_run {
            let prune = crate::generations::prune_engine_dir(host, home, &dir, keep_n, true)?;
            report.engine.removed += prune.removed;
            report.engine.bytes = report.engine.bytes.saturating_add(prune.bytes);
        } else {
            let lock = home.path("build/engine/locks").join(format!("{key}.lock"));
            let Some(guard) = xqua_os::try_lock_with(host.fs, &lock, LockMode::Exclusive)? else {
                report.engine.skipped_busy += 1;
                continue;
            };
            let prune = crate::generations::prune_engine_dir(host, home, &dir, keep_n, false)?;
            if prune.removed > 0 && has_owner {
                owner.bytes = tree_bytes(&dir);
                let _ = atomic_write(
                    host.fs,
                    &home.cas_tmp(),
                    &owner_path(home, &key),
                    &keys::canon(&owner),
                    FileMode::Private,
                );
            }
            drop(guard);
            report.engine.removed += prune.removed;
            report.engine.bytes = report.engine.bytes.saturating_add(prune.bytes);
        }
    }

    // 3. Bridge cargo dirs + vendor dirs.
    let scope_ref = match &options.scope {
        CleanScope::All => None,
        CleanScope::Workspace { checkout_id, root } => Some((checkout_id.as_str(), root.as_path())),
    };
    let bridge = xqua_bridge::clean_bridge(
        host,
        home,
        cas,
        scope_ref,
        options.keep_latest,
        options.dry_run,
    )?;
    report.cargo = CleanAreaReport {
        removed: bridge.cargo.removed,
        bytes: bridge.cargo.bytes,
        skipped_busy: bridge.cargo.skipped_busy,
    };
    report.vendor = CleanAreaReport {
        removed: bridge.vendor.removed,
        bytes: bridge.vendor.bytes,
        skipped_busy: bridge.vendor.skipped_busy,
    };

    clean_js(host, home, options, &mut report)?;
    clean_py(host, home, options, &mut report)?;
    clean_go(host, home, options, &mut report)?;
    clean_bridge_workspaces(host, home, cas, options, &mut report)?;
    if let Some(cfg) = &home_config {
        report.staged_scratch =
            clean_staged_scratch(host, home, cfg.gc_grace_secs, options.dry_run)?;
    }

    Ok(report)
}

fn staged_action_key(entry_name: &str) -> Option<&str> {
    let (action_key, rand) = entry_name.rsplit_once('-')?;
    if action_key.is_empty()
        || rand.is_empty()
        || action_key == "."
        || action_key == ".."
        || action_key.contains(['/', '\\'])
    {
        return None;
    }
    Some(action_key)
}

fn chmod_staged_writable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.is_dir() {
            let mode = meta.permissions().mode() | 0o700;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
            if let Ok(entries) = std::fs::read_dir(path) {
                for entry in entries.flatten() {
                    chmod_staged_writable(&entry.path());
                }
            }
        } else if meta.is_file() && meta.nlink() == 1 {
            let mode = meta.permissions().mode() | 0o600;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Sweep stale `<home>/build/scratch/staged/<action_key>-<rand16>` directories
/// older than `grace_secs`, skipping any whose rank-28 action lock is busy.
fn clean_staged_scratch(
    host: &Host<'_>,
    home: &Home,
    grace_secs: u64,
    dry_run: bool,
) -> Result<CleanAreaReport> {
    let mut area = CleanAreaReport::default();
    let root = home.path("build/scratch/staged");
    let Ok(entries) = std::fs::read_dir(&root) else {
        return Ok(area);
    };
    let grace_ms = grace_secs.saturating_mul(1000);
    let now_ms = host.clock.wall_ms();
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            names.push(name);
        }
    }
    names.sort();
    for name in names {
        let Some(action_key) = staged_action_key(&name) else {
            continue;
        };
        let dir = root.join(&name);
        let mtime_ms = dir_mtime_ms(&dir);
        if now_ms.saturating_sub(mtime_ms) < grace_ms {
            continue;
        }
        let lock_path = home.path("build/actions").join(action_key).join("lock");
        let guard = if lock_path.exists() {
            match xqua_os::try_lock_with(host.fs, &lock_path, LockMode::Exclusive)? {
                Some(guard) => Some(guard),
                None => {
                    area.skipped_busy += 1;
                    continue;
                }
            }
        } else {
            None
        };
        let bytes = tree_bytes(&dir);
        if !dry_run {
            host.barrier()?;
            chmod_staged_writable(&dir);
            remove_tree(&dir);
        }
        drop(guard);
        area.removed += 1;
        area.bytes = area.bytes.saturating_add(bytes);
    }
    Ok(area)
}

/// Reclaim `<home>/bridge-workspaces/<ws_key>` for `xqua clean --all`.
///
/// Each rank-17 `bridge-workspaces/locks/<ws_key>.lock` is try-locked alone
/// and dropped before the next workspace is probed. A busy lock increments
/// `skipped_busy` and leaves that workspace and its `bridge-ws-<ws_key>` GC
/// root in place. After the directory is removed and the guard is dropped,
/// `cas.release` drops the root.
fn clean_bridge_workspaces(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &CleanOptions,
    report: &mut CleanReport,
) -> Result<()> {
    if !matches!(options.scope, CleanScope::All) {
        return Ok(());
    }
    let root = home.path("bridge-workspaces");
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "locks" || !xqua_cas::hash::is_hex64(&name) {
                continue;
            }
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                names.push(name);
            }
        }
    }
    names.sort();
    if names.is_empty() {
        return Ok(());
    }
    let locks = home.path("bridge-workspaces/locks");
    host.fs
        .create_dir_all(&locks)
        .map_err(|e| Error::from_io("clean.bridge_lock", e))?;
    for ws_key in names {
        let dir = root.join(&ws_key);
        let bytes = tree_bytes(&dir);
        let lock = locks.join(format!("{ws_key}.lock"));
        let Some(guard) = xqua_os::try_lock_with(host.fs, &lock, LockMode::Exclusive)? else {
            report.bridge_workspaces.skipped_busy += 1;
            continue;
        };
        if options.dry_run {
            drop(guard);
            report.bridge_workspaces.removed += 1;
            report.bridge_workspaces.bytes = report.bridge_workspaces.bytes.saturating_add(bytes);
            continue;
        }
        let trashed = trash_now(host, home, &dir, &format!("bridge-ws-{ws_key}"))?;
        drop(guard);
        let had_dir = trashed.is_some();
        if let Some(trashed) = trashed {
            remove_tree(&trashed);
        }
        let root_id = xqua_cas::RootId::parse(format!("bridge-ws-{ws_key}"))?;
        match cas.release(&root_id) {
            Ok(()) => {}
            Err(err) if err.code == "cas.no_root" => {}
            Err(err) => return Err(err),
        }
        if had_dir {
            report.bridge_workspaces.removed += 1;
            report.bridge_workspaces.bytes = report.bridge_workspaces.bytes.saturating_add(bytes);
        }
    }
    Ok(())
}

struct Reclaim {
    removed: bool,
    busy: bool,
    bytes: u64,
}

fn js_keep_n(options: &CleanOptions) -> usize {
    match options.scope {
        CleanScope::All => options.keep_latest.unwrap_or(0),
        CleanScope::Workspace { .. } => 0,
    }
}

fn js_in_scope(host: &Host<'_>, options: &CleanOptions, owner: &crate::js::JsOwnerRecord) -> bool {
    match &options.scope {
        CleanScope::All => true,
        CleanScope::Workspace { checkout_id, root } => {
            (!owner.checkout_id.is_empty() && owner.checkout_id == *checkout_id)
                || roots_match(host, &owner.root, root)
        }
    }
}

fn hex_dir_names(path: &Path) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(path) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !xqua_cas::hash::is_hex64(&name) {
            continue;
        }
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        out.push((name, dir_mtime_ms(&entry.path())));
    }
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

fn reclaim_locked(
    host: &Host<'_>,
    lock: Option<&Path>,
    target: &Path,
    dry_run: bool,
) -> Result<Reclaim> {
    let exists = std::fs::symlink_metadata(target).is_ok();
    let bytes = if exists { tree_bytes(target) } else { 0 };
    if let Some(lock) = lock {
        let Some(guard) = xqua_os::try_lock_with(host.fs, lock, LockMode::Exclusive)? else {
            return Ok(Reclaim {
                removed: false,
                busy: true,
                bytes: 0,
            });
        };
        if exists && !dry_run {
            host.barrier()?;
            remove_js_path(host, target)?;
        }
        drop(guard);
    } else if exists && !dry_run {
        host.barrier()?;
        remove_js_path(host, target)?;
    }
    Ok(Reclaim {
        removed: exists,
        busy: false,
        bytes: if exists { bytes } else { 0 },
    })
}

fn remove_js_path(host: &Host<'_>, path: &Path) -> Result<()> {
    crate::js::remove_path_nofollow(host, path, "js.clean")
}

fn account(area: &mut CleanAreaReport, outcome: Reclaim) {
    if outcome.busy {
        area.skipped_busy += 1;
    } else if outcome.removed {
        area.removed += 1;
        area.bytes = area.bytes.saturating_add(outcome.bytes);
    }
}

/// Reclaim `build/js/dirs` and `build/js/nm` for one workspace, and also
/// `build/js/store` plus `build/js/trash` for `--all`. Busy rank 21, 23, and
/// 26 locks are skipped.
fn clean_js(
    host: &Host<'_>,
    home: &Home,
    options: &CleanOptions,
    report: &mut CleanReport,
) -> Result<()> {
    let owners = crate::js::load_js_owners(home);
    let keep_n = js_keep_n(options);
    let mut dir_cands: Vec<(String, u64)> = Vec::new();
    let mut seen = BTreeSet::new();
    for owner in &owners {
        if !xqua_cas::hash::is_hex64(&owner.buildkey) || !js_in_scope(host, options, owner) {
            continue;
        }
        seen.insert(owner.buildkey.clone());
        dir_cands.push((owner.buildkey.clone(), owner.last_used_ms));
    }
    if matches!(options.scope, CleanScope::All) {
        for (name, mtime) in hex_dir_names(&home.path("build/js/dirs")) {
            if seen.insert(name.clone()) {
                dir_cands.push((name, mtime));
            }
        }
    }
    dir_cands.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let owners_by_key: BTreeMap<&str, &crate::js::JsOwnerRecord> = owners
        .iter()
        .map(|owner| (owner.buildkey.as_str(), owner))
        .collect();
    let mut survive_nm: BTreeSet<String> = owners
        .iter()
        .filter(|owner| !js_in_scope(host, options, owner))
        .map(|owner| owner.nm_key.clone())
        .collect();

    for (idx, (key, _)) in dir_cands.iter().enumerate() {
        let owner = owners_by_key.get(key.as_str()).copied();
        if idx < keep_n {
            if let Some(owner) = owner {
                survive_nm.insert(owner.nm_key.clone());
            }
            continue;
        }
        let outcome = reclaim_locked(
            host,
            Some(&crate::js::js_build_lock_path(home, key)),
            &home.path("build/js/dirs").join(key),
            options.dry_run,
        )?;
        if outcome.busy {
            if let Some(owner) = owner {
                survive_nm.insert(owner.nm_key.clone());
            }
        } else if !options.dry_run {
            let _ = std::fs::remove_file(crate::js::js_owner_path(home, key));
        }
        account(&mut report.js_dirs, outcome);
    }

    let mut nm_cands = hex_dir_names(&js_nm_dirs(home));
    if matches!(options.scope, CleanScope::Workspace { .. }) {
        nm_cands.retain(|(key, _)| !survive_nm.contains(key));
    }
    for (idx, (key, _)) in nm_cands.iter().enumerate() {
        if idx < keep_n || survive_nm.contains(key) {
            continue;
        }
        let outcome = reclaim_locked(
            host,
            Some(&crate::js::js_nm_lock_path(home, key)),
            &js_nm_dirs(home).join(key),
            options.dry_run,
        )?;
        account(&mut report.js_nm, outcome);
    }

    if matches!(options.scope, CleanScope::All) {
        let mut survive_pkg = BTreeSet::new();
        for owner in &owners {
            if survive_nm.contains(&owner.nm_key) {
                survive_pkg.extend(owner.pkg_keys.iter().cloned());
            }
        }
        let store_root = home.path("build/js/store");
        for (idx, (key, _)) in hex_dir_names(&store_root).iter().enumerate() {
            if idx < keep_n || survive_pkg.contains(key) {
                continue;
            }
            let outcome = reclaim_locked(
                host,
                Some(&crate::js::js_store_lock_path(home, key)),
                &store_root.join(key),
                options.dry_run,
            )?;
            if outcome.removed && !outcome.busy && !options.dry_run {
                let _ = std::fs::remove_file(store_root.join(format!("{key}.stamp")));
            }
            account(&mut report.js_store, outcome);
        }
        let mut trash: Vec<(PathBuf, u64)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(home.path("build/js/trash")) {
            for entry in entries.flatten() {
                trash.push((entry.path(), dir_mtime_ms(&entry.path())));
            }
        }
        trash.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (idx, (path, _)) in trash.iter().enumerate() {
            if idx < keep_n {
                continue;
            }
            let outcome = reclaim_locked(host, None, path, options.dry_run)?;
            account(&mut report.js_trash, outcome);
        }
    }
    Ok(())
}

fn js_nm_dirs(home: &Home) -> PathBuf {
    home.path("build/js/nm")
}

/// Reclaim `build/py/dirs` and `build/py/envs`. `build/py/store` and
/// `store/pypi` are reclaimed only by `--all`, and only when no rank-21
/// `build/py/envs/locks` lock is busy. Busy rank 21 and 26 locks are skipped.
fn clean_py(
    host: &Host<'_>,
    home: &Home,
    options: &CleanOptions,
    report: &mut CleanReport,
) -> Result<()> {
    let owners = crate::python::load_py_owners(home);
    let keep_n = js_keep_n(options);
    let mut dir_cands: Vec<(String, u64)> = Vec::new();
    let mut seen = BTreeSet::new();
    for owner in &owners {
        if !xqua_cas::hash::is_hex64(&owner.buildkey) || !py_in_scope(host, options, owner) {
            continue;
        }
        seen.insert(owner.buildkey.clone());
        dir_cands.push((owner.buildkey.clone(), owner.last_used_ms));
    }
    if matches!(options.scope, CleanScope::All) {
        for (name, mtime) in hex_dir_names(&home.path("build/py/dirs")) {
            if seen.insert(name.clone()) {
                dir_cands.push((name, mtime));
            }
        }
    }
    dir_cands.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let owners_by_key: BTreeMap<&str, &crate::python::PyOwnerRecord> = owners
        .iter()
        .map(|owner| (owner.buildkey.as_str(), owner))
        .collect();
    let mut survive_env: BTreeSet<String> = owners
        .iter()
        .filter(|owner| !py_in_scope(host, options, owner))
        .map(|owner| owner.env_key.clone())
        .collect();
    for (idx, (key, _)) in dir_cands.iter().enumerate() {
        let owner = owners_by_key.get(key.as_str()).copied();
        if idx < keep_n {
            if let Some(owner) = owner {
                survive_env.insert(owner.env_key.clone());
            }
            continue;
        }
        let outcome = reclaim_locked(
            host,
            Some(&crate::python::py_build_lock_path(home, key)),
            &home.path("build/py/dirs").join(key),
            options.dry_run,
        )?;
        if outcome.busy {
            if let Some(owner) = owner {
                survive_env.insert(owner.env_key.clone());
            }
        } else if !options.dry_run {
            let _ = std::fs::remove_file(crate::python::py_owner_path(home, key));
        }
        account(&mut report.py_dirs, outcome);
    }

    let mut env_cands = hex_dir_names(&home.path("build/py/envs"));
    if matches!(options.scope, CleanScope::Workspace { .. }) {
        env_cands.retain(|(key, _)| !survive_env.contains(key));
    }
    for (idx, (key, _)) in env_cands.iter().enumerate() {
        if idx < keep_n || survive_env.contains(key) {
            continue;
        }
        let outcome = reclaim_locked(
            host,
            Some(&crate::python::py_env_lock_path(home, key)),
            &home.path("build/py/envs").join(key),
            options.dry_run,
        )?;
        account(&mut report.py_envs, outcome);
    }

    if matches!(options.scope, CleanScope::All) && !py_env_locks_busy(host, home)? {
        let mut survive_pkg = BTreeSet::new();
        for owner in &owners {
            if survive_env.contains(&owner.env_key) {
                survive_pkg.extend(owner.pkg_keys.iter().cloned());
            }
        }
        // Rank 15 (`registry/locks/crate/pypi-*.lock`) is below rank 21.
        // `py_env_locks_busy` has already dropped every env lock.
        reclaim_pypi_store(host, home, &survive_pkg, keep_n, options.dry_run, report)?;
        // Re-probe one env lock at a time and retain none of them. A second
        // exclusive rank-21 lock aborts with `lock.order`, and rank 23 must
        // not nest under a still-held rank-21 guard from this sweep.
        if hold_py_env_locks(host, home)? {
            let store_root = home.path("build/py/store");
            for (idx, (key, _)) in hex_dir_names(&store_root).iter().enumerate() {
                if idx < keep_n || survive_pkg.contains(key) {
                    continue;
                }
                let outcome = reclaim_locked(
                    host,
                    Some(&crate::python::py_store_lock_path(home, key)),
                    &store_root.join(key),
                    options.dry_run,
                )?;
                account(&mut report.py_store, outcome);
            }
        } else {
            report.py_store.skipped_busy += 1;
        }
    } else if matches!(options.scope, CleanScope::All) {
        report.py_store.skipped_busy += 1;
    }
    if matches!(options.scope, CleanScope::All) {
        let mut trash: Vec<(PathBuf, u64)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(home.path("build/py/trash")) {
            for entry in entries.flatten() {
                trash.push((entry.path(), dir_mtime_ms(&entry.path())));
            }
        }
        trash.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (idx, (path, _)) in trash.iter().enumerate() {
            if idx < keep_n {
                continue;
            }
            let outcome = reclaim_locked(host, None, path, options.dry_run)?;
            account(&mut report.py_trash, outcome);
        }
    }
    Ok(())
}

fn py_in_scope(
    host: &Host<'_>,
    options: &CleanOptions,
    owner: &crate::python::PyOwnerRecord,
) -> bool {
    match &options.scope {
        CleanScope::All => true,
        CleanScope::Workspace { checkout_id, root } => {
            (!owner.checkout_id.is_empty() && owner.checkout_id == *checkout_id)
                || roots_match(host, &owner.root, root)
        }
    }
}

fn py_env_lock_paths(home: &Home) -> Vec<PathBuf> {
    let dir = home.path("build/py/envs/locks");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".lock") && name != ".lock" {
                Some(entry.path())
            } else {
                None
            }
        })
        .collect();
    paths.sort();
    paths
}

/// True when any rank-21 `build/py/envs/locks/*.lock` is busy.
///
/// Each free lock is dropped before the next acquire. Two exclusive rank-21
/// handles on this thread abort with `lock.order`.
fn py_env_locks_busy(host: &Host<'_>, home: &Home) -> Result<bool> {
    Ok(!hold_py_env_locks(host, home)?)
}

/// Try every env lock one at a time. Returns true when each one was free.
///
/// The guard is dropped before the next path is acquired, so this never
/// holds two rank-21 locks, and it never returns a live guard. Callers that
/// take rank 15 (`reclaim_pypi_store`) or rank 23 (`build/py/store/locks`)
/// must run only after this returns.
fn hold_py_env_locks(host: &Host<'_>, home: &Home) -> Result<bool> {
    for path in py_env_lock_paths(home) {
        match xqua_os::try_lock_with(host.fs, &path, LockMode::Exclusive)? {
            Some(guard) => drop(guard),
            None => return Ok(false),
        }
    }
    Ok(true)
}

fn reclaim_pypi_store(
    host: &Host<'_>,
    home: &Home,
    survive_pkg: &BTreeSet<String>,
    keep_n: usize,
    dry_run: bool,
    report: &mut CleanReport,
) -> Result<()> {
    let root = home.path("store/pypi");
    let Ok(names) = std::fs::read_dir(&root) else {
        return Ok(());
    };
    let mut pkgs = Vec::new();
    for name in names.flatten() {
        let Ok(versions) = std::fs::read_dir(name.path()) else {
            continue;
        };
        for version in versions.flatten() {
            let Ok(keys) = std::fs::read_dir(version.path()) else {
                continue;
            };
            for key in keys.flatten() {
                let pkg = key.file_name().to_string_lossy().into_owned();
                if xqua_cas::hash::is_hex64(&pkg) {
                    pkgs.push((pkg, key.path(), dir_mtime_ms(&key.path())));
                }
            }
        }
    }
    pkgs.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    for (idx, (pkg, path, _)) in pkgs.iter().enumerate() {
        if idx < keep_n || survive_pkg.contains(pkg) {
            continue;
        }
        let record = xqua_fetch::pypi_record_path(home, pkg);
        let lock = record_lock(home, &record);
        let outcome = reclaim_locked(host, lock.as_deref(), path, dry_run)?;
        if outcome.removed && !outcome.busy && !dry_run {
            let _ = std::fs::remove_file(&record);
        }
        account(&mut report.py_store, outcome);
    }
    Ok(())
}

/// Reclaim `build/go/dirs` and `build/go/modcache`. `build/go/store` and
/// `store/go` are reclaimed only by `--all`, and only when no rank-21
/// `build/go/modcache/locks` lock is busy. Busy rank 21 and 26 locks are skipped.
///
/// Rank-21 locks are acquired one at a time and dropped before the next.
/// Rank 15 (`reclaim_go_store`) runs only after every rank-21 guard is gone.
fn clean_go(
    host: &Host<'_>,
    home: &Home,
    options: &CleanOptions,
    report: &mut CleanReport,
) -> Result<()> {
    let owners = crate::go::load_go_owners(home);
    let keep_n = js_keep_n(options);
    let mut dir_cands: Vec<(String, u64)> = Vec::new();
    let mut seen = BTreeSet::new();
    for owner in &owners {
        if !xqua_cas::hash::is_hex64(&owner.buildkey) || !go_in_scope(host, options, owner) {
            continue;
        }
        seen.insert(owner.buildkey.clone());
        dir_cands.push((owner.buildkey.clone(), owner.last_used_ms));
    }
    if matches!(options.scope, CleanScope::All) {
        for (name, mtime) in hex_dir_names(&home.path("build/go/dirs")) {
            if seen.insert(name.clone()) {
                dir_cands.push((name, mtime));
            }
        }
    }
    dir_cands.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let owners_by_key: BTreeMap<&str, &crate::go::GoOwnerRecord> = owners
        .iter()
        .map(|owner| (owner.buildkey.as_str(), owner))
        .collect();
    let mut survive_cache: BTreeSet<String> = owners
        .iter()
        .filter(|owner| !go_in_scope(host, options, owner))
        .map(|owner| owner.modcache_key.clone())
        .collect();
    for (idx, (key, _)) in dir_cands.iter().enumerate() {
        let owner = owners_by_key.get(key.as_str()).copied();
        if idx < keep_n {
            if let Some(owner) = owner {
                survive_cache.insert(owner.modcache_key.clone());
            }
            continue;
        }
        let outcome = reclaim_go(
            host,
            Some(&crate::go::go_build_lock_path(home, key)),
            &home.path("build/go/dirs").join(key),
            options.dry_run,
        )?;
        if outcome.busy {
            if let Some(owner) = owner {
                survive_cache.insert(owner.modcache_key.clone());
            }
        } else if !options.dry_run {
            let _ = std::fs::remove_file(crate::go::go_owner_path(home, key));
        }
        account(&mut report.go_dirs, outcome);
    }

    let mut cache_cands = hex_dir_names(&home.path("build/go/modcache"));
    if matches!(options.scope, CleanScope::Workspace { .. }) {
        cache_cands.retain(|(key, _)| !survive_cache.contains(key));
    }
    for (idx, (key, _)) in cache_cands.iter().enumerate() {
        if idx < keep_n || survive_cache.contains(key) {
            continue;
        }
        let outcome = reclaim_go(
            host,
            Some(&crate::go::go_modcache_lock_path(home, key)),
            &home.path("build/go/modcache").join(key),
            options.dry_run,
        )?;
        account(&mut report.go_modcache, outcome);
    }

    if matches!(options.scope, CleanScope::All) && !go_modcache_locks_busy(host, home)? {
        let mut survive_pkg = BTreeSet::new();
        for owner in &owners {
            if survive_cache.contains(&owner.modcache_key) {
                survive_pkg.extend(owner.pkg_keys.iter().cloned());
            }
        }
        // Rank 15 (`registry/locks/crate/go-*.lock`) is below rank 21.
        // `go_modcache_locks_busy` has already dropped every modcache lock.
        reclaim_go_store(host, home, &survive_pkg, keep_n, options.dry_run, report)?;
        // Re-probe one modcache lock at a time and retain none of them.
        // A second exclusive rank-21 lock aborts with `lock.order`, and rank
        // 23 must not nest under a still-held rank-21 guard from this sweep.
        if hold_go_modcache_locks(host, home)? {
            let store_root = home.path("build/go/store");
            for (idx, (key, _)) in hex_dir_names(&store_root).iter().enumerate() {
                if idx < keep_n || survive_pkg.contains(key) {
                    continue;
                }
                let outcome = reclaim_go(
                    host,
                    Some(&crate::go::go_store_lock_path(home, key)),
                    &store_root.join(key),
                    options.dry_run,
                )?;
                account(&mut report.go_store, outcome);
            }
        } else {
            report.go_store.skipped_busy += 1;
        }
    } else if matches!(options.scope, CleanScope::All) {
        report.go_store.skipped_busy += 1;
    }
    if matches!(options.scope, CleanScope::All) {
        let mut trash: Vec<(PathBuf, u64)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(home.path("build/go/trash")) {
            for entry in entries.flatten() {
                trash.push((entry.path(), dir_mtime_ms(&entry.path())));
            }
        }
        trash.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (idx, (path, _)) in trash.iter().enumerate() {
            if idx < keep_n {
                continue;
            }
            let outcome = reclaim_go(host, None, path, options.dry_run)?;
            account(&mut report.go_trash, outcome);
        }
    }
    Ok(())
}

fn go_in_scope(host: &Host<'_>, options: &CleanOptions, owner: &crate::go::GoOwnerRecord) -> bool {
    match &options.scope {
        CleanScope::All => true,
        CleanScope::Workspace { checkout_id, root } => {
            (!owner.checkout_id.is_empty() && owner.checkout_id == *checkout_id)
                || roots_match(host, &owner.root, root)
        }
    }
}

fn go_modcache_lock_paths(home: &Home) -> Vec<PathBuf> {
    let dir = home.path("build/go/modcache/locks");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".lock") && name != ".lock" {
                Some(entry.path())
            } else {
                None
            }
        })
        .collect();
    paths.sort();
    paths
}

/// True when any rank-21 `build/go/modcache/locks/*.lock` is busy.
///
/// Each free lock is dropped before the next acquire. Two exclusive rank-21
/// handles on this thread abort with `lock.order`.
fn go_modcache_locks_busy(host: &Host<'_>, home: &Home) -> Result<bool> {
    Ok(!hold_go_modcache_locks(host, home)?)
}

/// Try every Go modcache lock one at a time. Returns true when each one was free.
///
/// The guard is dropped before the next path is acquired, so this never
/// holds two rank-21 locks, and it never returns a live guard. Callers that
/// take rank 15 (`reclaim_go_store`) or rank 23 (`build/go/store/locks`)
/// must run only after this returns.
fn hold_go_modcache_locks(host: &Host<'_>, home: &Home) -> Result<bool> {
    for path in go_modcache_lock_paths(home) {
        match xqua_os::try_lock_with(host.fs, &path, LockMode::Exclusive)? {
            Some(guard) => drop(guard),
            None => return Ok(false),
        }
    }
    Ok(true)
}

fn reclaim_go_store(
    host: &Host<'_>,
    home: &Home,
    survive_pkg: &BTreeSet<String>,
    keep_n: usize,
    dry_run: bool,
    report: &mut CleanReport,
) -> Result<()> {
    let root = home.path("store/go");
    let mut pkgs = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&root) {
        for entry in entries.flatten() {
            let pkg = entry.file_name().to_string_lossy().into_owned();
            if xqua_cas::hash::is_hex64(&pkg) && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                pkgs.push((pkg, entry.path(), dir_mtime_ms(&entry.path())));
            }
        }
    }
    pkgs.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    for (idx, (pkg, path, _)) in pkgs.iter().enumerate() {
        if idx < keep_n || survive_pkg.contains(pkg) {
            continue;
        }
        let record_path = xqua_fetch::go_record_path(home, pkg);
        let lock = go_record_lock(home, &record_path);
        let outcome = reclaim_go(host, lock.as_deref(), path, dry_run)?;
        if outcome.removed && !outcome.busy && !dry_run {
            let _ = std::fs::remove_file(&record_path);
        }
        account(&mut report.go_store, outcome);
    }
    Ok(())
}

fn go_record_lock(home: &Home, record: &Path) -> Option<PathBuf> {
    let bytes = std::fs::read(record).ok()?;
    let record: xqua_fetch::GoPackageRecord = serde_json::from_slice(&bytes).ok()?;
    Some(xqua_fetch::go_pkg_lock(
        home,
        &record.module,
        &record.version,
    ))
}

fn reclaim_go(
    host: &Host<'_>,
    lock: Option<&Path>,
    target: &Path,
    dry_run: bool,
) -> Result<Reclaim> {
    let exists = std::fs::symlink_metadata(target).is_ok();
    let bytes = if exists { tree_bytes(target) } else { 0 };
    if let Some(lock) = lock {
        let Some(guard) = xqua_os::try_lock_with(host.fs, lock, LockMode::Exclusive)? else {
            return Ok(Reclaim {
                removed: false,
                busy: true,
                bytes: 0,
            });
        };
        if exists && !dry_run {
            host.barrier()?;
            remove_go_path(host, target)?;
        }
        drop(guard);
    } else if exists && !dry_run {
        host.barrier()?;
        remove_go_path(host, target)?;
    }
    Ok(Reclaim {
        removed: exists,
        busy: false,
        bytes: if exists { bytes } else { 0 },
    })
}

/// Restore owner write permission on read-only `0o555` / `0o444` Go trees, then delete.
fn remove_go_path(host: &Host<'_>, path: &Path) -> Result<()> {
    chmod_go_writable(path);
    crate::go::remove_path_nofollow(host, path, "go.clean")
}

fn chmod_go_writable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        let mode = meta.permissions().mode() | 0o200;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
        if meta.is_dir()
            && let Ok(entries) = std::fs::read_dir(path)
        {
            for entry in entries.flatten() {
                chmod_go_writable(&entry.path());
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn record_lock(home: &Home, record: &Path) -> Option<PathBuf> {
    let bytes = std::fs::read(record).ok()?;
    let record: xqua_fetch::PypiPackageRecord = serde_json::from_slice(&bytes).ok()?;
    Some(xqua_fetch::pypi_pkg_lock(
        home,
        &record.name,
        &record.version,
        &record.filename,
    ))
}

#[cfg(test)]
mod tests {
    use xqua_home::MapEnv;

    use super::*;

    #[test]
    fn test_engine_gc_unparsable_owner_evicted() {
        // A torn or zero-length owner file never hides its engine
        // dir from GC: it is a candidate with recency 0 and walked bytes.
        let dir = xqua_test_support::scratch("engine-gc-owner");
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let keep = "c".repeat(16);
        for (key, owner) in [
            ("a".repeat(16), "{\"v\":1,\"checkout".to_string()),
            ("b".repeat(16), String::new()),
            (
                keep.clone(),
                format!(
                    "{{\"v\":1,\"checkout_id\":\"x\",\"root\":{:?},\"toolchain_id\":\"t\",\"target\":\"h\",\"last_used_ms\":1,\"bytes\":1000}}",
                    dir.to_string_lossy()
                ),
            ),
        ] {
            let engine = home.path("build/engine/dirs").join(&key);
            std::fs::create_dir_all(&engine).expect("engine dir");
            std::fs::write(engine.join("blob"), vec![0u8; 1000]).expect("bytes");
            std::fs::write(owner_path(&home, &key), owner).expect("owner");
        }
        let listed = owners(&home);
        assert_eq!(listed.len(), 3);
        for (key, owner, root) in &listed[..2] {
            assert_ne!(key, &keep);
            assert_eq!(
                (owner.last_used_ms, owner.bytes, root.is_none()),
                (0, 1000, true)
            );
        }
        std::fs::write(
            home.path("config.toml"),
            "[build]\nengine_dir_budget_bytes = 1000\n",
        )
        .expect("config");
        let cas = Cas::new(&home, &host);
        let config = home.config(&host).expect("config");
        let notes = collect(&host, &home, &cas, "none", &"0".repeat(32), &config).expect("gc");
        let evicted: Vec<_> = notes
            .iter()
            .filter(|n| n.kind == "build.evicted")
            .map(|n| n.data["enginekey"].as_str().unwrap_or("").to_string())
            .collect();
        assert_eq!(evicted, ["a".repeat(16), "b".repeat(16)]);
        assert!(home.path("build/engine/dirs").join(&keep).exists());
    }

    #[test]
    fn test_joint_ceiling_keeps_half_for_shared_entries() {
        let dir = xqua_test_support::scratch("engine-gc-joint-floor");
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let config = |extra: &str| {
            let text = format!("[build]\njoint_dir_budget_bytes = 800\n{extra}");
            std::fs::write(home.path("config.toml"), text).expect("config");
            home.config(&host).expect("config")
        };
        // The engine dir in use is over the ceiling by itself; `other` is not
        // in use.
        let (pending, other) = ("a".repeat(16), "b".repeat(16));
        for key in [&pending, &other] {
            std::fs::create_dir_all(home.path("build/engine/dirs").join(key)).expect("dir");
            let owner = Owner {
                v: 1,
                checkout_id: "x".to_string(),
                root: dir.to_string_lossy().into_owned(),
                toolchain_id: "t".to_string(),
                target: "h".to_string(),
                last_used_ms: 1,
                bytes: 1000,
            };
            std::fs::write(owner_path(&home, key), keys::canon(&owner)).expect("owner");
        }
        // Entry `n` holds 100 bytes; a higher `n` was used later.
        let entry = |n: u64| {
            let pre = format!("{n:064x}");
            let pre_dir = home.path("build/shared/u").join(&pre[..2]).join(&pre);
            pre_dir.join("k")
        };
        let publish = |n: u64| {
            let path = entry(n);
            std::fs::create_dir_all(&path).expect("entry");
            std::fs::write(path.join("link"), [0u8; 100]).expect("bytes");
            let used = std::fs::File::create(path.with_file_name("k.used")).expect("used");
            used.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(n))
                .expect("mtime");
        };
        let left = || -> Vec<u64> { (1..=9).filter(|&n| entry(n).exists()).collect() };
        let cas = Cas::new(&home, &host);
        let vendor = "0".repeat(32);
        let run = |config: &Config| collect(&host, &home, &cas, &pending, &vendor, config);

        // Up to half of the ceiling survives, and engine dirs go first.
        (1..=4).for_each(publish);
        run(&config("")).expect("at half");
        assert_eq!(left(), [1, 2, 3, 4]);
        assert!(!home.path("build/engine/dirs").join(&other).exists());
        assert!(home.path("build/engine/dirs").join(&pending).exists());

        // Still over the ceiling, but nothing to trim: the ledger decides, so
        // an entry it does not list yet is not seen.
        publish(9);
        let store = Store::open(&home).expect("store");
        run(&config("")).expect("no walk");
        assert_eq!(store.ledger_bytes(), Some(400), "the store was walked");
        std::fs::remove_dir_all(entry(9)).expect("remove");

        // Above half: down to half, least recently used first.
        (5..=8).for_each(publish);
        store.mark_pending();
        let notes = run(&config("")).expect("above half");
        assert_eq!(left(), [5, 6, 7, 8]);
        let trimmed = notes.iter().filter(|n| n.data["reason"] == "joint_budget");
        assert_eq!(trimmed.count(), 4);

        // Low disk has no floor, and the engine dir in use loses its incremental folders.
        let profile = home.path("build/engine/dirs").join(&pending).join("debug");
        for name in ["deps", "incr/base-1-build"] {
            std::fs::create_dir_all(profile.join(name)).expect("dir");
        }
        let error = run(&config("low_disk_bytes = 9223372036854775807\n")).expect_err("low disk");
        assert_eq!(error.code, "build.disk_full");
        assert_eq!(left(), [0u64; 0]);
        assert!(profile.join("deps").exists());
        assert!(!profile.join("incr").exists());
    }

    #[test]
    fn test_js_clean_keeps_other_workspaces_and_skips_busy_locks() {
        let dir = xqua_test_support::scratch("engine-gc-js");
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let ws = xqua_test_support::scratch("engine-gc-js-ws");
        let other = xqua_test_support::scratch("engine-gc-js-other");
        let build_a = "a".repeat(64);
        let build_b = "b".repeat(64);
        let nm_a = "c".repeat(64);
        let nm_b = "d".repeat(64);
        let pkg = "e".repeat(64);
        for (key, nm, root) in [(&build_a, &nm_a, &ws), (&build_b, &nm_b, &other)] {
            let build_dir = home.path("build/js/dirs").join(key);
            std::fs::create_dir_all(build_dir.join("ws")).unwrap();
            std::fs::write(build_dir.join("ws").join("marker"), b"x").unwrap();
            std::fs::create_dir_all(home.path("build/js/nm").join(nm).join("node_modules"))
                .unwrap();
            let owner = crate::js::JsOwnerRecord {
                v: 1,
                buildkey: (*key).clone(),
                checkout_id: if key == &build_a {
                    "mine".to_string()
                } else {
                    "theirs".to_string()
                },
                last_used_ms: if key == &build_a { 2 } else { 1 },
                nm_key: (*nm).clone(),
                pkg_keys: vec![pkg.clone()],
                root: root.to_string_lossy().into_owned(),
            };
            let bytes = serde_json::to_vec(&owner).unwrap();
            std::fs::write(crate::js::js_owner_path(&home, key), bytes).unwrap();
        }
        std::fs::create_dir_all(home.path("build/js/store").join(&pkg)).unwrap();
        std::fs::write(home.path("build/js/store").join(&pkg).join("file"), b"pkg").unwrap();
        std::fs::create_dir_all(home.path("build/js/trash").join("old")).unwrap();

        let cas = Cas::new(&home, &host);
        let report = clean(
            &host,
            &home,
            &cas,
            &CleanOptions {
                scope: CleanScope::Workspace {
                    checkout_id: "mine".to_string(),
                    root: ws.clone(),
                },
                keep_latest: None,
                dry_run: false,
            },
        )
        .expect("workspace clean");
        assert_eq!(report.js_dirs.removed, 1);
        assert_eq!(report.js_nm.removed, 1);
        assert_eq!(report.js_store.removed, 0);
        assert!(!home.path("build/js/dirs").join(&build_a).exists());
        assert!(home.path("build/js/dirs").join(&build_b).exists());
        assert!(!home.path("build/js/nm").join(&nm_a).exists());
        assert!(home.path("build/js/nm").join(&nm_b).exists());
        assert!(home.path("build/js/store").join(&pkg).exists());

        let lock_path = crate::js::js_build_lock_path(&home, &build_b);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let host = Host::real();
            let guard =
                xqua_os::lock_with(host.fs, &lock_path, LockMode::Exclusive, None, host.clock)
                    .unwrap();
            ready_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            drop(guard);
        });
        ready_rx.recv().unwrap();
        let busy = clean(
            &host,
            &home,
            &cas,
            &CleanOptions {
                scope: CleanScope::All,
                keep_latest: Some(0),
                dry_run: false,
            },
        )
        .expect("all clean");
        assert!(busy.js_dirs.skipped_busy >= 1);
        assert!(busy.js_trash.removed >= 1);
        assert!(home.path("build/js/dirs").join(&build_b).exists());
        assert!(home.path("build/js/store").join(&pkg).exists());
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        let final_report = clean(
            &host,
            &home,
            &cas,
            &CleanOptions {
                scope: CleanScope::All,
                keep_latest: Some(0),
                dry_run: false,
            },
        )
        .expect("all clean after unlock");
        assert!(final_report.js_dirs.removed >= 1);
        assert!(final_report.js_store.removed >= 1);
        assert!(!home.path("build/js/dirs").join(&build_b).exists());
        assert!(!home.path("build/js/store").join(&pkg).exists());
        assert!(!home.path("build/js/trash").join("old").exists());
    }

    #[test]
    fn test_py_clean_two_env_locks_does_not_abort_lock_order() {
        let dir = xqua_test_support::scratch("engine-gc-py-locks");
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let locks = home.path("build/py/envs/locks");
        std::fs::write(locks.join("env-a.lock"), b"").expect("lock a");
        std::fs::write(locks.join("env-b.lock"), b"").expect("lock b");
        std::fs::write(locks.join("env-c.lock"), b"").expect("lock c");
        let pkg = "ab".repeat(32);
        let store = home
            .path("store/pypi")
            .join("leftpad")
            .join("1.0.0")
            .join(&pkg);
        std::fs::create_dir_all(&store).expect("pypi store");
        std::fs::write(store.join("file"), b"wheel").expect("wheel");
        let record = xqua_fetch::PypiPackageRecord {
            v: 1,
            pkg_key: pkg.clone(),
            name: "leftpad".to_string(),
            version: "1.0.0".to_string(),
            filename: "leftpad-1.0.0-py3-none-any.whl".to_string(),
            integrity: format!("sha256:{}", "cd".repeat(32)),
            store_rel: format!("store/pypi/leftpad/1.0.0/{pkg}"),
        };
        let record_path = xqua_fetch::pypi_record_path(&home, &pkg);
        std::fs::create_dir_all(record_path.parent().expect("records")).expect("records");
        std::fs::write(record_path, serde_json::to_vec(&record).expect("record")).expect("write");
        let py_store = home.path("build/py/store").join(&pkg);
        std::fs::create_dir_all(&py_store).expect("py store");
        std::fs::write(py_store.join("file"), b"pkg").expect("pkg");
        let cas = Cas::new(&home, &host);
        let report = clean(
            &host,
            &home,
            &cas,
            &CleanOptions {
                scope: CleanScope::All,
                keep_latest: Some(0),
                dry_run: false,
            },
        )
        .expect("clean_py with two rank-21 locks");
        assert!(report.py_store.removed >= 1);
        assert!(!store.exists());
        assert!(!py_store.exists());
    }

    #[test]
    fn test_go_clean_two_modcache_locks_does_not_abort_lock_order() {
        let dir = xqua_test_support::scratch("engine-gc-go-locks");
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        home.ensure_go_dirs(&host).expect("go dirs");
        let locks = home.path("build/go/modcache/locks");
        std::fs::write(locks.join("mod-a.lock"), b"").expect("lock a");
        std::fs::write(locks.join("mod-b.lock"), b"").expect("lock b");
        std::fs::write(locks.join("mod-c.lock"), b"").expect("lock c");
        let pkg = "cd".repeat(32);
        let store = home.path("store/go").join(&pkg);
        std::fs::create_dir_all(&store).expect("go store");
        std::fs::write(store.join("file"), b"mod").expect("mod");
        let record = xqua_fetch::GoPackageRecord {
            v: 1,
            pkg_key: pkg.clone(),
            module: "example.com/left".to_string(),
            version: "v1.2.3".to_string(),
            zip_hash: "h1:TjoAHzMBTq3LSRC/uB7o3W0tGGhoUfIEUG8Dx1s1hkY=".to_string(),
            mod_hash: "h1:tJ2YS1a8pyA3nrypRdbsq6Ias2I/0YUVbjNBUoLstcw=".to_string(),
            store_rel: format!("store/go/{pkg}"),
        };
        let record_path = xqua_fetch::go_record_path(&home, &pkg);
        std::fs::create_dir_all(record_path.parent().expect("records")).expect("records");
        std::fs::write(record_path, serde_json::to_vec(&record).expect("record")).expect("write");
        let build_store = home.path("build/go/store").join(&pkg);
        std::fs::create_dir_all(&build_store).expect("build store");
        std::fs::write(build_store.join("file"), b"pkg").expect("pkg");
        let cas = Cas::new(&home, &host);
        let report = clean(
            &host,
            &home,
            &cas,
            &CleanOptions {
                scope: CleanScope::All,
                keep_latest: Some(0),
                dry_run: false,
            },
        )
        .expect("clean_go with two rank-21 locks");
        assert!(report.go_store.removed >= 1);
        assert!(!store.exists());
        assert!(!build_store.exists());
    }

    #[test]
    fn test_clean_staged_scratch_respects_grace_and_skips_busy_rank28() {
        let dir = xqua_test_support::scratch("engine-gc-staged");
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let staged_root = home.path("build/scratch/staged");
        let stale_free = staged_root.join("actfree-0001");
        let stale_busy = staged_root.join("actbusy-0002");
        let fresh = staged_root.join("actfresh-0003");
        for d in [&stale_free, &stale_busy, &fresh] {
            std::fs::create_dir_all(d.join("in")).unwrap();
        }
        let ro_file = stale_free.join("in").join("input.txt");
        std::fs::write(&ro_file, b"hello").unwrap();
        let ext_src = dir.join("ext_hardlink.txt");
        std::fs::write(&ext_src, b"shared").unwrap();
        let hl_dst = stale_free.join("in").join("hardlink.txt");
        let _ = std::fs::hard_link(&ext_src, &hl_dst);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();
            std::fs::set_permissions(&ext_src, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        std::fs::write(stale_busy.join("in").join("b.txt"), b"busy").unwrap();
        std::fs::write(fresh.join("in").join("f.txt"), b"fresh").unwrap();

        let busy_lock = home.path("build/actions/actbusy/lock");
        std::fs::create_dir_all(busy_lock.parent().unwrap()).unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let host = Host::real();
            let guard =
                xqua_os::lock_with(host.fs, &busy_lock, LockMode::Exclusive, None, host.clock)
                    .unwrap();
            ready_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            drop(guard);
        });
        ready_rx.recv().unwrap();

        // Dry run removes nothing and reports busy entry.
        let dry = clean_staged_scratch(&host, &home, 0, true).unwrap();
        assert_eq!(dry.skipped_busy, 1);
        assert_eq!(dry.removed, 2);
        assert!(stale_free.exists());
        assert!(stale_busy.exists());

        // Grace window prevents sweeping fresh dirs.
        let graced = clean_staged_scratch(&host, &home, 86_400, false).unwrap();
        assert_eq!(graced.removed, 0);
        assert!(stale_free.exists());

        // With grace_secs = 0, unlocked stale dir is removed and busy rank-28 dir is skipped.
        let swept = clean_staged_scratch(&host, &home, 0, false).unwrap();
        assert_eq!(swept.skipped_busy, 1);
        assert_eq!(swept.removed, 2);
        assert!(!stale_free.exists());
        assert!(stale_busy.exists());
        assert!(!fresh.exists());

        // Hardlinked source permissions were never widened.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&ext_src)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o444);
        }

        release_tx.send(()).unwrap();
        holder.join().unwrap();
    }
}
