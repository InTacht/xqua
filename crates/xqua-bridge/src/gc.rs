//! The bridge preflight GC. It reads only sidecars (owner and `used` files),
//! never walks a build dir, and never races a run: a build dir is evicted only
//! under its rank 27 lock taken try-exclusive, a vendor dir only under rank 20
//! plus its rank 21 lock taken try-exclusive. A busy lock means skip. Crate
//! directories follow the lock sets, see [`crate::crate_gc`].

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

use serde::Serialize;
use serde_json::{Value, json};
use xqua_cas::Cas;
use xqua_home::Home;
use xqua_os::{Error, Host, LockMode, Result, try_lock_with};

use crate::{
    Note, Plan,
    build_dir::{self, Owner},
    crate_gc, crate_stat, trash, vendor,
};

const RECEIPT_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Evict released checkouts, then least recently used dirs over budget or
/// under low disk, never the pending buildkey or vendor id. Exits 2
/// `build.disk_full` when free space stays under `low_disk_bytes`.
pub fn preflight_gc(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    pending: &Plan,
) -> Result<Vec<Note>> {
    preflight(
        host,
        home,
        cas,
        Keep {
            vendor_id: Some(&pending.vendor_id),
            buildkey: Some(&pending.buildkey),
            fail_on_low_disk: true,
        },
    )
}

/// What one preflight pass must keep, and whether it decides low disk.
#[derive(Clone, Copy, Debug)]
pub struct Keep<'a> {
    /// The pending vendor id, never evicted.
    pub vendor_id: Option<&'a str>,
    /// The pending bridge buildkey, never evicted.
    pub buildkey: Option<&'a str>,
    /// Exit 2 `build.disk_full` when free space stays under
    /// `low_disk_bytes`. The engine passes `false` and decides after evicting
    /// its own dirs.
    pub fail_on_low_disk: bool,
}

/// The bridge preflight GC over bridge build dirs and vendor dirs with their
/// bridge budgets and locks. Takes rank 20, 21, and 27 one pass at a time; the
/// caller holds no lock.
pub fn preflight(host: &Host<'_>, home: &Home, cas: &Cas<'_>, keep: Keep<'_>) -> Result<Vec<Note>> {
    collect(
        host,
        home,
        cas,
        keep.vendor_id,
        keep.buildkey,
        keep.fail_on_low_disk,
    )
}

/// The summed `bytes` of every bridge build dir owner file.
pub fn build_dir_bytes(host: &Host<'_>, home: &Home) -> Result<u64> {
    Ok(read_owners(host, home)
        .iter()
        .map(|(_, owner)| owner.bytes)
        .sum())
}

/// Move a directory into `state/trash/build` under `label`; purged after the
/// GC grace window. A missing path is success.
pub fn trash_dir(host: &Host<'_>, home: &Home, path: &Path, label: &str) -> Result<()> {
    trash::trash(host, home, path, label)
}

pub(crate) fn free_bytes(home: &Home) -> Option<u64> {
    xqua_os::free_bytes(home.root()).ok().flatten()
}

pub(crate) fn collect(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    keep_vendor: Option<&str>,
    keep_build: Option<&str>,
    fail_on_low_disk: bool,
) -> Result<Vec<Note>> {
    let config = home.config(host)?;
    let mut notes = Vec::new();
    trash::purge(host, home, config.gc_grace_secs.saturating_mul(1000))?;
    purge_receipts(host, home)?;
    let low_disk = config.build_low_disk_bytes;
    let under_low_disk = || free_bytes(home).is_some_and(|free| free < low_disk);

    // Vendor dirs: rank 20 once, then rank 21 try-exclusive per candidate.
    let mut used = vendor_candidates(host, home, config.gc_grace_secs.saturating_mul(1000));
    let interval = config.build_shared_gc_interval_secs;
    let low = under_low_disk();
    let measured = low || crate_gc::measure_due(host, home, interval);
    if measured {
        crate_gc::clean_staging(host, home)?;
    }
    let mut dirs_total: u64 = used.iter().map(|candidate| candidate.bytes).sum();
    let mut vendor_total = dirs_total + crate_gc::crates_bytes(host, home, interval, low);
    used.sort_by_key(|candidate| candidate.last_used_ms);
    if vendor_total > config.build_vendor_budget_bytes || low {
        let guard = cas.lock_roots()?;
        // Crates that no set has go before any set does.
        if measured && !crate_gc::sweep(host, home, &guard)?.is_empty() {
            vendor_total = dirs_total + crate_gc::crates_bytes(host, home, interval, false);
        }
        for candidate in &used {
            let id = candidate.id.as_str();
            if Some(id) == keep_vendor {
                continue;
            }
            if vendor_total <= config.build_vendor_budget_bytes && !under_low_disk() {
                break;
            }
            let lock = crate::vendor_lock_path(home, id);
            let Some(handle) = try_lock_with(host.fs, &lock, LockMode::Exclusive)? else {
                continue;
            };
            host.fp
                .check("gc.vendor_locked")
                .map_err(Error::from_fault)?;
            // Re-check under rank 21: a run that used the dir after the
            // candidates were read rewrote (or first wrote) its `used` file,
            // so the dir is no longer the least recently used one.
            if read_used_one(host, home, id) != candidate.used {
                continue;
            }
            host.barrier()?;
            let top = vendor::dir(home, id);
            trash::trash(host, home, &top, &format!("vendor-{id}"))?;
            // If this stops before the sweep, the next run does it.
            crate_gc::forget_measure(host, home);
            guard.release(&vendor::root_id(id)?)?;
            remove_set_files(host, home, id);
            drop(handle);
            // Crates of this set that no other set has go with it.
            crate_gc::sweep(host, home, &guard)?;
            dirs_total = dirs_total.saturating_sub(candidate.bytes);
            vendor_total = dirs_total + crate_gc::crates_bytes(host, home, interval, false);
            notes.push(Note {
                kind: "build.evicted",
                data: json!({"vendor_id": id, "bytes": candidate.bytes, "reason": "budget"}),
            });
        }
        drop(guard);
    }

    // Build dirs: released checkouts first, then least recently used.
    let mut owners = read_owners(host, home);
    let mut remaining = Vec::new();
    for (key, owner) in owners.drain(..) {
        let released = !Path::new(&owner.root).exists();
        if released
            && Some(key.as_str()) != keep_build
            && evict_build(host, home, &key, &owner, "released", &mut notes)?
        {
            continue;
        }
        remaining.push((key, owner));
    }
    // A cargo home goes with the last build dir that names its checkout.
    let live: BTreeSet<&str> = remaining
        .iter()
        .map(|(_, owner)| owner.checkout_id.as_str())
        .collect();
    let released: Vec<String> = notes
        .iter()
        .filter(|note| note.data.get("reason").and_then(Value::as_str) == Some("released"))
        .filter_map(|note| note.data.get("checkout_id").and_then(Value::as_str))
        .map(str::to_string)
        .collect();
    for checkout in released {
        if !live.contains(checkout.as_str()) {
            let path = home.path("build/cargo-homes").join(&checkout);
            trash::trash(host, home, &path, &format!("cargo-home-{checkout}"))?;
        }
    }
    let mut total: u64 = remaining.iter().map(|(_, owner)| owner.bytes).sum();
    remaining.sort_by_key(|(_, owner)| owner.last_used_ms);
    for (key, owner) in &remaining {
        if total <= config.effective_build_dir_budget_bytes() && !under_low_disk() {
            break;
        }
        if Some(key.as_str()) == keep_build {
            continue;
        }
        if evict_build(host, home, key, owner, "budget", &mut notes)? {
            total = total.saturating_sub(owner.bytes);
        }
    }
    if fail_on_low_disk
        && let Some(free) = free_bytes(home)
        && free < low_disk
    {
        return Err(Error::operational(
            "build.disk_full",
            format!("{free} bytes free is under build.low_disk_bytes = {low_disk} after eviction"),
        ));
    }
    Ok(notes)
}

/// Remove the use record and the stat caches of one lock set.
fn remove_set_files(host: &Host<'_>, home: &Home, id: &str) {
    for path in [
        vendor::used_path(home, id),
        crate::vendor_stat::entry_path(home, id),
        crate_stat::path(home, id),
        crate_stat::path_v2(home, id),
    ] {
        let _ = host.fs.remove_file(&path);
    }
}

fn evict_build(
    host: &Host<'_>,
    home: &Home,
    key: &str,
    owner: &Owner,
    reason: &str,
    notes: &mut Vec<Note>,
) -> Result<bool> {
    let lock = crate::build_lock_path(home, key);
    let Some(handle) = try_lock_with(host.fs, &lock, LockMode::Exclusive)? else {
        return Ok(false);
    };
    host.barrier()?;
    trash::trash(
        host,
        home,
        &home.path("build/cargo/dirs").join(key),
        &format!("build-{key}"),
    )?;
    let _ = host.fs.remove_file(&build_dir::owner_path(home, key));
    drop(handle);
    notes.push(Note {
        kind: "build.evicted",
        data: json!({
            "buildkey": key,
            "checkout_id": owner.checkout_id,
            "root": owner.root,
            "bytes": owner.bytes,
            "reason": reason,
        }),
    });
    Ok(true)
}

fn read_owners(host: &Host<'_>, home: &Home) -> Vec<(String, Owner)> {
    let mut out = Vec::new();
    let Ok(entries) = host.fs.read_dir(&home.path("build/cargo/owners")) else {
        return out;
    };
    for entry in entries {
        let Some(key) = entry.name.strip_suffix(".json") else {
            continue;
        };
        if let Some(owner) = build_dir::read_owner(host, home, key) {
            out.push((key.to_string(), owner));
        }
    }
    out
}

/// One vendor dir the budget pass may evict.
struct VendorCandidate {
    id: String,
    last_used_ms: u64,
    bytes: u64,
    /// The `used` record as read, `None` when the dir has none.
    used: Option<(u64, u64)>,
}

/// `(last_used_ms, bytes)` from one `used` file.
fn read_used_one(host: &Host<'_>, home: &Home, id: &str) -> Option<(u64, u64)> {
    let bytes = host
        .fs
        .read(&home.path("build/vendor/used").join(id))
        .ok()?;
    let value = serde_json::from_slice::<Value>(&bytes).ok()?;
    Some((
        value
            .get("last_used_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        value.get("bytes").and_then(Value::as_u64).unwrap_or(0),
    ))
}

/// Every vendor dir with a `used` file, plus every vendor dir without one
/// (a run that died before `finish`) whose mtime, taken as its last use, is
/// older than the grace window. Its size is the marker's `bytes`, else the
/// summed file size.
fn vendor_candidates(host: &Host<'_>, home: &Home, grace_ms: u64) -> Vec<VendorCandidate> {
    let mut out = Vec::new();
    let names = |dir: &str| {
        host.fs
            .read_dir(&home.path(dir))
            .map(|entries| entries.into_iter().map(|entry| entry.name).collect())
            .unwrap_or_else(|_| Vec::new())
    };
    // A `used` file whose dir is gone is still a candidate: evicting it
    // releases the root that would otherwise pin its trees.
    let ids: BTreeSet<String> = names("build/vendor/dirs")
        .into_iter()
        .chain(names("build/vendor/used"))
        .filter(|id: &String| {
            id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
        .collect();
    let now = host.clock.wall_ms();
    for id in ids {
        if let Some((last_used_ms, bytes)) = read_used_one(host, home, &id) {
            out.push(VendorCandidate {
                id,
                last_used_ms,
                bytes,
                used: Some((last_used_ms, bytes)),
            });
            continue;
        }
        let top = vendor::dir(home, &id);
        let Some(modified) = host
            .fs
            .metadata(&top)
            .ok()
            .and_then(|meta| meta.modified_ms)
        else {
            continue;
        };
        if now.saturating_sub(modified) < grace_ms {
            continue;
        }
        let bytes =
            vendor::marker_bytes(host, home, &id).unwrap_or_else(|| build_dir::tree_bytes(&top));
        out.push(VendorCandidate {
            id,
            last_used_ms: modified,
            bytes,
            used: None,
        });
    }
    out
}

fn purge_receipts(host: &Host<'_>, home: &Home) -> Result<()> {
    let dir = home.path("build/receipts");
    let Ok(entries) = host.fs.read_dir(&dir) else {
        return Ok(());
    };
    let now = host.clock.wall_ms();
    for entry in entries {
        let path = dir.join(&entry.name);
        if let Ok(meta) = host.fs.metadata(&path)
            && let Some(modified) = meta.modified_ms
            && now.saturating_sub(modified) >= RECEIPT_RETENTION_MS
        {
            host.barrier()?;
            let _ = host.fs.remove_file(&path);
        }
    }
    Ok(())
}

/// Reclaimed count, reclaimed bytes, and busy-lock skips for one clean area.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct BridgeCleanArea {
    pub removed: usize,
    pub bytes: u64,
    pub skipped_busy: usize,
}

/// Result of cleaning bridge cargo build dirs and vendor dirs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct BridgeCleanReport {
    pub cargo: BridgeCleanArea,
    pub vendor: BridgeCleanArea,
}

fn dir_mtime_ms(path: &Path) -> u64 {
    std::fs::symlink_metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_millis() as u64)
}

fn paths_match(host: &Host<'_>, candidate: &str, target: &Path) -> bool {
    if candidate.is_empty() {
        return false;
    }
    let cand = Path::new(candidate);
    if cand == target {
        return true;
    }
    let canon_cand = host
        .fs
        .canonicalize(cand)
        .unwrap_or_else(|_| cand.to_path_buf());
    let canon_target = host
        .fs
        .canonicalize(target)
        .unwrap_or_else(|_| target.to_path_buf());
    canon_cand == canon_target
}

/// Clean bridge build dirs (`build/cargo/dirs`, `build/cargo-homes`) and,
/// when `scope_checkout` is `None` and `keep_latest` is `None` or `Some(0)`,
/// materialized vendor dirs (`build/vendor/dirs`) and the crate directories
/// (`build/vendor/c`) of every set that is not busy. Busy locks are skipped.
pub fn clean_bridge(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    scope_checkout: Option<(&str, &Path)>,
    keep_latest: Option<usize>,
    dry_run: bool,
) -> Result<BridgeCleanReport> {
    let mut report = BridgeCleanReport::default();

    // 1. Cargo bridge build dirs (both owner-tracked and orphan directories).
    let mut seen_keys = BTreeSet::new();
    let mut entries: Vec<(String, Owner)> = Vec::new();
    for (key, owner) in read_owners(host, home) {
        seen_keys.insert(key.clone());
        entries.push((key, owner));
    }
    if let Ok(dirs) = host.fs.read_dir(&home.path("build/cargo/dirs")) {
        for entry in dirs {
            if !entry.is_dir || seen_keys.contains(&entry.name) {
                continue;
            }
            let dir = home.path("build/cargo/dirs").join(&entry.name);
            entries.push((
                entry.name.clone(),
                Owner {
                    v: 1,
                    checkout_id: String::new(),
                    root: String::new(),
                    session: None,
                    toolchain_id: String::new(),
                    target: String::new(),
                    last_used_ms: dir_mtime_ms(&dir),
                    bytes: trash::tree_bytes(&dir),
                    packages: BTreeMap::new(),
                },
            ));
        }
    }
    // Newest first.
    entries.sort_by(|a, b| {
        b.1.last_used_ms
            .cmp(&a.1.last_used_ms)
            .then_with(|| a.0.cmp(&b.0))
    });

    let matching: Vec<(String, Owner)> = entries
        .iter()
        .filter(|(_, owner)| match scope_checkout {
            None => true,
            Some((checkout_id, root)) => {
                (!owner.checkout_id.is_empty() && owner.checkout_id == checkout_id)
                    || paths_match(host, &owner.root, root)
            }
        })
        .cloned()
        .collect();

    let keep = keep_latest.unwrap_or(0);
    let mut surviving_checkouts: BTreeSet<String> = entries
        .iter()
        .filter(|(k, _)| !matching.iter().skip(keep).any(|(mk, _)| mk == k))
        .filter(|(_, o)| !o.checkout_id.is_empty())
        .map(|(_, o)| o.checkout_id.clone())
        .collect();

    for (key, owner) in matching.into_iter().skip(keep) {
        let dir = home.path("build/cargo/dirs").join(&key);
        let size = trash::tree_bytes(&dir);
        if dry_run {
            if dir.exists() || build_dir::owner_path(home, &key).exists() {
                report.cargo.removed += 1;
                report.cargo.bytes = report.cargo.bytes.saturating_add(size);
            }
            continue;
        }
        let lock = crate::build_lock_path(home, &key);
        let Some(handle) = try_lock_with(host.fs, &lock, LockMode::Exclusive)? else {
            report.cargo.skipped_busy += 1;
            if !owner.checkout_id.is_empty() {
                surviving_checkouts.insert(owner.checkout_id);
            }
            continue;
        };
        let trashed = trash::trash_now(host, home, &dir, &format!("build-{key}"))?;
        let _ = host.fs.remove_file(&build_dir::owner_path(home, &key));
        drop(handle);
        if let Some(trashed) = trashed {
            trash::remove_tree(&trashed);
        }
        report.cargo.removed += 1;
        report.cargo.bytes = report.cargo.bytes.saturating_add(size);
    }

    // Remove unreferenced per-checkout cargo-homes within scope.
    let cargo_homes = home.path("build/cargo-homes");
    if let Ok(home_entries) = host.fs.read_dir(&cargo_homes) {
        for entry in home_entries {
            let cid = &entry.name;
            let in_scope = match scope_checkout {
                None => !surviving_checkouts.contains(cid),
                Some((checkout_id, _)) => cid == checkout_id && !surviving_checkouts.contains(cid),
            };
            if !in_scope {
                continue;
            }
            let path = cargo_homes.join(cid);
            let size = trash::tree_bytes(&path);
            if dry_run {
                report.cargo.removed += 1;
                report.cargo.bytes = report.cargo.bytes.saturating_add(size);
            } else if let Some(trashed) =
                trash::trash_now(host, home, &path, &format!("cargo-home-{cid}"))?
            {
                trash::remove_tree(&trashed);
                report.cargo.removed += 1;
                report.cargo.bytes = report.cargo.bytes.saturating_add(size);
            }
        }
    }

    // 2. Vendor dirs (only `--all` without `--keep-latest N > 0`).
    if scope_checkout.is_none() && keep == 0 {
        let mut ids: BTreeSet<String> = ["build/vendor/dirs", "build/vendor/used"]
            .into_iter()
            .filter_map(|sub| host.fs.read_dir(&home.path(sub)).ok())
            .flatten()
            .map(|e| e.name)
            .filter(|id| {
                id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
            .collect();
        if !ids.is_empty() || host.fs.metadata(&crate::crates_root(home)).is_ok() {
            if dry_run {
                report.vendor.bytes = crate_gc::measure(host, home);
                for id in ids {
                    let top = vendor::dir(home, &id);
                    let size = trash::tree_bytes(&top);
                    report.vendor.removed += 1;
                    report.vendor.bytes = report.vendor.bytes.saturating_add(size);
                }
            } else {
                let guard = cas.lock_roots()?;
                let mut to_delete: Vec<PathBuf> = Vec::new();
                for id in std::mem::take(&mut ids) {
                    let lock = crate::vendor_lock_path(home, &id);
                    let Some(handle) = try_lock_with(host.fs, &lock, LockMode::Exclusive)? else {
                        report.vendor.skipped_busy += 1;
                        continue;
                    };
                    let top = vendor::dir(home, &id);
                    let size = trash::tree_bytes(&top);
                    let trashed = trash::trash_now(host, home, &top, &format!("vendor-{id}"))?;
                    guard.release(&vendor::root_id(&id)?)?;
                    remove_set_files(host, home, &id);
                    drop(handle);
                    if let Some(trashed) = trashed {
                        to_delete.push(trashed);
                    }
                    report.vendor.removed += 1;
                    report.vendor.bytes = report.vendor.bytes.saturating_add(size);
                }
                for (trashed, bytes) in crate_gc::sweep(host, home, &guard)? {
                    to_delete.push(trashed);
                    report.vendor.bytes = report.vendor.bytes.saturating_add(bytes);
                }
                drop(guard);
                for trashed in to_delete {
                    trash::remove_tree(&trashed);
                }
            }
        }
    }

    Ok(report)
}
