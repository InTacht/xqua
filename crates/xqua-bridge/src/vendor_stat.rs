//! The dev-run vendor stat cache.
//!
//! ```text
//! <home>/build/vendor/statcache/<vendor_id>.json   one entry per vendor dir
//! <home>/build/vendor/statcache/clock              same-filesystem clock
//! ```
//!
//! A dev run may accept the vendor dir without rehashing it when every file
//! and directory below the top still has the `(path, size, mtime, ctime,
//! inode, mode)` recorded after the last full verify, no entry was added or
//! removed, and every recorded mtime and ctime is at least 1 s older than
//! `hashed_at`: the mtime of the clock file rewritten before that full
//! verify, on the same device (the engine stat cache's racy rule). Anything
//! else, including a missing or unreadable entry, falls back to the full
//! rehash, which repairs a bad directory as before. Gate runs never read or
//! write this cache.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use serde_json::Value;
use xqua_home::Home;

use crate::vendor::{FileEntry, MARKER, MARKER_VERSION};

/// Version 3 is the flat line format without per-file digests. Version 2
/// entries read as `None` once and are rewritten by the next full verify.
const VERSION: u32 = 3;
/// Walk threads: `min(8, available_parallelism)`.
const MAX_WALKERS: usize = 8;
pub(crate) const MARGIN_NS: i128 = 1_000_000_000;
const MAX_SETTLE_ATTEMPTS: usize = 4;
const SETTLE_SLACK_NS: i128 = 15_000_000;
const MAX_SETTLE_SLEEP_NS: i128 = 2 * MARGIN_NS;

/// `(size, mtime_ns, ctime_ns, inode, mode)`.
pub(crate) type Tuple = (u64, i128, i128, u64, u32);

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    v: u32,
    vendor_id: String,
    dev: u64,
    hashed_at_ns: i128,
    files_digest: String,
    file_count: u64,
    dir_count: u64,
    total_bytes: u64,
    /// Relative path to its tuple, sorted by path.
    files: Vec<(String, Tuple)>,
    /// Relative directory path below the top to its tuple, sorted by path.
    dirs: Vec<(String, Tuple)>,
}

/// What a stat walk found below the top, the root marker excluded.
#[derive(PartialEq, Eq)]
pub(crate) struct Stats {
    pub(crate) dev: u64,
    /// The device of every entry that is not on `dev`; empty after a walk of
    /// one device.
    pub(crate) other_devs: BTreeMap<String, u64>,
    pub(crate) files: BTreeMap<String, Tuple>,
    pub(crate) dirs: BTreeMap<String, Tuple>,
}

/// The clock that stamps one full verify: `(dev, mtime_ns)` of the rewritten
/// clock file.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Clock {
    pub(crate) dev: u64,
    pub(crate) mtime_ns: i128,
    pub(crate) ctime_ns: i128,
}

impl Clock {
    /// No change after the clock was read gets an older time.
    pub(crate) fn oldest_ns(&self) -> i128 {
        self.mtime_ns.min(self.ctime_ns)
    }
}

fn dir(home: &Home) -> PathBuf {
    home.path("build/vendor/statcache")
}

pub(crate) fn entry_path(home: &Home, vendor_id: &str) -> PathBuf {
    dir(home).join(format!("{vendor_id}.json"))
}

pub(crate) fn tuple_of(stat: &xqua_os::FileStat) -> Tuple {
    (stat.size, stat.mtime_ns, stat.ctime_ns, stat.ino, stat.mode)
}

fn entry_stat(path: &Path) -> Option<xqua_os::FileStat> {
    #[allow(unused_mut)]
    let mut stat = xqua_os::file_stat(path).ok()??;
    #[cfg(test)]
    if stat.is_dir && tests::is_on_two_devices(path) {
        stat.dev += 1;
    }
    Some(stat)
}

/// Walk one directory `path` (relative `prefix`) and everything below it,
/// into `stats`. `None` when anything is neither a regular file nor a
/// directory, a name is not UTF-8, a read fails, or, with `one_device`, an
/// entry is not on `stats.dev`. A top-level file `skip` is left out.
fn walk_into(
    path: &Path,
    prefix: &str,
    one_device: bool,
    skip: Option<&str>,
    stats: &mut Stats,
) -> Option<()> {
    let mut stack = vec![(path.to_path_buf(), prefix.to_string())];
    while let Some((path, prefix)) = stack.pop() {
        for entry in std::fs::read_dir(&path).ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let ft = entry.file_type().ok()?;
            if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
                return None;
            }
            let stat = entry_stat(&entry.path())?;
            if stat.is_symlink || stat.is_dir != ft.is_dir() {
                return None;
            }
            if stat.dev != stats.dev {
                if one_device {
                    return None;
                }
                stats.other_devs.insert(rel.clone(), stat.dev);
            }
            let tuple = tuple_of(&stat);
            if stat.is_dir {
                stats.dirs.insert(rel.clone(), tuple);
                stack.push((entry.path(), rel));
            } else if !(prefix.is_empty() && Some(name.as_str()) == skip) {
                stats.files.insert(rel, tuple);
            }
        }
    }
    Some(())
}

/// Every regular file and directory below `top`, on this thread and on any
/// device: an overlay can report another one for directories than for files.
/// `None` as in [`walk_into`], and when `top` is not a directory.
pub(crate) fn walk_all(top: &Path) -> Option<Stats> {
    let top_stat = entry_stat(top)?;
    if top_stat.is_symlink || !top_stat.is_dir {
        return None;
    }
    let mut stats = Stats {
        dev: top_stat.dev,
        other_devs: BTreeMap::new(),
        files: BTreeMap::new(),
        dirs: BTreeMap::new(),
    };
    walk_into(top, "", false, None, &mut stats)?;
    Some(stats)
}

/// Every regular file and directory below `top` with its tuple, or `None`
/// when anything else is there, a device differs, or a read fails. The top
/// level (files directly under `top` and each top-level dir's own entry) is
/// listed here; the top-level dirs are walked on up to [`MAX_WALKERS`]
/// scoped threads and merged into the same ordered maps.
/// A walker that cannot be spawned or that panics makes the walk `None`, so
/// the caller runs the full rehash.
fn stat_walk(top: &Path) -> Option<Stats> {
    let top_stat = xqua_os::file_stat(top).ok()??;
    if top_stat.is_symlink || !top_stat.is_dir {
        return None;
    }
    let dev = top_stat.dev;
    let mut stats = Stats {
        dev,
        other_devs: BTreeMap::new(),
        files: BTreeMap::new(),
        dirs: BTreeMap::new(),
    };
    let mut subdirs = Vec::new();
    for entry in std::fs::read_dir(top).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name().into_string().ok()?;
        let ft = entry.file_type().ok()?;
        if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
            return None;
        }
        let stat = xqua_os::file_stat(&entry.path()).ok()??;
        if stat.is_symlink || stat.dev != dev || stat.is_dir != ft.is_dir() {
            return None;
        }
        let tuple = tuple_of(&stat);
        if stat.is_dir {
            stats.dirs.insert(name.clone(), tuple);
            subdirs.push(name);
        } else if name != MARKER {
            stats.files.insert(name, tuple);
        }
    }
    let walkers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, MAX_WALKERS)
        .min(subdirs.len().max(1));
    let next = &AtomicUsize::new(0);
    let subdirs = &subdirs;
    #[cfg(test)]
    let fault = tests::FAULT.with(std::cell::Cell::get);
    let parts: Option<Vec<Stats>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(walkers);
        for _n in 0..walkers {
            #[cfg(test)]
            let inject_panic = fault == tests::Fault::Panic && _n == walkers - 1;
            let walker = move || {
                #[cfg(test)]
                if inject_panic {
                    panic!("injected walker panic");
                }
                let mut part = Stats {
                    dev,
                    other_devs: BTreeMap::new(),
                    files: BTreeMap::new(),
                    dirs: BTreeMap::new(),
                };
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(name) = subdirs.get(i) else {
                        return Some(part);
                    };
                    if walk_into(&top.join(name), name, true, None, &mut part).is_none() {
                        // Stop the others early; the result is `None` anyway.
                        next.store(usize::MAX / 2, Ordering::Relaxed);
                        return None;
                    }
                }
            };
            #[cfg(test)]
            let spawned = if fault == tests::Fault::Spawn && _n == walkers - 1 {
                Err(std::io::Error::other("injected spawn failure"))
            } else {
                std::thread::Builder::new().spawn_scoped(scope, walker)
            };
            #[cfg(not(test))]
            let spawned = std::thread::Builder::new().spawn_scoped(scope, walker);
            match spawned {
                Ok(handle) => handles.push(Some(handle)),
                Err(_) => {
                    // Stop the spawned walkers early; they are joined below.
                    next.store(usize::MAX / 2, Ordering::Relaxed);
                    handles.push(None);
                    break;
                }
            }
        }
        // Join every handle, so no panic reaches the scope; a panicked
        // walker joins `Err` and makes the walk `None`.
        let mut parts = Some(Vec::with_capacity(walkers));
        for handle in handles {
            let part = handle.and_then(|h| h.join().ok().flatten());
            match (&mut parts, part) {
                (Some(parts), Some(part)) => parts.push(part),
                _ => parts = None,
            }
        }
        parts
    });
    for part in parts? {
        stats.files.extend(part.files);
        stats.dirs.extend(part.dirs);
    }
    Some(stats)
}

/// Rewrite the clock file before a full verify; `None` when it cannot be
/// written, so the verify records nothing.
pub(crate) fn touch_clock(home: &Home) -> Option<Clock> {
    let dir = dir(home);
    std::fs::create_dir_all(&dir).ok()?;
    let clock = dir.join("clock");
    xqua_os::touch_mtime(&clock).ok()?;
    let stat = xqua_os::file_stat(&clock).ok()??;
    Some(Clock {
        dev: stat.dev,
        mtime_ns: stat.mtime_ns,
        ctime_ns: stat.ctime_ns,
    })
}

pub(crate) fn trusted(tuple: &Tuple, hashed_at_ns: i128) -> bool {
    tuple.1 < hashed_at_ns - MARGIN_NS && tuple.2 < hashed_at_ns - MARGIN_NS
}

/// Accept the vendor dir `top` from the stat cache alone: `Some((files_digest,
/// bytes))` when every tuple matches a trusted entry and the marker carries
/// the recorded digest; `None` means "run the full rehash".
pub(crate) fn verify(home: &Home, vendor_id: &str, top: &Path) -> Option<(String, u64)> {
    let bytes = std::fs::read(entry_path(home, vendor_id)).ok()?;
    let entry = Entry::decode(&bytes)?;
    if entry.v != VERSION || entry.vendor_id != vendor_id {
        return None;
    }
    let marker: Value = serde_json::from_slice(&std::fs::read(top.join(MARKER)).ok()?).ok()?;
    if marker.get("v").and_then(Value::as_u64) != Some(MARKER_VERSION)
        || marker.get("vendor_id").and_then(Value::as_str) != Some(vendor_id)
        || marker.get("files_digest").and_then(Value::as_str) != Some(entry.files_digest.as_str())
    {
        return None;
    }
    let total = verify_flat(top, &entry)?;
    (total == entry.total_bytes).then_some((entry.files_digest, total))
}

/// One `read_dir` of an empty vendor dir: only the marker file.
fn empty_top(top: &Path) -> Option<()> {
    let mut marker = false;
    let mut count = 0usize;
    for entry in std::fs::read_dir(top).ok()? {
        count += 1;
        let entry = entry.ok()?;
        let name = entry.file_name();
        let name = name.to_str()?;
        if name != MARKER {
            return None;
        }
        let ft = entry.file_type().ok()?;
        if !ft.is_file() {
            return None;
        }
        let stat = xqua_os::file_stat(&entry.path()).ok()??;
        if stat.is_symlink || stat.is_dir {
            return None;
        }
        marker = true;
    }
    (marker && count == 1).then_some(())
}

enum Child<'a> {
    File(&'a str, &'a Tuple),
    Dir(&'a str, &'a Tuple),
}

impl Child<'_> {
    fn name(&self) -> &str {
        match self {
            Child::File(name, _) | Child::Dir(name, _) => name,
        }
    }
}

fn rest<'a>(rel: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() {
        Some(rel)
    } else {
        rel.strip_prefix(prefix)?.strip_prefix('/')
    }
}

fn children<'a>(
    files: &'a [(String, Tuple)],
    dirs: &'a [(String, Tuple)],
    prefix: &str,
) -> Vec<Child<'a>> {
    let mut out = Vec::new();
    for (rel, tuple) in files {
        let Some(rest) = rest(rel, prefix) else {
            continue;
        };
        if !rest.contains('/') {
            out.push(Child::File(rest, tuple));
        }
    }
    for (rel, tuple) in dirs {
        let Some(rest) = rest(rel, prefix) else {
            continue;
        };
        if !rest.contains('/') {
            out.push(Child::Dir(rest, tuple));
        }
    }
    out.sort_by(|a, b| a.name().cmp(b.name()));
    out
}

fn live_tuple(path: &Path, dev: u64, expect_dir: bool) -> Option<Tuple> {
    let stat = xqua_os::file_stat(path).ok()??;
    if stat.is_symlink || stat.is_dir != expect_dir || stat.dev != dev {
        return None;
    }
    Some(tuple_of(&stat))
}

/// Check one directory level against the sorted slices. `prefix` is empty at
/// the vendor root. Returns the summed file size under this directory.
fn check_level(
    path: &Path,
    prefix: &str,
    files: &[(String, Tuple)],
    dirs: &[(String, Tuple)],
    hashed_at_ns: i128,
    dev: u64,
) -> Option<u64> {
    let mut listed: Vec<std::fs::DirEntry> = std::fs::read_dir(path)
        .ok()?
        .collect::<std::io::Result<_>>()
        .ok()?;
    listed.sort_by_key(|entry| entry.file_name());
    let expected = children(files, dirs, prefix);
    let mut seen = Vec::with_capacity(listed.len());
    for entry in &listed {
        let name = entry.file_name();
        let name = name.to_str()?;
        let ft = entry.file_type().ok()?;
        if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
            return None;
        }
        if prefix.is_empty() && name == MARKER {
            if !ft.is_file() {
                return None;
            }
            let stat = xqua_os::file_stat(&entry.path()).ok()??;
            if stat.is_symlink || stat.is_dir {
                return None;
            }
            continue;
        }
        seen.push(name.to_string());
    }
    if seen.len() != expected.len() {
        return None;
    }
    let mut total = 0u64;
    let mut nested: Vec<(std::path::PathBuf, String)> = Vec::new();
    for (name, child) in seen.into_iter().zip(expected) {
        if name != child.name() {
            return None;
        }
        let child_path = path.join(&name);
        let expect_dir = matches!(child, Child::Dir(..));
        let now = live_tuple(&child_path, dev, expect_dir)?;
        if !trusted(&now, hashed_at_ns) {
            return None;
        }
        match child {
            Child::File(_, recorded) => {
                if now != *recorded {
                    return None;
                }
                total += now.0;
            }
            Child::Dir(_, recorded) => {
                if now != *recorded {
                    return None;
                }
                let next = if prefix.is_empty() {
                    name.to_string()
                } else {
                    format!("{prefix}/{name}")
                };
                nested.push((child_path, next));
            }
        }
    }
    for (child_path, next) in nested {
        total += check_level(&child_path, &next, files, dirs, hashed_at_ns, dev)?;
    }
    Some(total)
}

fn verify_flat(top: &Path, entry: &Entry) -> Option<u64> {
    if entry.files.is_empty() && entry.dirs.is_empty() {
        empty_top(top)?;
        return Some(0);
    }
    let top_stat = xqua_os::file_stat(top).ok()??;
    if top_stat.is_symlink || !top_stat.is_dir || top_stat.dev != entry.dev {
        return None;
    }
    let dev = top_stat.dev;
    // Top level on this thread. Each top-level crate directory is one worker
    // slice, so an empty vendor never starts the pool.
    let mut listed: Vec<std::fs::DirEntry> = std::fs::read_dir(top)
        .ok()?
        .collect::<std::io::Result<_>>()
        .ok()?;
    listed.sort_by_key(|entry| entry.file_name());
    let expected = children(&entry.files, &entry.dirs, "");
    let mut names = Vec::new();
    for entry_dir in &listed {
        let name = entry_dir.file_name();
        let name = name.to_str()?;
        let ft = entry_dir.file_type().ok()?;
        if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
            return None;
        }
        if name == MARKER {
            if !ft.is_file() {
                return None;
            }
            let stat = xqua_os::file_stat(&entry_dir.path()).ok()??;
            if stat.is_symlink || stat.is_dir {
                return None;
            }
            continue;
        }
        names.push(name.to_string());
    }
    if names.len() != expected.len() {
        return None;
    }
    let mut total = 0u64;
    let mut crates = Vec::new();
    for (name, child) in names.iter().zip(expected) {
        if name != child.name() {
            return None;
        }
        let child_path = top.join(name);
        let expect_dir = matches!(child, Child::Dir(..));
        let now = live_tuple(&child_path, dev, expect_dir)?;
        if !trusted(&now, entry.hashed_at_ns) {
            return None;
        }
        match child {
            Child::File(_, recorded) => {
                if now != *recorded {
                    return None;
                }
                total += now.0;
            }
            Child::Dir(_, recorded) => {
                if now != *recorded {
                    return None;
                }
                crates.push(name.clone());
            }
        }
    }
    if crates.is_empty() {
        return Some(total);
    }
    let hashed_at_ns = entry.hashed_at_ns;
    let files = &entry.files;
    let dirs = &entry.dirs;
    let walkers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, MAX_WALKERS)
        .min(crates.len());
    let next = &AtomicUsize::new(0);
    let crates = &crates;
    #[cfg(test)]
    let fault = tests::FAULT.with(std::cell::Cell::get);
    let parts: Option<Vec<u64>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(walkers);
        for index in 0..walkers {
            #[cfg(test)]
            let inject_panic = fault == tests::Fault::Panic && index + 1 == walkers;
            #[cfg(not(test))]
            let inject_panic = {
                let _ = index;
                false
            };
            let walker = move || {
                if inject_panic {
                    panic!("injected walker panic");
                }
                let mut sum = 0u64;
                while let Some(prefix) = crates.get(next.fetch_add(1, Ordering::Relaxed)) {
                    sum += check_level(&top.join(prefix), prefix, files, dirs, hashed_at_ns, dev)?;
                }
                Some(sum)
            };
            #[cfg(test)]
            let spawned = if fault == tests::Fault::Spawn && index + 1 == walkers {
                Err(std::io::Error::other("injected spawn failure"))
            } else {
                std::thread::Builder::new().spawn_scoped(scope, walker)
            };
            #[cfg(not(test))]
            let spawned = std::thread::Builder::new().spawn_scoped(scope, walker);
            match spawned {
                Ok(handle) => handles.push(Some(handle)),
                Err(_) => {
                    handles.push(None);
                    break;
                }
            }
        }
        let mut parts = Some(Vec::with_capacity(handles.len()));
        for handle in handles {
            let part = handle.and_then(|h| h.join().ok().flatten());
            match (&mut parts, part) {
                (Some(parts), Some(part)) => parts.push(part),
                _ => parts = None,
            }
        }
        parts
    });
    for part in parts? {
        total += part;
    }
    Some(total)
}

/// After a full verify that passed with `files` and `digest`, record the
/// tuples of a fresh stat walk. Nothing is written when any entry changed
/// after the clock (its time is not below `hashed_at` minus the margin), the
/// device differs, or a hashed file is missing: the next dev run then
/// rehashes again. A cache file: a torn or lost one only costs a rehash, so
/// it is replaced by rename without fsync.
pub(crate) fn record(
    home: &Home,
    vendor_id: &str,
    top: &Path,
    clock: Clock,
    files: &[FileEntry],
    digest: &str,
) {
    let Some(stats) = stat_walk(top) else {
        return;
    };
    write_entry(home, vendor_id, stats, clock, files, digest);
}

/// Immediately after `vendor::materialize` finishes under the exclusive lock
/// on a dev run, settle the same-filesystem clock past `MARGIN_NS` and record
/// the stat cache entry without re-reading any file contents. Any failure
/// (cross-device clock, frozen clock after bounded retries, or external
/// mutation observed by `post != pre`) aborts silently so the caller falls
/// back to a full rehash.
pub(crate) fn record_after_materialize(
    home: &Home,
    vendor_id: &str,
    top: &Path,
    files: &[FileEntry],
    digest: &str,
) {
    let Some(pre) = stat_walk(top) else {
        return;
    };
    if pre.files.len() != files.len() {
        return;
    }
    let max_ts = pre
        .files
        .values()
        .chain(pre.dirs.values())
        .map(|t| t.1.max(t.2))
        .max();
    let clock = match max_ts {
        None => {
            let Some(clock) = touch_clock(home) else {
                return;
            };
            if clock.dev != pre.dev {
                return;
            }
            clock
        }
        Some(max_ts) => {
            let target = max_ts.saturating_add(MARGIN_NS);
            let mut slept_ns: i128 = 0;
            let mut settled = None;
            for attempt in 0..MAX_SETTLE_ATTEMPTS {
                let Some(clock) = touch_clock(home) else {
                    return;
                };
                if clock.dev != pre.dev {
                    return;
                }
                if clock.mtime_ns > target {
                    settled = Some(clock);
                    break;
                }
                if attempt + 1 == MAX_SETTLE_ATTEMPTS || slept_ns >= MAX_SETTLE_SLEEP_NS {
                    break;
                }
                let remaining = target.saturating_sub(clock.mtime_ns);
                let wait_ns = (remaining.clamp(1_000_000, MARGIN_NS) + SETTLE_SLACK_NS)
                    .min(MAX_SETTLE_SLEEP_NS - slept_ns);
                std::thread::sleep(std::time::Duration::from_nanos(wait_ns.max(1) as u64));
                slept_ns += wait_ns;
            }
            let Some(clock) = settled else {
                return;
            };
            clock
        }
    };
    let Some(post) = stat_walk(top) else {
        return;
    };
    if post != pre {
        return;
    }
    write_entry(home, vendor_id, post, clock, files, digest);
}

fn write_entry(
    home: &Home,
    vendor_id: &str,
    stats: Stats,
    clock: Clock,
    files: &[FileEntry],
    digest: &str,
) {
    if stats.dev != clock.dev || stats.files.len() != files.len() {
        return;
    }
    let mut recorded = Vec::with_capacity(files.len());
    let mut total_bytes = 0u64;
    for (rel, mode, _sha) in files {
        match stats.files.get(rel) {
            Some(tuple) if tuple.4 == *mode && trusted(tuple, clock.mtime_ns) => {
                total_bytes += tuple.0;
                recorded.push((rel.clone(), *tuple));
            }
            _ => return,
        }
    }
    recorded.sort_by(|a, b| a.0.cmp(&b.0));
    if !stats
        .dirs
        .values()
        .all(|tuple| trusted(tuple, clock.mtime_ns))
    {
        return;
    }
    let mut dirs: Vec<(String, Tuple)> = stats.dirs.into_iter().collect();
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    let entry = Entry {
        v: VERSION,
        vendor_id: vendor_id.to_string(),
        dev: stats.dev,
        hashed_at_ns: clock.mtime_ns,
        files_digest: digest.to_string(),
        file_count: recorded.len() as u64,
        dir_count: dirs.len() as u64,
        total_bytes,
        files: recorded,
        dirs,
    };
    let body = entry.encode();
    let path = entry_path(home, vendor_id);
    let temp = path.with_extension(format!(
        "{}.tmp",
        xqua_os::random_16_hex().unwrap_or_default()
    ));
    if std::fs::write(&temp, body).is_err() || xqua_os::replace_file(&temp, &path).is_err() {
        let _ = std::fs::remove_file(&temp);
    }
}

impl Entry {
    /// The compact form: a header line, then one line per entry with a
    /// length-prefixed path (any byte but the length is safe in it):
    ///
    /// ```text
    /// xqua-vendor-stat <v> <vendor_id> <dev> <hashed_at_ns> <files_digest> <file_count> <dir_count> <total_bytes>
    /// f <len>:<path> <size> <mtime> <ctime> <ino> <mode>
    /// d <len>:<path> <size> <mtime> <ctime> <ino> <mode>
    /// ```
    fn encode(&self) -> Vec<u8> {
        let mut out = format!(
            "xqua-vendor-stat {} {} {} {} {} {} {} {}\n",
            self.v,
            self.vendor_id,
            self.dev,
            self.hashed_at_ns,
            self.files_digest,
            self.file_count,
            self.dir_count,
            self.total_bytes
        )
        .into_bytes();
        for (rel, tuple) in &self.files {
            out.extend_from_slice(entry_line("f", rel, tuple).as_bytes());
        }
        for (rel, tuple) in &self.dirs {
            out.extend_from_slice(entry_line("d", rel, tuple).as_bytes());
        }
        out
    }

    /// Parse [`Entry::encode`]'s output; any deviation is `None`.
    fn decode(bytes: &[u8]) -> Option<Entry> {
        let mut cur = Cursor::new(bytes);
        if cur.word()? != "xqua-vendor-stat" {
            return None;
        }
        let v = cur.word()?.parse().ok()?;
        let vendor_id = cur.word()?.to_string();
        let dev = cur.word()?.parse().ok()?;
        let hashed_at_ns = cur.word()?.parse().ok()?;
        let files_digest = cur.word()?.to_string();
        let file_count = cur.word()?.parse().ok()?;
        let dir_count = cur.word()?.parse().ok()?;
        let total_bytes = cur.last()?.parse().ok()?;
        let mut entry = Entry {
            v,
            vendor_id,
            dev,
            hashed_at_ns,
            files_digest,
            file_count,
            dir_count,
            total_bytes,
            files: Vec::new(),
            dirs: Vec::new(),
        };
        while !cur.at_end() {
            let (kind, rel, tuple) = parse_entry(&mut cur)?;
            match kind {
                "f" => {
                    if entry.files.last().is_some_and(|(prev, _)| prev >= &rel) {
                        return None;
                    }
                    entry.files.push((rel, tuple));
                }
                "d" => {
                    if entry.dirs.last().is_some_and(|(prev, _)| prev >= &rel) {
                        return None;
                    }
                    entry.dirs.push((rel, tuple));
                }
                _ => return None,
            }
        }
        let summed: u64 = entry.files.iter().map(|(_, tuple)| tuple.0).sum();
        if entry.files.len() as u64 != entry.file_count
            || entry.dirs.len() as u64 != entry.dir_count
            || summed != entry.total_bytes
        {
            return None;
        }
        Some(entry)
    }
}

/// One line of an entry file: the kind, a length-prefixed path, the tuple.
pub(crate) fn entry_line(kind: &str, rel: &str, t: &Tuple) -> String {
    format!(
        "{kind} {}:{rel} {} {} {} {} {}\n",
        rel.len(),
        t.0,
        t.1,
        t.2,
        t.3,
        t.4
    )
}

/// Parse one [`entry_line`].
pub(crate) fn parse_entry<'a>(cur: &mut Cursor<'a>) -> Option<(&'a str, String, Tuple)> {
    let kind = cur.word()?;
    let rel = cur.path()?;
    let tuple = (
        cur.word()?.parse().ok()?,
        cur.word()?.parse().ok()?,
        cur.word()?.parse().ok()?,
        cur.word()?.parse().ok()?,
        cur.last()?.parse().ok()?,
    );
    Some((kind, rel, tuple))
}

/// A forward reader over one entry file.
pub(crate) struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Cursor { bytes, at: 0 }
    }

    pub(crate) fn at_end(&self) -> bool {
        self.at >= self.bytes.len()
    }

    /// The UTF-8 text up to `stop` (consumed, never newline-crossing).
    fn until(&mut self, stop: u8) -> Option<&'a str> {
        let rest = self.bytes.get(self.at..)?;
        let end = rest.iter().position(|&b| b == stop || b == b'\n')?;
        if rest[end] != stop {
            return None;
        }
        self.at += end + 1;
        std::str::from_utf8(&rest[..end])
            .ok()
            .filter(|t| !t.is_empty())
    }

    /// A space-terminated field.
    pub(crate) fn word(&mut self) -> Option<&'a str> {
        self.until(b' ')
    }

    /// A path with its length in front, `<len>:<path>`, and a space.
    pub(crate) fn path(&mut self) -> Option<String> {
        let len: usize = self.until(b':')?.parse().ok()?;
        let end = self.at.checked_add(len)?;
        let path = std::str::from_utf8(self.bytes.get(self.at..end)?)
            .ok()?
            .to_string();
        if self.bytes.get(end) != Some(&b' ') {
            return None;
        }
        self.at = end + 1;
        Some(path)
    }

    /// The newline-terminated last field of a line.
    pub(crate) fn last(&mut self) -> Option<&'a str> {
        self.until(b'\n')
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::vendor::files_digest;

    /// Test hook: a walker fault injected on this thread's walks.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Fault {
        None,
        Panic,
        Spawn,
    }

    /// Test hook: below these directories, every directory reports another
    /// device than the files, as on an overlay with layers on two devices.
    pub(crate) static TWO_DEVICES: std::sync::Mutex<Vec<PathBuf>> =
        std::sync::Mutex::new(Vec::new());

    pub(super) fn is_on_two_devices(path: &Path) -> bool {
        let roots = TWO_DEVICES.lock().unwrap();
        roots.iter().any(|root| path.starts_with(root))
    }

    thread_local! {
        pub(crate) static FAULT: std::cell::Cell<Fault> = const { std::cell::Cell::new(Fault::None) };
    }

    #[test]
    fn test_vendor_stat_walker_fault_falls_back() {
        // A walker panic or a failed spawn never escapes the
        // walk; it is `None`, so the stat cache refuses and the caller runs
        // the full rehash. The next walk is unaffected.
        let top = tree("fault");
        let home_dir = xqua_test_support::scratch("vendor-stat-fault-home").join(".xqua");
        std::fs::create_dir_all(&home_dir).unwrap();
        let fs = xqua_os::RealFs;
        let host = xqua_os::Host::new(&fs, &xqua_os::RealClock, &xqua_os::NoFailpoints);
        let env = xqua_home::MapEnv::new().with_var("XQUA_HOME", home_dir.to_str().unwrap());
        let home = Home::resolve(&env, &host).expect("home");
        // Record the tree with a clock past every tuple, so a clean walk is
        // accepted and the faulted ones are the only difference.
        let stats = stat_walk(&top).expect("walk");
        let files: Vec<FileEntry> = stats
            .files
            .iter()
            .map(|(rel, t)| (rel.clone(), t.4, "e".repeat(64)))
            .collect();
        let dirs: Vec<(String, u32)> = stats.dirs.iter().map(|(r, t)| (r.clone(), t.4)).collect();
        let digest = files_digest(&files, &dirs);
        let clock = Clock {
            dev: stats.dev,
            mtime_ns: i128::MAX / 2,
            ctime_ns: i128::MAX / 2,
        };
        let id = "0123456789abcdef0123456789abcdef";
        std::fs::write(
            top.join(MARKER),
            serde_json::json!({"v": MARKER_VERSION, "vendor_id": id, "files_digest": digest})
                .to_string(),
        )
        .unwrap();
        std::fs::create_dir_all(dir(&home)).unwrap();
        record(&home, id, &top, clock, &files, &digest);
        assert!(
            verify(&home, id, &top).is_some(),
            "a clean walk is accepted"
        );
        for fault in [Fault::Panic, Fault::Spawn] {
            FAULT.with(|f| f.set(fault));
            assert!(stat_walk(&top).is_none(), "a faulted walk is None");
            assert!(verify(&home, id, &top).is_none(), "the stat cache refuses");
            FAULT.with(|f| f.set(Fault::None));
            assert!(same(stat_walk(&top), serial_walk(&top)));
        }
    }

    /// The serial walk the parallel one replaced, kept as the reference.
    fn serial_walk(top: &Path) -> Option<Stats> {
        let top_stat = xqua_os::file_stat(top).ok()??;
        if top_stat.is_symlink || !top_stat.is_dir {
            return None;
        }
        let mut stats = Stats {
            dev: top_stat.dev,
            other_devs: BTreeMap::new(),
            files: BTreeMap::new(),
            dirs: BTreeMap::new(),
        };
        walk_into(top, "", true, Some(MARKER), &mut stats)?;
        Some(stats)
    }

    fn same(a: Option<Stats>, b: Option<Stats>) -> bool {
        match (a, b) {
            (None, None) => true,
            (Some(a), Some(b)) => a.dev == b.dev && a.files == b.files && a.dirs == b.dirs,
            _ => false,
        }
    }

    #[cfg(unix)]
    const ODD_NAME: &str = "c d\ne-1.0.0/f g.rs";
    #[cfg(not(unix))]
    const ODD_NAME: &str = "c d-1.0.0/f g.rs";

    fn tree(tag: &str) -> PathBuf {
        let top = xqua_test_support::scratch(&format!("vendor-stat-{tag}")).join("v");
        for (rel, body) in [
            ("alpha-1.0.0/src/lib.rs", "pub fn a() {}\n"),
            ("alpha-1.0.0/Cargo.toml", "[package]\n"),
            ("beta-1.0.0/src/deep/x.rs", "x\n"),
            (ODD_NAME, "odd name\n"),
            ("top.txt", "top\n"),
            (MARKER, "{}"),
        ] {
            let path = top.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, body).unwrap();
        }
        std::fs::create_dir_all(top.join("empty-1.0.0")).unwrap();
        top
    }

    #[cfg(unix)]
    #[test]
    fn test_vendor_stat_parallel_equivalent() {
        use std::os::unix::fs::PermissionsExt;
        let top = tree("equiv");
        let lib = top.join("alpha-1.0.0/src/lib.rs");
        type Mutation = Box<dyn Fn(&Path)>;
        let mutations: Vec<(&str, Mutation)> = vec![
            ("none", Box::new(|_| {})),
            (
                "rename-replace",
                Box::new(move |top: &Path| {
                    let lib = top.join("alpha-1.0.0/src/lib.rs");
                    let tmp = top.join("alpha-1.0.0/src/lib.rs.new");
                    std::fs::write(&tmp, "pub fn b() {}\n").unwrap();
                    std::fs::rename(&tmp, &lib).unwrap();
                }),
            ),
            (
                "ctime only",
                Box::new(|top: &Path| {
                    let path = top.join("beta-1.0.0/src/deep/x.rs");
                    let at = std::fs::metadata(&path).unwrap().modified().unwrap();
                    std::fs::write(&path, "y\n").unwrap();
                    std::fs::File::options()
                        .write(true)
                        .open(&path)
                        .unwrap()
                        .set_modified(at)
                        .unwrap();
                }),
            ),
            (
                "add",
                Box::new(|top: &Path| {
                    std::fs::write(top.join("beta-1.0.0/new.rs"), "n\n").unwrap()
                }),
            ),
            (
                "remove",
                Box::new(|top: &Path| std::fs::remove_file(top.join("top.txt")).unwrap()),
            ),
            (
                "mode",
                Box::new(|top: &Path| {
                    std::fs::set_permissions(
                        top.join("alpha-1.0.0/Cargo.toml"),
                        std::fs::Permissions::from_mode(0o755),
                    )
                    .unwrap()
                }),
            ),
            (
                "symlink",
                Box::new(|top: &Path| {
                    std::os::unix::fs::symlink("x.rs", top.join("beta-1.0.0/src/deep/l")).unwrap()
                }),
            ),
        ];
        for (name, mutate) in mutations {
            mutate(&top);
            assert!(
                same(stat_walk(&top), serial_walk(&top)),
                "{name}: the parallel walk differs from the serial one"
            );
        }
        assert!(lib.exists());
        assert!(stat_walk(&top).is_none(), "a symlink refuses the walk");
    }

    #[test]
    fn test_vendor_stat_compact_round_trip() {
        let top = tree("round-trip");
        let stats = stat_walk(&top).expect("walk");
        assert!(stats.files.contains_key(ODD_NAME));
        let mut files: Vec<(String, Tuple)> =
            stats.files.iter().map(|(k, t)| (k.clone(), *t)).collect();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        let mut dirs: Vec<(String, Tuple)> =
            stats.dirs.iter().map(|(k, t)| (k.clone(), *t)).collect();
        dirs.sort_by(|a, b| a.0.cmp(&b.0));
        let total_bytes = files.iter().map(|(_, tuple)| tuple.0).sum();
        let entry = Entry {
            v: VERSION,
            vendor_id: "0123456789abcdef0123456789abcdef".to_string(),
            dev: stats.dev,
            hashed_at_ns: 42,
            files_digest: "d".repeat(64),
            file_count: files.len() as u64,
            dir_count: dirs.len() as u64,
            total_bytes,
            files,
            dirs,
        };
        let bytes = entry.encode();
        assert_eq!(Entry::decode(&bytes), Some(entry));
        for cut in [1, bytes.len() / 2, bytes.len() - 1] {
            assert_eq!(Entry::decode(&bytes[..cut]), None, "cut at {cut}");
        }
        assert_eq!(Entry::decode(br#"{"v":1}"#), None, "a v1 JSON entry");
    }
}
