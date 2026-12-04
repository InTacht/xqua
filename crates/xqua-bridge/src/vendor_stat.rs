//! The dev-run vendor stat cache (coordinator ruling of 2026-12-03).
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
};

use serde_json::Value;
use xqua_home::Home;

use crate::vendor::{FileEntry, MARKER, MARKER_VERSION, files_digest};

/// Version 2 is the compact line format (2p P2); a version 1 JSON entry
/// reads as `None` once and is rewritten by the next full verify.
const VERSION: u32 = 2;
/// Walk threads: `min(8, available_parallelism)`.
const MAX_WALKERS: usize = 8;
const MARGIN_NS: i128 = 1_000_000_000;

/// `(size, mtime_ns, ctime_ns, inode, mode)`.
type Tuple = (u64, i128, i128, u64, u32);

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    v: u32,
    vendor_id: String,
    dev: u64,
    hashed_at_ns: i128,
    files_digest: String,
    /// Relative path to its tuple and SHA-256.
    files: BTreeMap<String, (Tuple, String)>,
    /// Relative directory path below the top to its tuple.
    dirs: BTreeMap<String, Tuple>,
}

/// What a stat walk found below the top, the root marker excluded.
struct Stats {
    dev: u64,
    files: BTreeMap<String, Tuple>,
    dirs: BTreeMap<String, Tuple>,
}

/// The clock that stamps one full verify: `(dev, mtime_ns)` of the rewritten
/// clock file.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Clock {
    dev: u64,
    mtime_ns: i128,
}

fn dir(home: &Home) -> PathBuf {
    home.path("build/vendor/statcache")
}

pub(crate) fn entry_path(home: &Home, vendor_id: &str) -> PathBuf {
    dir(home).join(format!("{vendor_id}.json"))
}

#[cfg(unix)]
fn tuple(meta: &std::fs::Metadata) -> (u64, Tuple) {
    use std::os::unix::fs::MetadataExt;
    let ns = |secs: i64, nanos: i64| i128::from(secs) * 1_000_000_000 + i128::from(nanos);
    (
        meta.dev(),
        (
            meta.size(),
            ns(meta.mtime(), meta.mtime_nsec()),
            ns(meta.ctime(), meta.ctime_nsec()),
            meta.ino(),
            meta.mode() & 0o7777,
        ),
    )
}

/// Walk one directory `path` (relative `prefix`) and everything below it,
/// into `stats`. `None` when anything is neither a regular file nor a
/// directory, a device differs, a name is not UTF-8, or a read fails.
#[cfg(unix)]
fn walk_into(path: &Path, prefix: &str, dev: u64, stats: &mut Stats) -> Option<()> {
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
            let meta = entry.metadata().ok()?;
            let (entry_dev, tuple) = tuple(&meta);
            if entry_dev != dev {
                return None;
            }
            if meta.is_dir() {
                stats.dirs.insert(rel.clone(), tuple);
                stack.push((entry.path(), rel));
            } else if meta.is_file() {
                if !(prefix.is_empty() && name == MARKER) {
                    stats.files.insert(rel, tuple);
                }
            } else {
                return None;
            }
        }
    }
    Some(())
}

/// Every regular file and directory below `top` with its tuple, or `None`
/// when anything else is there, a device differs, or a read fails. The top
/// level (files directly under `top` and each top-level dir's own entry) is
/// listed here; the top-level dirs are walked on up to [`MAX_WALKERS`]
/// scoped threads and merged into the same ordered maps (2p P2, ruling U6).
/// A walker that cannot be spawned or that panics makes the walk `None`, so
/// the caller runs the full rehash (ruling U13).
#[cfg(unix)]
fn stat_walk(top: &Path) -> Option<Stats> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (dev, _) = tuple(&std::fs::symlink_metadata(top).ok()?);
    let mut stats = Stats {
        dev,
        files: BTreeMap::new(),
        dirs: BTreeMap::new(),
    };
    let mut subdirs = Vec::new();
    for entry in std::fs::read_dir(top).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name().into_string().ok()?;
        let meta = entry.metadata().ok()?;
        let (entry_dev, tuple) = tuple(&meta);
        if entry_dev != dev {
            return None;
        }
        if meta.is_dir() {
            stats.dirs.insert(name.clone(), tuple);
            subdirs.push(name);
        } else if meta.is_file() {
            if name != MARKER {
                stats.files.insert(name, tuple);
            }
        } else {
            return None;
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
                    files: BTreeMap::new(),
                    dirs: BTreeMap::new(),
                };
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(name) = subdirs.get(i) else {
                        return Some(part);
                    };
                    if walk_into(&top.join(name), name, dev, &mut part).is_none() {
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

#[cfg(not(unix))]
fn stat_walk(_top: &Path) -> Option<Stats> {
    None
}

/// Rewrite the clock file before a full verify; `None` when it cannot be
/// written, so the verify records nothing.
pub(crate) fn touch_clock(home: &Home) -> Option<Clock> {
    let dir = dir(home);
    std::fs::create_dir_all(&dir).ok()?;
    let clock = dir.join("clock");
    std::fs::write(&clock, b"").ok()?;
    #[cfg(unix)]
    {
        let (dev, (_, mtime_ns, ..)) = tuple(&std::fs::metadata(&clock).ok()?);
        Some(Clock { dev, mtime_ns })
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn trusted(tuple: &Tuple, hashed_at_ns: i128) -> bool {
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
    let stats = stat_walk(top)?;
    if stats.dev != entry.dev
        || stats.files.len() != entry.files.len()
        || stats.dirs.len() != entry.dirs.len()
    {
        return None;
    }
    for (rel, now) in &stats.dirs {
        if entry.dirs.get(rel) != Some(now) || !trusted(now, entry.hashed_at_ns) {
            return None;
        }
    }
    let mut files: Vec<FileEntry> = Vec::with_capacity(stats.files.len());
    let mut total = 0;
    for (rel, now) in &stats.files {
        let (recorded, sha) = entry.files.get(rel)?;
        if recorded != now || !trusted(now, entry.hashed_at_ns) {
            return None;
        }
        total += now.0;
        files.push((rel.clone(), now.4, sha.clone()));
    }
    let dirs: Vec<(String, u32)> = stats
        .dirs
        .iter()
        .map(|(rel, tuple)| (rel.clone(), tuple.4))
        .collect();
    let digest = files_digest(&files, &dirs);
    (digest == entry.files_digest).then_some((digest, total))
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
    if stats.dev != clock.dev || stats.files.len() != files.len() {
        return;
    }
    let mut recorded = BTreeMap::new();
    for (rel, mode, sha) in files {
        match stats.files.get(rel) {
            Some(tuple) if tuple.4 == *mode && trusted(tuple, clock.mtime_ns) => {
                recorded.insert(rel.clone(), (*tuple, sha.clone()));
            }
            _ => return,
        }
    }
    if !stats
        .dirs
        .values()
        .all(|tuple| trusted(tuple, clock.mtime_ns))
    {
        return;
    }
    let entry = Entry {
        v: VERSION,
        vendor_id: vendor_id.to_string(),
        dev: stats.dev,
        hashed_at_ns: clock.mtime_ns,
        files_digest: digest.to_string(),
        files: recorded,
        dirs: stats.dirs,
    };
    let body = entry.encode();
    let path = entry_path(home, vendor_id);
    let temp = path.with_extension(format!(
        "{}.tmp",
        xqua_os::random_16_hex().unwrap_or_default()
    ));
    if std::fs::write(&temp, body).is_err() || std::fs::rename(&temp, &path).is_err() {
        let _ = std::fs::remove_file(&temp);
    }
}

impl Entry {
    /// The compact form: a header line, then one line per entry with a
    /// length-prefixed path (any byte but the length is safe in it):
    ///
    /// ```text
    /// xqua-vendor-stat <v> <vendor_id> <dev> <hashed_at_ns> <files_digest>
    /// f <len>:<path> <size> <mtime> <ctime> <ino> <mode> <sha256>
    /// d <len>:<path> <size> <mtime> <ctime> <ino> <mode>
    /// ```
    fn encode(&self) -> Vec<u8> {
        let mut out = format!(
            "xqua-vendor-stat {} {} {} {} {}\n",
            self.v, self.vendor_id, self.dev, self.hashed_at_ns, self.files_digest
        )
        .into_bytes();
        let line = |kind: &str, rel: &str, t: &Tuple| {
            format!(
                "{kind} {}:{rel} {} {} {} {} {}",
                rel.len(),
                t.0,
                t.1,
                t.2,
                t.3,
                t.4
            )
        };
        for (rel, (tuple, sha)) in &self.files {
            out.extend_from_slice(format!("{} {sha}\n", line("f", rel, tuple)).as_bytes());
        }
        for (rel, tuple) in &self.dirs {
            out.extend_from_slice(format!("{}\n", line("d", rel, tuple)).as_bytes());
        }
        out
    }

    /// Parse [`Entry::encode`]'s output; any deviation is `None`.
    fn decode(bytes: &[u8]) -> Option<Entry> {
        let mut cur = Cursor { bytes, at: 0 };
        if cur.word()? != "xqua-vendor-stat" {
            return None;
        }
        let v = cur.word()?.parse().ok()?;
        let vendor_id = cur.word()?.to_string();
        let dev = cur.word()?.parse().ok()?;
        let hashed_at_ns = cur.word()?.parse().ok()?;
        let files_digest = cur.last()?.to_string();
        let mut entry = Entry {
            v,
            vendor_id,
            dev,
            hashed_at_ns,
            files_digest,
            files: BTreeMap::new(),
            dirs: BTreeMap::new(),
        };
        while cur.at < bytes.len() {
            let kind = cur.word()?;
            let len: usize = cur.until(b':')?.parse().ok()?;
            let rel = std::str::from_utf8(bytes.get(cur.at..cur.at.checked_add(len)?)?)
                .ok()?
                .to_string();
            cur.at += len;
            if bytes.get(cur.at) != Some(&b' ') {
                return None;
            }
            cur.at += 1;
            let size = cur.word()?.parse().ok()?;
            let mtime = cur.word()?.parse().ok()?;
            let ctime = cur.word()?.parse().ok()?;
            let ino = cur.word()?.parse().ok()?;
            let tuple: Tuple;
            match kind {
                "f" => {
                    let mode = cur.word()?.parse().ok()?;
                    tuple = (size, mtime, ctime, ino, mode);
                    let sha = cur.last()?.to_string();
                    if entry.files.insert(rel, (tuple, sha)).is_some() {
                        return None;
                    }
                }
                "d" => {
                    let mode = cur.last()?.parse().ok()?;
                    tuple = (size, mtime, ctime, ino, mode);
                    if entry.dirs.insert(rel, tuple).is_some() {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        Some(entry)
    }
}

/// A forward reader over one entry file.
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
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
    fn word(&mut self) -> Option<&'a str> {
        self.until(b' ')
    }

    /// The newline-terminated last field of a line.
    fn last(&mut self) -> Option<&'a str> {
        self.until(b'\n')
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// Ruling U13 test hook: a walker fault injected on this thread's walks.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Fault {
        None,
        Panic,
        Spawn,
    }

    thread_local! {
        pub(crate) static FAULT: std::cell::Cell<Fault> = const { std::cell::Cell::new(Fault::None) };
    }

    #[test]
    fn test_vendor_stat_walker_fault_falls_back() {
        // Ruling U13: a walker panic or a failed spawn never escapes the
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

    /// The serial walk 2p P2 replaced, kept as the reference.
    fn serial_walk(top: &Path) -> Option<Stats> {
        let (dev, _) = tuple(&std::fs::symlink_metadata(top).ok()?);
        let mut stats = Stats {
            dev,
            files: BTreeMap::new(),
            dirs: BTreeMap::new(),
        };
        walk_into(top, "", dev, &mut stats)?;
        Some(stats)
    }

    fn same(a: Option<Stats>, b: Option<Stats>) -> bool {
        match (a, b) {
            (None, None) => true,
            (Some(a), Some(b)) => a.dev == b.dev && a.files == b.files && a.dirs == b.dirs,
            _ => false,
        }
    }

    fn tree(tag: &str) -> PathBuf {
        let top = xqua_test_support::scratch(&format!("vendor-stat-{tag}")).join("v");
        for (rel, body) in [
            ("alpha-1.0.0/src/lib.rs", "pub fn a() {}\n"),
            ("alpha-1.0.0/Cargo.toml", "[package]\n"),
            ("beta-1.0.0/src/deep/x.rs", "x\n"),
            ("c d\ne-1.0.0/f g.rs", "odd name\n"),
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

    #[test]
    fn test_vendor_stat_parallel_equivalent() {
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
        assert!(stats.files.contains_key("c d\ne-1.0.0/f g.rs"));
        let entry = Entry {
            v: VERSION,
            vendor_id: "0123456789abcdef0123456789abcdef".to_string(),
            dev: stats.dev,
            hashed_at_ns: 42,
            files_digest: "d".repeat(64),
            files: stats
                .files
                .iter()
                .map(|(k, t)| (k.clone(), (*t, "e".repeat(64))))
                .collect(),
            dirs: stats.dirs.clone(),
        };
        let bytes = entry.encode();
        assert_eq!(Entry::decode(&bytes), Some(entry));
        for cut in [1, bytes.len() / 2, bytes.len() - 1] {
            assert_eq!(Entry::decode(&bytes[..cut]), None, "cut at {cut}");
        }
        assert_eq!(Entry::decode(br#"{"v":1}"#), None, "a v1 JSON entry");
    }
}
