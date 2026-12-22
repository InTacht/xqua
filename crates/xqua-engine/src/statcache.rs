//! The stat cache: absolute path to
//! `(dev, ino, size, mtime_ns, ctime_ns, blob, hashed_at_ns)`. An entry is
//! trusted only when the tuple matches and both times are below `hashed_at`
//! minus 1 s, where `hashed_at` is the mtime of a sentinel rewritten at run
//! start on the same device (git's index rule). A path on a device without a
//! sentinel is never stored: a file there is remembered in memory for this run
//! only, when its filesystem is local and both its times are more than 3 s
//! older than the run. A gate run neither reads
//! nor writes any of it.

use std::{
    collections::BTreeMap,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use xqua_build::WarmFileHasher;
use xqua_cas::hash::{DOMAIN_BLOB, hash_stream, hex_encode};
use xqua_os::FsKind;

use crate::{
    clock::{self, MARGIN_NS, Sentinel, Stat, stat},
    keys::{self, ABSENT, DIR_TREE},
};

/// The margin of the in-memory rule: above the 2 s write-time tick of FAT and
/// exFAT.
const FOREIGN_MARGIN_NS: i128 = 3 * MARGIN_NS;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Entry {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
    blob: String,
    hashed_at_ns: i128,
}

/// One hashed file: its blob id and the stat taken after hashing.
#[derive(Clone, Debug)]
pub(crate) struct Hashed {
    pub(crate) blob: String,
    pub(crate) stat: Stat,
}

/// The cache of one engine dir profile.
pub(crate) struct StatCache {
    path: PathBuf,
    entries: BTreeMap<String, Entry>,
    /// Files hashed this run on devices without a sentinel. Never saved.
    foreign: BTreeMap<String, Hashed>,
    /// Whether each device seen without a sentinel is a local filesystem: a
    /// file server's clock says nothing about this run's start.
    local: BTreeMap<u64, bool>,
    fs_kind: fn(&Path) -> io::Result<FsKind>,
    sentinels: Vec<Sentinel>,
    bypass: bool,
    dirty: bool,
    workdir: Option<PathBuf>,
    warm_hasher: Option<Arc<dyn WarmFileHasher>>,
    /// Files actually hashed this run (for tests and the receipt).
    pub(crate) hashed: u64,
}

impl StatCache {
    /// Load `path`; `bypass` (a gate) neither reads nor writes it.
    pub(crate) fn load(path: &Path, sentinels: Vec<Sentinel>, bypass: bool) -> Self {
        let entries = if bypass {
            BTreeMap::new()
        } else {
            std::fs::read(path)
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or_default()
        };
        StatCache {
            path: path.to_path_buf(),
            entries,
            foreign: BTreeMap::new(),
            local: BTreeMap::new(),
            fs_kind: resolved_fs_kind,
            sentinels,
            bypass,
            dirty: false,
            workdir: None,
            warm_hasher: None,
            hashed: 0,
        }
    }

    /// Attach an optional warm file hasher for dev-mode statcache misses.
    /// Gate runs (`bypass == true`) always ignore and clear it.
    pub(crate) fn with_warm_hasher(
        mut self,
        workdir: PathBuf,
        hasher: Option<Arc<dyn WarmFileHasher>>,
    ) -> Self {
        if self.bypass {
            self.workdir = None;
            self.warm_hasher = None;
        } else {
            self.workdir = Some(workdir);
            self.warm_hasher = hasher;
        }
        self
    }

    /// Persist the cache (atomic rename), unless bypassed or unchanged.
    pub(crate) fn save(&self) -> io::Result<()> {
        if self.bypass || !self.dirty {
            return Ok(());
        }
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, keys::canon(&self.entries))?;
        xqua_os::replace_file(&tmp, &self.path)
    }

    fn sentinel(&self, dev: u64) -> Option<&Sentinel> {
        self.sentinels.iter().find(|s| s.dev == dev)
    }

    /// Whether `path` is on a local device without a sentinel and both its
    /// times are more than the foreign margin older than this run.
    fn foreign_and_old(&mut self, path: &Path, stat: &Stat) -> bool {
        let old = self.sentinel(stat.dev).is_none()
            && self
                .sentinels
                .iter()
                .map(|s| s.mtime_ns)
                .min()
                .is_some_and(|start| {
                    stat.mtime_ns < start - FOREIGN_MARGIN_NS
                        && stat.ctime_ns < start - FOREIGN_MARGIN_NS
                });
        let fs_kind = self.fs_kind;
        old && *self
            .local
            .entry(stat.dev)
            .or_insert_with(|| fs_kind(path).is_ok_and(|kind| kind == FsKind::Local))
    }

    /// The blob id of a file, `None` when absent. Hashes, then stats.
    pub(crate) fn file(&mut self, path: &Path) -> io::Result<Option<Hashed>> {
        let Some(before) = stat(path)? else {
            self.forget(path);
            return Ok(None);
        };
        let name = path.to_string_lossy().into_owned();
        if !self.bypass
            && let Some(entry) = self.entries.get(&name)
            && entry.dev == before.dev
            && entry.ino == before.ino
            && entry.size == before.size
            && entry.mtime_ns == before.mtime_ns
            && entry.ctime_ns == before.ctime_ns
            && entry.mtime_ns < entry.hashed_at_ns - MARGIN_NS
            && entry.ctime_ns < entry.hashed_at_ns - MARGIN_NS
        {
            return Ok(Some(Hashed {
                blob: entry.blob.clone(),
                stat: before,
            }));
        }
        if !self.bypass
            && let Some(hashed) = self.foreign.get(&name)
            && hashed.stat == before
        {
            return Ok(Some(hashed.clone()));
        }
        if !self.bypass
            && let (Some(workdir), Some(hasher)) = (&self.workdir, &self.warm_hasher)
            && let Ok(Some(blob)) = hasher.hash_file(workdir, path)
        {
            let after = stat(path)?.unwrap_or(before);
            if before == after {
                self.record_file(path, name, after, &blob);
            }
            return Ok(Some(Hashed { blob, stat: after }));
        }
        let blob = match std::fs::File::open(path) {
            Ok(mut file) => hex_encode(&hash_stream(DOMAIN_BLOB, &mut file as &mut dyn Read)?),
            Err(error) if clock::absent(&error) => {
                self.forget(path);
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        self.hashed += 1;
        let after = stat(path)?.unwrap_or(before);
        if before == after && !self.bypass && self.foreign_and_old(path, &after) {
            self.foreign.insert(
                name.clone(),
                Hashed {
                    blob: blob.clone(),
                    stat: after,
                },
            );
        }
        self.record_file(path, name, after, &blob);
        Ok(Some(Hashed { blob, stat: after }))
    }

    fn record_file(&mut self, path: &Path, name: String, after: Stat, blob: &str) {
        if self.bypass {
            return;
        }
        match self.sentinel(after.dev).copied() {
            Some(sentinel) => {
                self.entries.insert(
                    name,
                    Entry {
                        dev: after.dev,
                        ino: after.ino,
                        size: after.size,
                        mtime_ns: after.mtime_ns,
                        ctime_ns: after.ctime_ns,
                        blob: blob.to_owned(),
                        hashed_at_ns: sentinel.mtime_ns,
                    },
                );
                self.dirty = true;
            }
            None => self.forget(path),
        }
    }

    fn forget(&mut self, path: &Path) {
        if self
            .entries
            .remove(path.to_string_lossy().as_ref())
            .is_some()
        {
            self.dirty = true;
        }
    }

    fn forget_dir(&mut self, path: &Path) {
        if self.entries.remove(&dir_cache_key(path)).is_some() {
            self.dirty = true;
        }
    }

    /// A directory's single-level listing digest, `None` when absent, not a
    /// directory, or truncated. Never calls `xqua_os::read_dir_counted` or fsyncs.
    pub(crate) fn dir_digest(&mut self, path: &Path) -> io::Result<Option<String>> {
        let Some(before) = stat(path)? else {
            self.forget_dir(path);
            return Ok(None);
        };
        if !before.is_dir {
            self.forget_dir(path);
            return Ok(None);
        }
        let name = dir_cache_key(path);
        if !self.bypass
            && let Some(entry) = self.entries.get(&name)
            && entry.dev == before.dev
            && entry.ino == before.ino
            && entry.mtime_ns == before.mtime_ns
            && entry.ctime_ns == before.ctime_ns
            && entry.mtime_ns < entry.hashed_at_ns - MARGIN_NS
            && entry.ctime_ns < entry.hashed_at_ns - MARGIN_NS
        {
            return Ok(Some(entry.blob.clone()));
        }
        let digest = match xqua_build::hash_dir_listing(path) {
            Ok(xqua_build::DirDigestResult::Digest(digest)) => digest,
            Ok(xqua_build::DirDigestResult::Truncated) => {
                self.forget_dir(path);
                return Ok(None);
            }
            Err(error) if error.code == "io.not_found" => {
                self.forget_dir(path);
                return Ok(None);
            }
            Err(error) => return Err(io::Error::other(error.to_string())),
        };
        self.hashed += 1;
        let after = stat(path)?.unwrap_or(before);
        if !self.bypass && after.is_dir {
            match self.sentinel(after.dev).copied() {
                Some(sentinel) => {
                    self.entries.insert(
                        name,
                        Entry {
                            dev: after.dev,
                            ino: after.ino,
                            size: 0,
                            mtime_ns: after.mtime_ns,
                            ctime_ns: after.ctime_ns,
                            blob: digest.clone(),
                            hashed_at_ns: sentinel.mtime_ns,
                        },
                    );
                    self.dirty = true;
                }
                None => self.forget_dir(path),
            }
        }
        Ok(Some(digest))
    }

    /// A path's digest: a file's blob, a directory's tree digest, or
    /// `ABSENT`. Every file stat seen is passed to `seen`.
    pub(crate) fn path(
        &mut self,
        path: &Path,
        seen: &mut dyn FnMut(&Path, &Stat),
    ) -> io::Result<String> {
        match stat(path)? {
            None => Ok(ABSENT.to_string()),
            Some(meta) if meta.is_dir => self.tree(path, &|_| false, seen),
            Some(_) => Ok(match self.file(path)? {
                Some(hashed) => {
                    seen(path, &hashed.stat);
                    format!("f:{}", hashed.blob)
                }
                None => ABSENT.to_string(),
            }),
        }
    }

    /// A directory's tree digest over sorted relative paths, executable bits,
    /// and blob ids. `skip` prunes directories by path.
    pub(crate) fn tree(
        &mut self,
        root: &Path,
        skip: &dyn Fn(&Path) -> bool,
        seen: &mut dyn FnMut(&Path, &Stat),
    ) -> io::Result<String> {
        let mut files: Vec<(String, bool, String)> = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(error) if clock::absent(&error) => continue,
                Err(error) => return Err(error),
            };
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    if !skip(&path) {
                        stack.push(path);
                    }
                    continue;
                }
                if let Some(hashed) = self.file(&path)? {
                    seen(&path, &hashed.stat);
                    let rel = path
                        .strip_prefix(root)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    files.push((rel, hashed.stat.executable, hashed.blob));
                }
            }
        }
        files.sort();
        Ok(format!(
            "t:{}",
            keys::key(DIR_TREE, &[&keys::canon(&files)])
        ))
    }
}

/// The filesystem kind behind `path`, following symlinks as `stat` does.
fn resolved_fs_kind(path: &Path) -> io::Result<FsKind> {
    let path = xqua_os::simplify_windows_verbatim(std::fs::canonicalize(path)?);
    xqua_os::fs_kind(&path)
}

fn dir_cache_key(path: &Path) -> String {
    format!("dir\0{}", path.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::touch;

    fn scratch(name: &str) -> PathBuf {
        xqua_test_support::scratch(&format!("statcache-{name}"))
    }

    #[test]
    fn test_statcache_racy() {
        let dir = scratch("racy");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let cache_path = dir.join("statcache");
        // A file written in the same second as the sentinel is hashed every
        // time: the entry is stored but never trusted.
        let sentinel = touch(&dir.join("clock")).unwrap();
        let mut cache = StatCache::load(&cache_path, vec![sentinel], false);
        let first = cache.file(&file).unwrap().unwrap().blob;
        cache.save().unwrap();
        let mut cache = StatCache::load(&cache_path, vec![sentinel], false);
        assert_eq!(cache.file(&file).unwrap().unwrap().blob, first);
        assert_eq!(cache.hashed, 1, "a racy entry is never trusted");
        // An entry hashed long after the write is trusted.
        let later = Sentinel {
            dev: sentinel.dev,
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
        };
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        cache.file(&file).unwrap();
        cache.save().unwrap();
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        cache.file(&file).unwrap();
        assert_eq!(cache.hashed, 0, "a settled entry is trusted");
        // A content change of the same size changes mtime and ctime: rehashed.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&file, b"two").unwrap();
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        let second = cache.file(&file).unwrap().unwrap().blob;
        assert_ne!(second, first);
        assert_eq!(cache.hashed, 1);
        // A path on a device without a sentinel is never cached.
        let foreign = Sentinel {
            dev: sentinel.dev.wrapping_add(1),
            mtime_ns: later.mtime_ns,
        };
        let mut cache = StatCache::load(&dir.join("other"), vec![foreign], false);
        cache.file(&file).unwrap();
        assert!(cache.entries.is_empty());
    }

    /// An old file on a device without a sentinel is hashed once per run, and
    /// nothing about it reaches the next run.
    #[test]
    fn test_statcache_foreign_device_hashes_once_per_run() {
        let dir = scratch("foreign");
        let file = dir.join("a.lib");
        std::fs::write(&file, b"one").unwrap();
        let clock = touch(&dir.join("clock")).unwrap();
        let foreign = |offset| Sentinel {
            dev: clock.dev.wrapping_add(1),
            mtime_ns: clock.mtime_ns + offset,
        };
        let cache_path = dir.join("statcache");
        let hashes_on = |sentinel, bypass, fs_kind| {
            let mut cache = StatCache::load(&cache_path, vec![sentinel], bypass);
            cache.fs_kind = fs_kind;
            let first = cache.file(&file).unwrap().unwrap().blob;
            assert_eq!(cache.file(&file).unwrap().unwrap().blob, first);
            cache.save().unwrap();
            cache.hashed
        };
        let hashes = |sentinel, bypass| hashes_on(sentinel, bypass, resolved_fs_kind);
        assert_eq!(hashes(foreign(5 * MARGIN_NS), false), 1);
        assert_eq!(hashes(foreign(5 * MARGIN_NS), false), 1, "not persisted");
        assert!(!cache_path.exists());
        assert_eq!(hashes(foreign(0), false), 2, "written during the run");
        // One FAT tick plus the common margin is still too young.
        assert_eq!(hashes(foreign(5 * MARGIN_NS / 2), false), 2, "FAT tick");
        for fs_kind in [
            (|_| Ok(FsKind::Network)) as fn(&Path) -> io::Result<FsKind>,
            |_| Err(io::Error::other("unknown")),
        ] {
            let later = foreign(5 * MARGIN_NS);
            assert_eq!(hashes_on(later, false, fs_kind), 2, "not known to be local");
        }
        assert_eq!(hashes(foreign(5 * MARGIN_NS), true), 2, "a gate rehashes");

        let mut cache = StatCache::load(&cache_path, vec![foreign(5 * MARGIN_NS)], false);
        let first = cache.file(&file).unwrap().unwrap().blob;
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&file, b"two").unwrap();
        assert_ne!(cache.file(&file).unwrap().unwrap().blob, first);
        assert_eq!(cache.hashed, 2, "a change is seen in the same run");
    }

    #[test]
    fn test_gate_statcache_bypass() {
        let dir = scratch("gate");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let sentinel = touch(&dir.join("clock")).unwrap();
        let later = Sentinel {
            dev: sentinel.dev,
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
        };
        let cache_path = dir.join("statcache");
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        cache.file(&file).unwrap();
        cache.save().unwrap();
        // A gate run rehashes even a trusted entry and writes nothing.
        let mut gate = StatCache::load(&cache_path, vec![later], true);
        gate.file(&file).unwrap();
        gate.path(&dir, &mut |_, _| {}).unwrap();
        assert_eq!(
            gate.hashed, 4,
            "the file, then a.rs, clock, and statcache in the tree"
        );
        let before = std::fs::read(&cache_path).unwrap();
        gate.save().unwrap();
        assert_eq!(std::fs::read(&cache_path).unwrap(), before);
    }

    #[test]
    fn test_path_through_file_is_absent() {
        // A linked worktree's `.git` is a file, so a script's
        // `rerun-if-changed=../.git/HEAD` stats through a regular file
        // (ENOTDIR): keyed as absent, exactly like a missing path.
        let dir = scratch("enotdir");
        std::fs::write(dir.join(".git"), b"gitdir: /elsewhere\n").unwrap();
        let sentinel = touch(&dir.join("clock")).unwrap();
        let mut cache = StatCache::load(&dir.join("statcache"), vec![sentinel], false);
        let through = cache.path(&dir.join(".git/HEAD"), &mut |_, _| {}).unwrap();
        let missing = cache
            .path(&dir.join("missing/HEAD"), &mut |_, _| {})
            .unwrap();
        assert_eq!(through, missing);
        assert!(cache.file(&dir.join(".git/HEAD")).unwrap().is_none());
    }

    #[test]
    fn test_statcache_dir_digest() {
        let dir = scratch("dir-digest");
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("a.txt"), b"hello").unwrap();
        let cache_path = dir.join("statcache");
        let sentinel = touch(&dir.join("clock")).unwrap();

        let mut cache = StatCache::load(&cache_path, vec![sentinel], false);
        assert!(cache.dir_digest(&dir.join("missing")).unwrap().is_none());
        assert!(cache.dir_digest(&sub.join("a.txt")).unwrap().is_none());
        let first = cache.dir_digest(&sub).unwrap().unwrap();
        assert_eq!(cache.hashed, 1);
        cache.save().unwrap();

        // Racy directory is rehashed.
        let mut cache = StatCache::load(&cache_path, vec![sentinel], false);
        assert_eq!(cache.dir_digest(&sub).unwrap().unwrap(), first);
        assert_eq!(cache.hashed, 1);

        // Settled directory hits cache.
        let later = Sentinel {
            dev: sentinel.dev,
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
        };
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        assert_eq!(cache.dir_digest(&sub).unwrap().unwrap(), first);
        cache.save().unwrap();
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        assert_eq!(cache.dir_digest(&sub).unwrap().unwrap(), first);
        assert_eq!(cache.hashed, 0);

        // Adding a file updates directory mtime and invalidates digest.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(sub.join("b.txt"), b"world").unwrap();
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        let second = cache.dir_digest(&sub).unwrap().unwrap();
        assert_ne!(first, second);
        assert_eq!(cache.hashed, 1);
    }

    enum MockReply {
        Blob(String),
        None,
        Err,
        MutateAndReturn(String),
    }

    struct MockWarmHasher {
        calls: std::sync::atomic::AtomicUsize,
        reply: MockReply,
    }

    impl MockWarmHasher {
        fn new(reply: MockReply) -> Arc<Self> {
            Arc::new(Self {
                calls: std::sync::atomic::AtomicUsize::new(0),
                reply,
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl WarmFileHasher for MockWarmHasher {
        fn hash_file(&self, _workdir: &Path, path: &Path) -> xqua_os::Result<Option<String>> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match &self.reply {
                MockReply::Blob(blob) => Ok(Some(blob.clone())),
                MockReply::None => Ok(None),
                MockReply::Err => Err(xqua_os::Error::operational("watch.io", "mock error")),
                MockReply::MutateAndReturn(blob) => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    std::fs::write(path, b"mutated-contents").unwrap();
                    Ok(Some(blob.clone()))
                }
            }
        }
    }

    #[test]
    fn test_statcache_warm_hasher_dev_miss_and_settled_hit() {
        let dir = scratch("warm-dev");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let cache_path = dir.join("statcache");
        let sentinel = touch(&dir.join("clock")).unwrap();
        let later = Sentinel {
            dev: sentinel.dev,
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
        };
        let hasher = MockWarmHasher::new(MockReply::Blob("warm-blob-1".to_string()));
        let mut cache = StatCache::load(&cache_path, vec![later], false)
            .with_warm_hasher(dir.clone(), Some(hasher.clone()));
        let first = cache.file(&file).unwrap().unwrap();
        assert_eq!(first.blob, "warm-blob-1");
        assert_eq!(hasher.calls(), 1);
        assert_eq!(cache.hashed, 0);
        assert!(cache.dirty);
        cache.save().unwrap();

        let mut cache = StatCache::load(&cache_path, vec![later], false)
            .with_warm_hasher(dir.clone(), Some(hasher.clone()));
        let second = cache.file(&file).unwrap().unwrap();
        assert_eq!(second.blob, "warm-blob-1");
        assert_eq!(
            hasher.calls(),
            1,
            "settled local hit must not query warm hasher"
        );
        assert_eq!(cache.hashed, 0);
    }

    #[test]
    fn test_statcache_warm_hasher_bypass_in_gate_mode() {
        let dir = scratch("warm-gate");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let cache_path = dir.join("statcache");
        let sentinel = touch(&dir.join("clock")).unwrap();
        let later = Sentinel {
            dev: sentinel.dev,
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
        };
        let hasher = MockWarmHasher::new(MockReply::Blob("wrong-warm-blob".to_string()));
        let mut gate = StatCache::load(&cache_path, vec![later], true)
            .with_warm_hasher(dir.clone(), Some(hasher.clone()));
        let res = gate.file(&file).unwrap().unwrap();
        assert_ne!(res.blob, "wrong-warm-blob");
        assert_eq!(hasher.calls(), 0);
        assert_eq!(gate.hashed, 1);
        assert!(!gate.dirty);
    }

    #[test]
    fn test_statcache_warm_hasher_fallback_on_none_and_err() {
        let dir = scratch("warm-fallback");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let cache_path = dir.join("statcache");
        let sentinel = touch(&dir.join("clock")).unwrap();

        let none_hasher = MockWarmHasher::new(MockReply::None);
        let mut cache = StatCache::load(&cache_path, vec![sentinel], false)
            .with_warm_hasher(dir.clone(), Some(none_hasher.clone()));
        let from_none = cache.file(&file).unwrap().unwrap();
        assert_eq!(none_hasher.calls(), 1);
        assert_eq!(cache.hashed, 1);

        let err_hasher = MockWarmHasher::new(MockReply::Err);
        let mut cache = StatCache::load(&cache_path, vec![sentinel], false)
            .with_warm_hasher(dir.clone(), Some(err_hasher.clone()));
        let from_err = cache.file(&file).unwrap().unwrap();
        assert_eq!(err_hasher.calls(), 1);
        assert_eq!(cache.hashed, 1);
        assert_eq!(from_none.blob, from_err.blob);
    }

    #[test]
    fn test_statcache_warm_hasher_skips_caching_when_stat_changes() {
        let dir = scratch("warm-race");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let cache_path = dir.join("statcache");
        let sentinel = touch(&dir.join("clock")).unwrap();
        let later = Sentinel {
            dev: sentinel.dev,
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
        };
        let hasher = MockWarmHasher::new(MockReply::MutateAndReturn("stale-blob".to_string()));
        let mut cache = StatCache::load(&cache_path, vec![later], false)
            .with_warm_hasher(dir.clone(), Some(hasher.clone()));
        let res = cache.file(&file).unwrap().unwrap();
        assert_eq!(res.blob, "stale-blob");
        assert_eq!(hasher.calls(), 1);
        assert!(cache.entries.is_empty());
        assert!(!cache.dirty);
    }
}
