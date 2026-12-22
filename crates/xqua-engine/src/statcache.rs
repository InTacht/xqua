//! The stat cache: absolute path to
//! `(dev, ino, size, mtime_ns, ctime_ns, blob, hashed_at_ns)`. An entry is
//! trusted only when the tuple matches and both times are below `hashed_at`
//! minus 1 s, where `hashed_at` is the mtime of a sentinel rewritten at run
//! start on the same device (git's index rule). A path on a device without a
//! sentinel is never cached. A gate run neither reads nor writes it.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use xqua_build::WarmFileHasher;
use xqua_cas::hash::{DOMAIN_BLOB, hash_stream, hex_encode};

use crate::{
    clock::{self, MARGIN_NS, Sentinel, Stat, stat},
    keys::{self, ABSENT, DIR_TREE},
};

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

    /// The blob id of a file, `None` when absent or a directory. Hashes, then
    /// stats. An error names the path.
    pub(crate) fn file(&mut self, path: &Path) -> io::Result<Option<Hashed>> {
        self.hash_file(path).map_err(|e| at(path, e))
    }

    fn hash_file(&mut self, path: &Path) -> io::Result<Option<Hashed>> {
        let before = match stat(path)? {
            Some(before) if !before.is_dir => before,
            _ => {
                self.forget(path);
                return Ok(None);
            }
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
        self.hash_dir(path).map_err(|e| at(path, e))
    }

    fn hash_dir(&mut self, path: &Path) -> io::Result<Option<String>> {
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
        match stat(path).map_err(|e| at(path, e))? {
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
    ///
    /// A link to a directory is followed, as cargo follows it, so a change
    /// behind the link changes the digest. Each real directory is read once; a
    /// further link to it records where it was first read, which also ends
    /// link cycles.
    pub(crate) fn tree(
        &mut self,
        root: &Path,
        skip: &dyn Fn(&Path) -> bool,
        seen: &mut dyn FnMut(&Path, &Stat),
    ) -> io::Result<String> {
        let mut files: Vec<(String, bool, String)> = Vec::new();
        let mut links = BTreeSet::new();
        let mut real_dirs = Vec::new();
        self.walk(root, root, &mut files, &mut links, seen, &mut |dir| {
            if dir != root && skip(dir) {
                return Visit::Skip;
            }
            real_dirs.push(dir.to_path_buf());
            Visit::Read
        })?;
        if !links.is_empty() {
            let canon_root = canonical(root)?;
            let mut read: BTreeMap<PathBuf, String> = real_dirs
                .iter()
                .map(|dir| {
                    let rel = dir.strip_prefix(root).unwrap_or(dir);
                    (canon_root.join(rel), relative(dir, root))
                })
                .collect();
            while let Some(link) = links.pop_first() {
                let target = canonical(&link)?;
                if target.parent().is_none() {
                    return Err(at(&link, io::Error::other("links to a filesystem root")));
                }
                self.walk(root, &link, &mut files, &mut links, seen, &mut |dir| {
                    let real = target.join(dir.strip_prefix(&link).unwrap_or(dir));
                    if skip(dir) || skip(&real) {
                        return Visit::Skip;
                    }
                    if let Some(first) = read.get(&real) {
                        return Visit::AlreadyRead(first.clone());
                    }
                    read.insert(real, relative(dir, root));
                    Visit::Read
                })?;
            }
        }
        files.sort();
        Ok(format!(
            "t:{}",
            keys::key(DIR_TREE, &[&keys::canon(&files)])
        ))
    }

    /// Hash the files below `start`, asking `visit` before each directory.
    /// Links to directories are collected in `links`, not entered.
    fn walk(
        &mut self,
        root: &Path,
        start: &Path,
        files: &mut Vec<(String, bool, String)>,
        links: &mut BTreeSet<PathBuf>,
        seen: &mut dyn FnMut(&Path, &Stat),
        visit: &mut dyn FnMut(&Path) -> Visit,
    ) -> io::Result<()> {
        let mut stack = vec![start.to_path_buf()];
        while let Some(dir) = stack.pop() {
            match visit(&dir) {
                Visit::Read => {}
                Visit::Skip => continue,
                Visit::AlreadyRead(first) => {
                    files.push((relative(&dir, root), false, format!("dir:{first}")));
                    continue;
                }
            }
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(error) if clock::absent(&error) => continue,
                Err(error) => return Err(at(&dir, error)),
            };
            for entry in entries {
                let entry = entry.map_err(|e| at(&dir, e))?;
                let path = entry.path();
                let kind = entry.file_type().map_err(|e| at(&path, e))?;
                if kind.is_dir() {
                    stack.push(path);
                } else if kind.is_symlink()
                    && stat(&path)
                        .map_err(|e| at(&path, e))?
                        .is_some_and(|st| st.is_dir)
                {
                    links.insert(path);
                } else if let Some(hashed) = self.file(&path)? {
                    seen(&path, &hashed.stat);
                    files.push((relative(&path, root), hashed.stat.executable, hashed.blob));
                }
            }
        }
        Ok(())
    }
}

/// What a tree walk does with a directory.
enum Visit {
    Read,
    Skip,
    /// Already read under this relative path.
    AlreadyRead(String),
}

/// `error` with the path it happened at.
pub(crate) fn at(path: &Path, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}

fn canonical(path: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(path)
        .map(xqua_os::simplify_windows_verbatim)
        .map_err(|e| at(path, e))
}

/// `path` below `root` with `/` separators; empty for `root` itself.
fn relative(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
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

    #[cfg(unix)]
    #[test]
    fn test_tree_follows_directory_links_and_tracks_their_content() {
        use std::os::unix::fs::symlink;
        let dir = scratch("dirlink");
        let root = dir.join("pkg");
        let outside = dir.join("outside");
        for sub in [root.join("real"), outside.join("deep")] {
            std::fs::create_dir_all(sub).unwrap();
        }
        std::fs::write(root.join("real/a"), b"a").unwrap();
        std::fs::write(outside.join("deep/b"), b"one").unwrap();
        let digest = || {
            StatCache::load(Path::new(""), Vec::new(), true)
                .path(&root, &mut |_, _| {})
                .unwrap()
        };
        let plain = digest();
        symlink(&outside, root.join("out")).unwrap();
        let linked = digest();
        assert_ne!(linked, plain);
        // A change behind the link changes the digest.
        std::fs::write(outside.join("deep/b"), b"two").unwrap();
        let changed = digest();
        assert_ne!(changed, linked);
        // Links to directories already read, to the root itself, and between
        // each other all terminate, and are part of the digest.
        symlink("real", root.join("alias")).unwrap();
        let aliased = digest();
        assert_ne!(aliased, changed);
        symlink("..", root.join("real/up")).unwrap();
        symlink(&root, outside.join("back")).unwrap();
        symlink(&outside, outside.join("deep/self")).unwrap();
        let cyclic = digest();
        assert_ne!(cyclic, aliased);
        std::fs::write(outside.join("deep/b"), b"three").unwrap();
        assert_ne!(digest(), cyclic);
        // A filesystem root is refused by name rather than walked.
        symlink("/", root.join("everything")).unwrap();
        let error = StatCache::load(Path::new(""), Vec::new(), true)
            .path(&root, &mut |_, _| {})
            .unwrap_err()
            .to_string();
        assert!(error.contains("pkg/everything: "), "{error}");
    }

    #[test]
    fn test_directory_as_a_file_input_and_error_paths() {
        let dir = scratch("dir-as-file");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let mut cache = StatCache::load(Path::new(""), Vec::new(), true);
        assert!(cache.file(&dir.join("sub")).unwrap().is_none());
        assert_ne!(
            cache.path(&dir.join("sub"), &mut |_, _| {}).unwrap(),
            ABSENT
        );
        #[cfg(unix)]
        {
            let looped = dir.join("sub/looped");
            std::os::unix::fs::symlink("looped", &looped).unwrap();
            let error = cache.path(&dir, &mut |_, _| {}).unwrap_err().to_string();
            assert!(
                error.starts_with(&format!("{}: ", looped.display())),
                "{error}"
            );
        }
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
