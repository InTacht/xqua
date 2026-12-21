//! Bounded, watch-epoch-validated warm BLAKE3 file hash cache for `xquad`.
//!
//! Every entry is scoped by canonical [`RepoKey`] plus normalized path (never
//! bare `(dev, ino)`) and gated by both the global monotonic `watch_epoch`
//! counter and the active [`WatchRootId`] to prevent stale inserts and
//! unregister/re-register ABA races. BLAKE3 digests are computed strictly
//! through [`xqua_cas::hash::hash_stream`] under [`DOMAIN_BLOB`].

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
};

use serde::{Deserialize, Serialize};
use xqua_cas::{
    BlobKey,
    hash::{DOMAIN_BLOB, hash_stream},
};
use xqua_os::{Error, FileStat, Host, Result, WatchRootId, simplify_windows_verbatim};

/// Paths longer than this byte length bypass the cache and return a fresh hash.
pub const MAX_CACHED_PATH_BYTES: usize = 4_096;
/// Fixed per-entry accounting overhead covering `FileStamp`, digest, `lru_tick`,
/// and `BTreeMap`/`BTreeSet` node storage.
pub const ENTRY_OVERHEAD_BYTES: u64 = 128;
/// Same-device racy-stat safety margin (1 second in nanoseconds).
pub const SAME_DEV_MARGIN_NS: i128 = 1_000_000_000;
/// Cross-device or unknown-device racy-stat safety margin (2 seconds in ns).
pub const CROSS_DEV_MARGIN_NS: i128 = 2_000_000_000;
/// Stable error/note code recorded when a path exceeds [`MAX_CACHED_PATH_BYTES`].
pub const CODE_PATH_TOO_LONG: &str = "hash_cache.path_too_long";

/// Canonicalized repository root identity preventing cross-repo cache leaks.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RepoKey(PathBuf);

impl RepoKey {
    /// Canonicalize `path` through `host.fs` and strip Windows verbatim prefixes.
    pub fn from_host(host: &Host<'_>, path: &Path) -> io::Result<Self> {
        let canonical = host.fs.canonicalize(path)?;
        Ok(Self(simplify_windows_verbatim(canonical)))
    }

    /// Wrap an already-canonicalized path, simplifying any Windows verbatim prefix.
    pub fn from_canonical(path: PathBuf) -> Self {
        Self(simplify_windows_verbatim(path))
    }

    /// Borrow the underlying canonical root path.
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

/// Stat tuple compared on cache lookup, fd `fstat`, and post-hash re-stat.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileStamp {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
}

impl FileStamp {
    pub fn from_stat(stat: &FileStat) -> Self {
        Self {
            dev: stat.dev,
            ino: stat.ino,
            size: stat.size,
            mtime_ns: stat.mtime_ns,
            ctime_ns: stat.ctime_ns,
        }
    }
}

/// Deterministic byte accounting for one cached path entry.
pub fn entry_approx_bytes(path: &Path) -> u64 {
    (path.as_os_str().len() as u64).saturating_add(ENTRY_OVERHEAD_BYTES)
}

/// Select the racy-stat margin: 1s when `repo_dev` matches a known non-zero
/// `file_dev`, otherwise 2s (cross-device or unknown device).
pub fn racy_margin_ns(repo_dev: Option<u64>, file_dev: u64) -> i128 {
    if file_dev != 0 && repo_dev == Some(file_dev) {
        SAME_DEV_MARGIN_NS
    } else {
        CROSS_DEV_MARGIN_NS
    }
}

/// True when `stamp` falls within `margin_ns` of (or ahead of) wall `ref_ns`.
pub fn is_racy(stamp: &FileStamp, ref_ns: i128, margin_ns: i128) -> bool {
    let threshold = ref_ns.saturating_sub(margin_ns);
    stamp.mtime_ns >= threshold || stamp.ctime_ns >= threshold
}

/// Snapshot counters for [`WarmHashCache`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmHashCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub stale_rejected: u64,
    pub racy_rejected: u64,
    #[serde(default)]
    pub path_too_long: u64,
    pub evictions: u64,
    pub degraded_roots: usize,
    pub entries: usize,
    pub approx_bytes: u64,
    pub watch_epoch: u64,
}

/// File opener returning a stream reader together with the opened descriptor's
/// `FileStat` (`fstat`). Abstracted so unit tests can inject deterministic races
/// and stamp mismatches without unsafe code.
pub trait OpenedFileSource: Send + Sync {
    /// Open `path` and report the opened descriptor's metadata.
    /// Returns `Ok(None)` when the path no longer exists.
    fn open_and_fstat(
        &self,
        host: &Host<'_>,
        path: &Path,
    ) -> io::Result<Option<(Box<dyn Read>, FileStat)>>;
}

/// Production file opener. On Unix, uses `std::fs::File::open` and
/// `File::metadata` (`fstat` on the opened fd via safe `MetadataExt`) to catch
/// swap races between `pre_stat` and `open`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsOpenedFileSource;

impl OpenedFileSource for OsOpenedFileSource {
    #[cfg(unix)]
    fn open_and_fstat(
        &self,
        _host: &Host<'_>,
        path: &Path,
    ) -> io::Result<Option<(Box<dyn Read>, FileStat)>> {
        use std::os::unix::fs::MetadataExt;
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(e) if is_absent_io(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        let ft = meta.file_type();
        let stat = FileStat {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime_ns: i128::from(meta.mtime()).saturating_mul(1_000_000_000)
                + i128::from(meta.mtime_nsec()),
            ctime_ns: i128::from(meta.ctime()).saturating_mul(1_000_000_000)
                + i128::from(meta.ctime_nsec()),
            is_dir: ft.is_dir(),
            is_symlink: ft.is_symlink(),
            mode: meta.mode() & 0o7777,
        };
        Ok(Some((Box::new(file), stat)))
    }

    #[cfg(not(unix))]
    fn open_and_fstat(
        &self,
        host: &Host<'_>,
        path: &Path,
    ) -> io::Result<Option<(Box<dyn Read>, FileStat)>> {
        let reader = match host.fs.open_read(path) {
            Ok(reader) => reader,
            Err(e) if is_absent_io(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let Some(stat) = host.fs.file_stat(path)? else {
            return Ok(None);
        };
        Ok(Some((reader, stat)))
    }
}

struct RootState {
    root_id: WatchRootId,
    root_dev: Option<u64>,
    degraded: bool,
    degraded_reason: Option<String>,
}

struct CacheEntry {
    root_id: WatchRootId,
    stamp: FileStamp,
    digest: BlobKey,
    approx_bytes: u64,
    lru_tick: u64,
}

#[derive(Default)]
struct CacheCounters {
    hits: u64,
    misses: u64,
    stale_rejected: u64,
    racy_rejected: u64,
    path_too_long: u64,
    evictions: u64,
}

struct CacheState {
    roots: BTreeMap<RepoKey, RootState>,
    root_by_id: BTreeMap<WatchRootId, RepoKey>,
    entries: BTreeMap<(RepoKey, PathBuf), CacheEntry>,
    lru: BTreeSet<(u64, RepoKey, PathBuf)>,
    approx_bytes: u64,
    next_tick: u64,
    counters: CacheCounters,
}

impl CacheState {
    fn new() -> Self {
        Self {
            roots: BTreeMap::new(),
            root_by_id: BTreeMap::new(),
            entries: BTreeMap::new(),
            lru: BTreeSet::new(),
            approx_bytes: 0,
            next_tick: 1,
            counters: CacheCounters::default(),
        }
    }

    fn alloc_tick(&mut self) -> u64 {
        let tick = self.next_tick;
        self.next_tick = self.next_tick.saturating_add(1);
        tick
    }

    fn remove_entry(&mut self, key: &(RepoKey, PathBuf)) -> bool {
        if let Some(removed) = self.entries.remove(key) {
            self.lru
                .remove(&(removed.lru_tick, key.0.clone(), key.1.clone()));
            self.approx_bytes = self.approx_bytes.saturating_sub(removed.approx_bytes);
            true
        } else {
            false
        }
    }

    fn clear_repo_entries(&mut self, repo: &RepoKey) -> usize {
        let keys: Vec<(RepoKey, PathBuf)> = self
            .entries
            .keys()
            .filter(|(r, _)| r == repo)
            .cloned()
            .collect();
        let count = keys.len();
        for key in keys {
            self.remove_entry(&key);
        }
        count
    }

    fn touch_lru(&mut self, key: &(RepoKey, PathBuf)) {
        let new_tick = self.alloc_tick();
        if let Some(entry) = self.entries.get_mut(key) {
            let old_tick = entry.lru_tick;
            entry.lru_tick = new_tick;
            self.lru.remove(&(old_tick, key.0.clone(), key.1.clone()));
            self.lru.insert((new_tick, key.0.clone(), key.1.clone()));
        }
    }

    fn insert_and_evict(
        &mut self,
        key: (RepoKey, PathBuf),
        root_id: WatchRootId,
        stamp: FileStamp,
        digest: BlobKey,
        max_bytes: u64,
        max_entries: usize,
    ) {
        let bytes = entry_approx_bytes(&key.1);
        if bytes > max_bytes || max_entries == 0 {
            return;
        }
        self.remove_entry(&key);
        let tick = self.alloc_tick();
        let entry = CacheEntry {
            root_id,
            stamp,
            digest,
            approx_bytes: bytes,
            lru_tick: tick,
        };
        self.lru.insert((tick, key.0.clone(), key.1.clone()));
        self.entries.insert(key, entry);
        self.approx_bytes = self.approx_bytes.saturating_add(bytes);

        while self.approx_bytes > max_bytes || self.entries.len() > max_entries {
            let Some(oldest) = self.lru.pop_first() else {
                break;
            };
            let evict_key = (oldest.1, oldest.2);
            if let Some(removed) = self.entries.remove(&evict_key) {
                self.approx_bytes = self.approx_bytes.saturating_sub(removed.approx_bytes);
                self.counters.evictions = self.counters.evictions.saturating_add(1);
            }
        }
    }
}

/// Thread-safe warm BLAKE3 digest cache shared across `xquad` workers.
pub struct WarmHashCache {
    /// Global monotonic invalidation epoch. Starts at 1 and never resets per repo.
    watch_epoch: AtomicU64,
    max_bytes: u64,
    max_entries: usize,
    state: Mutex<CacheState>,
}

impl WarmHashCache {
    /// Create a cache with the given byte and entry ceilings.
    /// Passing `0` for either disables caching cleanly.
    pub fn new(max_bytes: u64, max_entries: u32) -> Self {
        Self {
            watch_epoch: AtomicU64::new(1),
            max_bytes,
            max_entries: max_entries as usize,
            state: Mutex::new(CacheState::new()),
        }
    }

    /// True when both byte and entry limits are non-zero.
    pub fn is_enabled(&self) -> bool {
        self.max_bytes > 0 && self.max_entries > 0
    }

    /// Current global invalidation epoch (always `>= 1`).
    pub fn watch_epoch(&self) -> u64 {
        self.watch_epoch.load(Ordering::Acquire)
    }

    /// Advance the global invalidation epoch and return the new value.
    pub fn bump_epoch(&self) -> u64 {
        self.watch_epoch
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    /// Register or replace the active [`WatchRootId`] for `repo`.
    /// Clears any prior entries for `repo` and advances `watch_epoch`.
    pub fn register_root(&self, repo: RepoKey, root_id: WatchRootId, root_dev: Option<u64>) {
        let mut st = lock_state(&self.state);
        if let Some(prev) = st.roots.remove(&repo) {
            st.root_by_id.remove(&prev.root_id);
        }
        st.clear_repo_entries(&repo);
        if let Some(prev_repo) = st.root_by_id.insert(root_id, repo.clone())
            && prev_repo != repo
        {
            st.roots.remove(&prev_repo);
            st.clear_repo_entries(&prev_repo);
        }
        st.roots.insert(
            repo,
            RootState {
                root_id,
                root_dev,
                degraded: false,
                degraded_reason: None,
            },
        );
        self.bump_epoch();
    }

    /// Unregister `repo`, clear all its entries, and advance `watch_epoch`.
    pub fn unregister_root(&self, repo: &RepoKey) -> Option<WatchRootId> {
        let mut st = lock_state(&self.state);
        st.clear_repo_entries(repo);
        let removed = st.roots.remove(repo);
        if let Some(ref r) = removed {
            st.root_by_id.remove(&r.root_id);
        }
        self.bump_epoch();
        removed.map(|r| r.root_id)
    }

    /// Mark the root identified by `root_id` degraded, clear its entries, and
    /// advance `watch_epoch`. Subsequent lookups bypass cache until re-registered.
    pub fn mark_degraded(&self, root_id: WatchRootId, reason: &str) -> bool {
        let mut st = lock_state(&self.state);
        let Some(repo) = st.root_by_id.get(&root_id).cloned() else {
            self.bump_epoch();
            return false;
        };
        let Some(root) = st.roots.get_mut(&repo) else {
            self.bump_epoch();
            return false;
        };
        if root.root_id != root_id {
            self.bump_epoch();
            return false;
        }
        root.degraded = true;
        root.degraded_reason = Some(reason.to_string());
        st.clear_repo_entries(&repo);
        self.bump_epoch();
        true
    }

    /// Mark `repo` degraded without an active OS watcher root (for example when
    /// `max_roots` is exceeded or watcher setup failed).
    pub fn mark_repo_degraded(&self, repo: RepoKey, root_id: WatchRootId, reason: &str) {
        let mut st = lock_state(&self.state);
        if let Some(prev) = st.roots.remove(&repo) {
            st.root_by_id.remove(&prev.root_id);
        }
        st.clear_repo_entries(&repo);
        st.root_by_id.insert(root_id, repo.clone());
        st.roots.insert(
            repo,
            RootState {
                root_id,
                root_dev: None,
                degraded: true,
                degraded_reason: Some(reason.to_string()),
            },
        );
        self.bump_epoch();
    }

    /// Invalidate a batch of paths for `root_id`, advancing `watch_epoch` once
    /// unconditionally for the batch.
    pub fn invalidate_paths(&self, root_id: WatchRootId, paths: &[PathBuf]) -> usize {
        let mut st = lock_state(&self.state);
        if paths.is_empty() {
            self.bump_epoch();
            return 0;
        }
        let Some(repo) = st.root_by_id.get(&root_id).cloned() else {
            self.bump_epoch();
            return 0;
        };
        if st.roots.get(&repo).map(|r| r.root_id) != Some(root_id) {
            self.bump_epoch();
            return 0;
        }
        let mut removed = 0usize;
        for path in paths {
            let norm = simplify_windows_verbatim(path.clone());
            if st.remove_entry(&(repo.clone(), norm)) {
                removed += 1;
            }
        }
        self.bump_epoch();
        removed
    }

    /// Invalidate `prefix` and every cached descendant under `root_id`,
    /// advancing `watch_epoch` unconditionally.
    pub fn invalidate_prefix(&self, root_id: WatchRootId, prefix: &Path) -> usize {
        let norm_prefix = simplify_windows_verbatim(prefix.to_path_buf());
        let mut st = lock_state(&self.state);
        let Some(repo) = st.root_by_id.get(&root_id).cloned() else {
            self.bump_epoch();
            return 0;
        };
        if st.roots.get(&repo).map(|r| r.root_id) != Some(root_id) {
            self.bump_epoch();
            return 0;
        }
        let victims: Vec<(RepoKey, PathBuf)> = st
            .entries
            .keys()
            .filter(|(r, p)| r == &repo && (p == &norm_prefix || p.starts_with(&norm_prefix)))
            .cloned()
            .collect();
        let count = victims.len();
        for key in victims {
            st.remove_entry(&key);
        }
        self.bump_epoch();
        count
    }

    /// Drop every cached entry and advance `watch_epoch`.
    pub fn clear_all(&self) {
        let mut st = lock_state(&self.state);
        st.entries.clear();
        st.lru.clear();
        st.approx_bytes = 0;
        self.bump_epoch();
    }

    /// True when `repo` is currently marked degraded.
    pub fn is_degraded(&self, repo: &RepoKey) -> bool {
        lock_state(&self.state)
            .roots
            .get(repo)
            .is_some_and(|r| r.degraded)
    }

    /// Reason code recorded when `repo` was marked degraded, if any.
    pub fn degraded_reason(&self, repo: &RepoKey) -> Option<String> {
        lock_state(&self.state)
            .roots
            .get(repo)
            .and_then(|r| r.degraded_reason.clone())
    }

    /// Active [`WatchRootId`] for `repo`, if registered.
    pub fn active_root_id(&self, repo: &RepoKey) -> Option<WatchRootId> {
        lock_state(&self.state).roots.get(repo).map(|r| r.root_id)
    }

    /// Snapshot current counters and memory accounting.
    pub fn stats(&self) -> WarmHashCacheStats {
        let st = lock_state(&self.state);
        let degraded_roots = st.roots.values().filter(|r| r.degraded).count();
        WarmHashCacheStats {
            hits: st.counters.hits,
            misses: st.counters.misses,
            stale_rejected: st.counters.stale_rejected,
            racy_rejected: st.counters.racy_rejected,
            path_too_long: st.counters.path_too_long,
            evictions: st.counters.evictions,
            degraded_roots,
            entries: st.entries.len(),
            approx_bytes: st.approx_bytes,
            watch_epoch: self.watch_epoch.load(Ordering::Acquire),
        }
    }

    /// Look up or stream-hash a regular file under `repo` using the default OS
    /// opener with descriptor-level `fstat` verification on Unix.
    pub fn get_or_hash_file(
        &self,
        host: &Host<'_>,
        repo: &RepoKey,
        path: &Path,
    ) -> Result<Option<BlobKey>> {
        self.get_or_hash_file_with(host, repo, path, &OsOpenedFileSource)
    }

    /// Same as [`Self::get_or_hash_file`] with an injected [`OpenedFileSource`].
    pub fn get_or_hash_file_with<S: OpenedFileSource>(
        &self,
        host: &Host<'_>,
        repo: &RepoKey,
        path: &Path,
        source: &S,
    ) -> Result<Option<BlobKey>> {
        let Some(pre_stat) = stat_regular_only(host, path)? else {
            return Ok(None);
        };
        let norm_path = match host.fs.canonicalize(path) {
            Ok(canon) => simplify_windows_verbatim(canon),
            Err(e) if is_absent_io(&e) => return Ok(None),
            Err(_) => {
                return hash_regular_file_uncached(host, path, source);
            }
        };
        if norm_path.as_os_str().len() > MAX_CACHED_PATH_BYTES {
            let mut st = lock_state(&self.state);
            st.counters.path_too_long = st.counters.path_too_long.saturating_add(1);
            drop(st);
            return hash_regular_file_uncached(host, &norm_path, source);
        }
        if !self.is_enabled() {
            return hash_regular_file_uncached(host, &norm_path, source);
        }

        let (root_id, repo_dev, epoch_before) = {
            let mut st = lock_state(&self.state);
            let epoch_before = self.watch_epoch.load(Ordering::Acquire);
            match st.roots.get(repo) {
                Some(root) if !root.degraded => (root.root_id, root.root_dev, epoch_before),
                _ => {
                    st.counters.misses = st.counters.misses.saturating_add(1);
                    drop(st);
                    return hash_regular_file_uncached(host, &norm_path, source);
                }
            }
        };

        let pre_stamp = FileStamp::from_stat(&pre_stat);
        let lookup_key = (repo.clone(), norm_path.clone());

        {
            let mut st = lock_state(&self.state);
            let root_still_active = st
                .roots
                .get(repo)
                .is_some_and(|r| r.root_id == root_id && !r.degraded);
            let epoch_matches = self.watch_epoch.load(Ordering::Acquire) == epoch_before;
            if !root_still_active || !epoch_matches {
                st.counters.stale_rejected = st.counters.stale_rejected.saturating_add(1);
            } else if let Some(entry) = st.entries.get(&lookup_key) {
                if entry.root_id == root_id && entry.stamp == pre_stamp {
                    let ref_ns = wall_ref_ns(host);
                    let margin_ns = racy_margin_ns(repo_dev, pre_stamp.dev);
                    if !is_racy(&entry.stamp, ref_ns, margin_ns) {
                        let digest = entry.digest.clone();
                        st.touch_lru(&lookup_key);
                        st.counters.hits = st.counters.hits.saturating_add(1);
                        return Ok(Some(digest));
                    }
                    st.counters.racy_rejected = st.counters.racy_rejected.saturating_add(1);
                } else {
                    st.counters.misses = st.counters.misses.saturating_add(1);
                }
            } else {
                st.counters.misses = st.counters.misses.saturating_add(1);
            }
        }

        let Some((mut reader, fd_stat)) = source
            .open_and_fstat(host, &norm_path)
            .map_err(|e| Error::from_io("hash_cache.open", e))?
        else {
            return Ok(None);
        };
        if fd_stat.is_dir || fd_stat.is_symlink {
            return Ok(None);
        }
        let fstat_matches = FileStamp::from_stat(&fd_stat) == pre_stamp;
        let raw_hash = hash_stream(DOMAIN_BLOB, &mut reader)
            .map_err(|e| Error::from_io("hash_cache.read", e))?;
        drop(reader);
        let digest = BlobKey::from_hash(raw_hash);

        let post_stat = stat_regular_only(host, &norm_path)?;
        let ref_ns = wall_ref_ns(host);
        let post_matches = post_stat.is_some_and(|s| FileStamp::from_stat(&s) == pre_stamp);
        let margin_ns = racy_margin_ns(repo_dev, pre_stamp.dev);
        let racy = is_racy(&pre_stamp, ref_ns, margin_ns);

        let mut st = lock_state(&self.state);
        if !fstat_matches || !post_matches {
            st.counters.stale_rejected = st.counters.stale_rejected.saturating_add(1);
            return Ok(Some(digest));
        }
        if racy {
            st.counters.racy_rejected = st.counters.racy_rejected.saturating_add(1);
            return Ok(Some(digest));
        }
        let root_ok = st
            .roots
            .get(repo)
            .is_some_and(|r| r.root_id == root_id && !r.degraded);
        let epoch_ok = self.watch_epoch.load(Ordering::Acquire) == epoch_before;
        if !root_ok || !epoch_ok {
            st.counters.stale_rejected = st.counters.stale_rejected.saturating_add(1);
            return Ok(Some(digest));
        }
        st.insert_and_evict(
            (repo.clone(), norm_path),
            root_id,
            pre_stamp,
            digest.clone(),
            self.max_bytes,
            self.max_entries,
        );
        Ok(Some(digest))
    }
}

fn hash_regular_file_uncached<S: OpenedFileSource>(
    host: &Host<'_>,
    path: &Path,
    source: &S,
) -> Result<Option<BlobKey>> {
    if stat_regular_only(host, path)?.is_none() {
        return Ok(None);
    }
    let Some((mut reader, fd_stat)) = source
        .open_and_fstat(host, path)
        .map_err(|e| Error::from_io("hash_cache.open", e))?
    else {
        return Ok(None);
    };
    if fd_stat.is_dir || fd_stat.is_symlink {
        return Ok(None);
    }
    let raw =
        hash_stream(DOMAIN_BLOB, &mut reader).map_err(|e| Error::from_io("hash_cache.read", e))?;
    Ok(Some(BlobKey::from_hash(raw)))
}

fn stat_regular_only(host: &Host<'_>, path: &Path) -> Result<Option<FileStat>> {
    let stat = match host.fs.file_stat(path) {
        Ok(Some(stat)) => stat,
        Ok(None) => return Ok(None),
        Err(e) if is_absent_io(&e) => return Ok(None),
        Err(e) => return Err(Error::from_io("hash_cache.stat", e)),
    };
    if stat.is_dir || stat.is_symlink {
        return Ok(None);
    }
    Ok(Some(stat))
}

/// Derive Unix nanoseconds from the host wall clock seam.
/// Truncating down to milliseconds makes `ref_ns <= true_now_ns`, so the
/// racy-stat check is strictly conservative (zero false negatives).
#[inline]
fn wall_ref_ns(host: &Host<'_>) -> i128 {
    i128::from(host.clock.wall_ms()).saturating_mul(1_000_000)
}

fn is_absent_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

fn lock_state<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use std::{
        io::Cursor,
        sync::{Arc, Mutex as StdMutex},
    };

    use xqua_os::{Clock, DirEntry, Failpoints, Fault, FileMode, Fs, FsKind, LockHandle, Meta};

    use super::*;

    struct TestClock {
        wall_ms: AtomicU64,
    }

    impl Clock for TestClock {
        fn mono_ns(&self) -> u64 {
            0
        }

        fn wall_ms(&self) -> u64 {
            self.wall_ms.load(Ordering::SeqCst)
        }
    }

    struct NoFp;
    impl Failpoints for NoFp {
        fn check(&self, _point: &str) -> std::result::Result<(), Fault> {
            Ok(())
        }
    }

    struct MemFs {
        stats: StdMutex<BTreeMap<PathBuf, FileStat>>,
        data: StdMutex<BTreeMap<PathBuf, Vec<u8>>>,
    }

    impl MemFs {
        fn new() -> Self {
            Self {
                stats: StdMutex::new(BTreeMap::new()),
                data: StdMutex::new(BTreeMap::new()),
            }
        }

        fn put(&self, path: impl Into<PathBuf>, bytes: Vec<u8>, stat: FileStat) {
            let path = path.into();
            self.stats.lock().unwrap().insert(path.clone(), stat);
            self.data.lock().unwrap().insert(path, bytes);
        }
    }

    impl Fs for MemFs {
        fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
            self.data
                .lock()
                .unwrap()
                .get(p)
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
        fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
            Ok(Box::new(Cursor::new(self.read(p)?)))
        }
        fn read_dir(&self, _p: &Path) -> io::Result<Vec<DirEntry>> {
            Ok(Vec::new())
        }
        fn metadata(&self, p: &Path) -> io::Result<Meta> {
            let s = self
                .stats
                .lock()
                .unwrap()
                .get(p)
                .copied()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            Ok(Meta {
                len: s.size,
                is_dir: s.is_dir,
                readonly: false,
                modified_ms: Some((s.mtime_ns / 1_000_000) as u64),
            })
        }
        fn file_stat(&self, path: &Path) -> io::Result<Option<FileStat>> {
            Ok(self.stats.lock().unwrap().get(path).copied())
        }
        fn create_dir_all(&self, _p: &Path) -> io::Result<()> {
            Ok(())
        }
        fn write_new(&self, _p: &Path, _b: &[u8], _m: FileMode) -> io::Result<()> {
            Ok(())
        }
        fn create_writer(&self, _p: &Path, _m: FileMode) -> io::Result<Box<dyn io::Write>> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
        fn append(&self, _p: &Path, _b: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn sync_file(&self, _p: &Path) -> io::Result<()> {
            Ok(())
        }
        fn sync_dir(&self, _p: &Path) -> io::Result<()> {
            Ok(())
        }
        fn rename(&self, _f: &Path, _t: &Path) -> io::Result<()> {
            Ok(())
        }
        fn remove_file(&self, _p: &Path) -> io::Result<()> {
            Ok(())
        }
        fn hard_link(&self, _f: &Path, _t: &Path) -> io::Result<()> {
            Ok(())
        }
        fn set_readonly(&self, _p: &Path, _on: bool) -> io::Result<()> {
            Ok(())
        }
        fn fs_kind(&self, _p: &Path) -> io::Result<FsKind> {
            Ok(FsKind::Local)
        }
        fn open_lock(&self, _p: &Path) -> io::Result<Box<dyn LockHandle>> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    struct HookedSource {
        fs: Arc<MemFs>,
        opens: AtomicU64,
        override_fd_stat: StdMutex<Option<FileStat>>,
        on_open: StdMutex<Option<Box<dyn FnMut() + Send>>>,
    }

    impl HookedSource {
        fn new(fs: Arc<MemFs>) -> Self {
            Self {
                fs,
                opens: AtomicU64::new(0),
                override_fd_stat: StdMutex::new(None),
                on_open: StdMutex::new(None),
            }
        }
    }

    impl OpenedFileSource for HookedSource {
        fn open_and_fstat(
            &self,
            _host: &Host<'_>,
            path: &Path,
        ) -> io::Result<Option<(Box<dyn Read>, FileStat)>> {
            self.opens.fetch_add(1, Ordering::SeqCst);
            let bytes = match self.fs.read(path) {
                Ok(b) => b,
                Err(e) if is_absent_io(&e) => return Ok(None),
                Err(e) => return Err(e),
            };
            let stat = self
                .override_fd_stat
                .lock()
                .unwrap()
                .or_else(|| self.fs.stats.lock().unwrap().get(path).copied())
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            if let Some(hook) = self.on_open.lock().unwrap().as_mut() {
                hook();
            }
            Ok(Some((Box::new(Cursor::new(bytes)), stat)))
        }
    }

    fn settled_stat(dev: u64, ino: u64, size: u64, ts_ns: i128) -> FileStat {
        FileStat {
            dev,
            ino,
            size,
            mtime_ns: ts_ns,
            ctime_ns: ts_ns,
            is_dir: false,
            is_symlink: false,
            mode: 0o644,
        }
    }

    fn expected_blob(bytes: &[u8]) -> BlobKey {
        BlobKey::from_hash(xqua_cas::hash::hash_bytes(DOMAIN_BLOB, bytes))
    }

    #[test]
    fn test_stale_insert_rejected_via_watch_epoch() {
        let now_ms = 100_000u64;
        let settled_ns = 90_000_000_000i128;
        let fs = Arc::new(MemFs::new());
        let clock = TestClock {
            wall_ms: AtomicU64::new(now_ms),
        };
        let host = Host::new(fs.as_ref(), &clock, &NoFp);
        let repo = RepoKey::from_canonical(PathBuf::from("/repo-a"));
        let file = PathBuf::from("/repo-a/src/lib.rs");
        fs.put(&file, b"v1".to_vec(), settled_stat(1, 42, 2, settled_ns));

        let cache = Arc::new(WarmHashCache::new(1024 * 1024, 16));
        let root_id = WatchRootId(1);
        cache.register_root(repo.clone(), root_id, Some(1));

        let source = HookedSource::new(Arc::clone(&fs));
        let cache_hook = Arc::clone(&cache);
        let file_hook = file.clone();
        *source.on_open.lock().unwrap() = Some(Box::new(move || {
            cache_hook.invalidate_paths(root_id, std::slice::from_ref(&file_hook));
        }));

        let got = cache
            .get_or_hash_file_with(&host, &repo, &file, &source)
            .expect("hash")
            .expect("some");
        assert_eq!(got, expected_blob(b"v1"));
        let st = cache.stats();
        assert_eq!(st.entries, 0, "stale insert must be rejected on epoch bump");
        assert_eq!(st.stale_rejected, 1);
    }

    #[test]
    fn test_unregister_reregister_aba_rejected_via_watch_root_id() {
        let now_ms = 100_000u64;
        let settled_ns = 90_000_000_000i128;
        let fs = Arc::new(MemFs::new());
        let clock = TestClock {
            wall_ms: AtomicU64::new(now_ms),
        };
        let host = Host::new(fs.as_ref(), &clock, &NoFp);
        let repo = RepoKey::from_canonical(PathBuf::from("/repo-aba"));
        let file = PathBuf::from("/repo-aba/a.rs");
        fs.put(&file, b"aba".to_vec(), settled_stat(7, 9, 3, settled_ns));

        let cache = Arc::new(WarmHashCache::new(1024 * 1024, 16));
        let root_v1 = WatchRootId(10);
        let root_v2 = WatchRootId(20);
        cache.register_root(repo.clone(), root_v1, Some(7));

        let source = HookedSource::new(Arc::clone(&fs));
        let cache_hook = Arc::clone(&cache);
        let repo_hook = repo.clone();
        *source.on_open.lock().unwrap() = Some(Box::new(move || {
            cache_hook.unregister_root(&repo_hook);
            cache_hook.register_root(repo_hook.clone(), root_v2, Some(7));
        }));

        let _ = cache
            .get_or_hash_file_with(&host, &repo, &file, &source)
            .expect("hash");
        assert_eq!(cache.stats().entries, 0);
        assert_eq!(cache.stats().stale_rejected, 1);
        assert_eq!(cache.active_root_id(&repo), Some(root_v2));

        // Direct stale root_id entry must never be served on lookup either.
        {
            let mut st = lock_state(&cache.state);
            st.insert_and_evict(
                (repo.clone(), file.clone()),
                root_v1,
                settled_stat(7, 9, 3, settled_ns).pipe_stamp(),
                expected_blob(b"wrong"),
                1024 * 1024,
                16,
            );
        }
        let source_clean = HookedSource::new(Arc::clone(&fs));
        let digest = cache
            .get_or_hash_file_with(&host, &repo, &file, &source_clean)
            .expect("hash")
            .expect("some");
        assert_eq!(digest, expected_blob(b"aba"));
        assert_eq!(source_clean.opens.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_fstat_and_post_restat_mismatch_reject_insert() {
        let now_ms = 100_000u64;
        let settled_ns = 90_000_000_000i128;
        let fs = Arc::new(MemFs::new());
        let clock = TestClock {
            wall_ms: AtomicU64::new(now_ms),
        };
        let host = Host::new(fs.as_ref(), &clock, &NoFp);
        let repo = RepoKey::from_canonical(PathBuf::from("/repo-mismatch"));
        let file = PathBuf::from("/repo-mismatch/m.rs");
        fs.put(&file, b"ok".to_vec(), settled_stat(1, 1, 2, settled_ns));

        let cache = WarmHashCache::new(1024 * 1024, 16);
        cache.register_root(repo.clone(), WatchRootId(1), Some(1));

        // fstat differs from pre-stat.
        let source_fstat = HookedSource::new(Arc::clone(&fs));
        *source_fstat.override_fd_stat.lock().unwrap() = Some(settled_stat(1, 999, 2, settled_ns));
        let _ = cache
            .get_or_hash_file_with(&host, &repo, &file, &source_fstat)
            .expect("hash");
        assert_eq!(cache.stats().entries, 0);
        assert_eq!(cache.stats().stale_rejected, 1);

        // Post-hash re-stat differs from pre-stat.
        let source_post = HookedSource::new(Arc::clone(&fs));
        let fs_hook = Arc::clone(&fs);
        let file_hook = file.clone();
        *source_post.on_open.lock().unwrap() = Some(Box::new(move || {
            fs_hook
                .stats
                .lock()
                .unwrap()
                .insert(file_hook.clone(), settled_stat(1, 1, 3, settled_ns + 10));
        }));
        let _ = cache
            .get_or_hash_file_with(&host, &repo, &file, &source_post)
            .expect("hash");
        assert_eq!(cache.stats().entries, 0);
        assert_eq!(cache.stats().stale_rejected, 2);
    }

    #[test]
    fn test_racy_stat_margins_on_insert_and_lookup() {
        let now_ms = 100_000u64;
        let now_ns = 100_000_000_000i128;
        let fs = Arc::new(MemFs::new());
        let clock = TestClock {
            wall_ms: AtomicU64::new(now_ms),
        };
        let host = Host::new(fs.as_ref(), &clock, &NoFp);
        let repo = RepoKey::from_canonical(PathBuf::from("/repo-racy"));
        let cache = WarmHashCache::new(1024 * 1024, 16);
        cache.register_root(repo.clone(), WatchRootId(1), Some(5));

        // Same-dev (5 == 5) uses 1s margin: 0.5s old is racy on insert.
        let same_racy = PathBuf::from("/repo-racy/same_racy.rs");
        fs.put(
            &same_racy,
            b"1".to_vec(),
            settled_stat(5, 1, 1, now_ns - 500_000_000),
        );
        let source = HookedSource::new(Arc::clone(&fs));
        let _ = cache
            .get_or_hash_file_with(&host, &repo, &same_racy, &source)
            .expect("hash");
        assert_eq!(cache.stats().entries, 0);
        assert_eq!(cache.stats().racy_rejected, 1);

        // Cross-dev (9 != 5) uses 2s margin: 1.5s old is racy on insert.
        let cross_racy = PathBuf::from("/repo-racy/cross_racy.rs");
        fs.put(
            &cross_racy,
            b"2".to_vec(),
            settled_stat(9, 2, 1, now_ns - 1_500_000_000),
        );
        let _ = cache
            .get_or_hash_file_with(&host, &repo, &cross_racy, &source)
            .expect("hash");
        assert_eq!(cache.stats().entries, 0);
        assert_eq!(cache.stats().racy_rejected, 2);

        // Same-dev 1.5s old is settled -> cached.
        let same_settled = PathBuf::from("/repo-racy/same_settled.rs");
        fs.put(
            &same_settled,
            b"3".to_vec(),
            settled_stat(5, 3, 1, now_ns - 1_500_000_000),
        );
        let _ = cache
            .get_or_hash_file_with(&host, &repo, &same_settled, &source)
            .expect("hash");
        assert_eq!(cache.stats().entries, 1);

        // Lookup racy guard: move wall clock backward within 1s of file mtime.
        clock.wall_ms.store(now_ms - 1_000, Ordering::SeqCst);
        let opens_before = source.opens.load(Ordering::SeqCst);
        let _ = cache
            .get_or_hash_file_with(&host, &repo, &same_settled, &source)
            .expect("hash");
        assert_eq!(source.opens.load(Ordering::SeqCst), opens_before + 1);
        assert_eq!(cache.stats().hits, 0);
        assert!(cache.stats().racy_rejected >= 3);
    }

    #[test]
    fn test_zero_cross_repo_leak_on_shared_dev_ino() {
        let now_ms = 100_000u64;
        let settled_ns = 90_000_000_000i128;
        let fs = Arc::new(MemFs::new());
        let clock = TestClock {
            wall_ms: AtomicU64::new(now_ms),
        };
        let host = Host::new(fs.as_ref(), &clock, &NoFp);
        let repo_a = RepoKey::from_canonical(PathBuf::from("/repo-1"));
        let repo_b = RepoKey::from_canonical(PathBuf::from("/repo-2"));
        let file_a = PathBuf::from("/repo-1/shared.rs");
        let file_b = PathBuf::from("/repo-2/shared.rs");
        let shared = settled_stat(42, 777, 4, settled_ns);
        fs.put(&file_a, b"AAAA".to_vec(), shared);
        fs.put(&file_b, b"BBBB".to_vec(), shared);

        let cache = WarmHashCache::new(1024 * 1024, 16);
        cache.register_root(repo_a.clone(), WatchRootId(1), Some(42));
        cache.register_root(repo_b.clone(), WatchRootId(2), Some(42));
        let source = HookedSource::new(Arc::clone(&fs));

        let da = cache
            .get_or_hash_file_with(&host, &repo_a, &file_a, &source)
            .expect("a")
            .expect("some");
        let db = cache
            .get_or_hash_file_with(&host, &repo_b, &file_b, &source)
            .expect("b")
            .expect("some");
        assert_eq!(da, expected_blob(b"AAAA"));
        assert_eq!(db, expected_blob(b"BBBB"));
        assert_ne!(da, db);
        assert_eq!(cache.stats().entries, 2);
    }

    #[test]
    fn test_lru_and_byte_cap_eviction_and_zero_disable() {
        let now_ms = 100_000u64;
        let settled_ns = 90_000_000_000i128;
        let fs = Arc::new(MemFs::new());
        let clock = TestClock {
            wall_ms: AtomicU64::new(now_ms),
        };
        let host = Host::new(fs.as_ref(), &clock, &NoFp);
        let repo = RepoKey::from_canonical(PathBuf::from("/r"));
        let p1 = PathBuf::from("/r/1");
        let p2 = PathBuf::from("/r/2");
        let p3 = PathBuf::from("/r/3");
        fs.put(&p1, b"1".to_vec(), settled_stat(1, 1, 1, settled_ns));
        fs.put(&p2, b"2".to_vec(), settled_stat(1, 2, 1, settled_ns));
        fs.put(&p3, b"3".to_vec(), settled_stat(1, 3, 1, settled_ns));

        // Exactly two entries fit in byte cap.
        let cap_bytes = entry_approx_bytes(&p1) * 2;
        let cache = WarmHashCache::new(cap_bytes, 10);
        cache.register_root(repo.clone(), WatchRootId(1), Some(1));
        let source = HookedSource::new(Arc::clone(&fs));
        let _ = cache
            .get_or_hash_file_with(&host, &repo, &p1, &source)
            .unwrap();
        let _ = cache
            .get_or_hash_file_with(&host, &repo, &p2, &source)
            .unwrap();
        // Touch p1 so p2 becomes oldest LRU.
        let _ = cache
            .get_or_hash_file_with(&host, &repo, &p1, &source)
            .unwrap();
        assert_eq!(cache.stats().hits, 1);
        let _ = cache
            .get_or_hash_file_with(&host, &repo, &p3, &source)
            .unwrap();
        let st = cache.stats();
        assert_eq!(st.entries, 2);
        assert_eq!(st.approx_bytes, cap_bytes);
        assert_eq!(st.evictions, 1);

        // Disabled cache (0 bytes).
        let disabled = WarmHashCache::new(0, 100);
        assert!(!disabled.is_enabled());
        disabled.register_root(repo.clone(), WatchRootId(2), Some(1));
        let d = disabled
            .get_or_hash_file_with(&host, &repo, &p1, &source)
            .unwrap()
            .unwrap();
        assert_eq!(d, expected_blob(b"1"));
        assert_eq!(disabled.stats().entries, 0);
    }

    #[test]
    fn test_path_too_long_skips_cache_but_hashes() {
        let now_ms = 100_000u64;
        let settled_ns = 90_000_000_000i128;
        let fs = Arc::new(MemFs::new());
        let clock = TestClock {
            wall_ms: AtomicU64::new(now_ms),
        };
        let host = Host::new(fs.as_ref(), &clock, &NoFp);
        let repo = RepoKey::from_canonical(PathBuf::from("/r"));
        let long_path = PathBuf::from(format!("/r/{}", "a".repeat(MAX_CACHED_PATH_BYTES + 1)));
        fs.put(
            &long_path,
            b"long".to_vec(),
            settled_stat(1, 1, 4, settled_ns),
        );

        let cache = WarmHashCache::new(1024 * 1024, 16);
        cache.register_root(repo.clone(), WatchRootId(1), Some(1));
        let source = HookedSource::new(Arc::clone(&fs));
        let got = cache
            .get_or_hash_file_with(&host, &repo, &long_path, &source)
            .unwrap()
            .unwrap();
        assert_eq!(got, expected_blob(b"long"));
        assert_eq!(cache.stats().entries, 0);
        assert_eq!(cache.stats().path_too_long, 1);
    }

    #[test]
    fn test_invalidate_epoch_serialized_inside_mutex() {
        let now_ms = 100_000u64;
        let settled_ns = 90_000_000_000i128;
        let fs = Arc::new(MemFs::new());
        let clock = Arc::new(TestClock {
            wall_ms: AtomicU64::new(now_ms),
        });
        let repo = RepoKey::from_canonical(PathBuf::from("/repo-race"));
        let file = PathBuf::from("/repo-race/a.rs");
        let root_id = WatchRootId(77);
        fs.put(&file, b"v1".to_vec(), settled_stat(1, 1, 2, settled_ns));
        let v1_digest = expected_blob(b"v1");
        let v2_digest = expected_blob(b"v2");

        let cache = Arc::new(WarmHashCache::new(1024 * 1024, 16));
        cache.register_root(repo.clone(), root_id, Some(1));
        let host = Host::new(fs.as_ref(), clock.as_ref(), &NoFp);
        let warm_src = HookedSource::new(Arc::clone(&fs));
        assert_eq!(
            cache
                .get_or_hash_file_with(&host, &repo, &file, &warm_src)
                .unwrap(),
            Some(v1_digest.clone())
        );
        assert_eq!(cache.stats().entries, 1);

        // Hold the state mutex while mutating `st` and check that the epoch
        // has NOT moved ahead of the locked mutation (so no reader can observe
        // the post-bump epoch together with the pre-invalidation entry).
        let epoch_before = cache.watch_epoch();
        let guard = lock_state(&cache.state);
        let spawned = {
            let cache = Arc::clone(&cache);
            let file = file.clone();
            std::thread::spawn(move || cache.invalidate_paths(root_id, &[file]))
        };
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(
            cache.watch_epoch(),
            epoch_before,
            "watch_epoch must not advance before acquiring state mutex"
        );
        drop(guard);

        let removed = spawned.join().expect("join invalidator");
        assert_eq!(removed, 1);
        assert!(cache.watch_epoch() > epoch_before);
        assert_eq!(cache.stats().entries, 0);

        fs.put(&file, b"v2".to_vec(), settled_stat(1, 1, 2, settled_ns));
        assert_eq!(
            cache
                .get_or_hash_file_with(&host, &repo, &file, &warm_src)
                .unwrap(),
            Some(v2_digest)
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_symlinked_parent_dir_canonical_lookup_and_invalidation() {
        let base = xqua_test_support::scratch("hash-cache-sym-parent");
        let real_dir = base.join("real");
        let sym_dir = base.join("sym");
        std::fs::create_dir_all(&real_dir).expect("mkdir real");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).expect("symlink dir");
        let real_file = real_dir.join("lib.rs");
        let sym_file = sym_dir.join("lib.rs");
        std::fs::write(&real_file, b"v1").expect("write v1");
        let link_file = real_dir.join("link.rs");
        std::os::unix::fs::symlink(&real_file, &link_file).expect("symlink file");

        let fs = xqua_os::RealFs;
        let clock = TestClock {
            wall_ms: AtomicU64::new(Host::real().clock.wall_ms().saturating_add(10_000)),
        };
        let host = Host::new(&fs, &clock, &NoFp);
        let repo = RepoKey::from_host(&host, &real_dir).expect("repo key");
        let root_id = WatchRootId(1);
        let canon_file = host.fs.canonicalize(&real_file).expect("canon file");

        let cache = WarmHashCache::new(1024 * 1024, 16);
        cache.register_root(repo.clone(), root_id, None);

        // Lookup through symlinked parent caches under canonical path.
        assert_eq!(
            cache.get_or_hash_file(&host, &repo, &sym_file).unwrap(),
            Some(expected_blob(b"v1"))
        );
        assert_eq!(cache.stats().entries, 1);
        assert_eq!(
            cache.get_or_hash_file(&host, &repo, &sym_file).unwrap(),
            Some(expected_blob(b"v1"))
        );
        assert_eq!(cache.stats().hits, 1);

        // Direct file symlink still returns None (never dereferenced).
        assert_eq!(
            cache.get_or_hash_file(&host, &repo, &link_file).unwrap(),
            None
        );

        // Invalidating the canonical path (as DaemonWatchService does) clears
        // the entry cached via the symlinked parent path.
        assert_eq!(cache.invalidate_paths(root_id, &[canon_file]), 1);
        assert_eq!(cache.stats().entries, 0);

        std::fs::write(&real_file, b"v2").expect("write v2");
        assert_eq!(
            cache.get_or_hash_file(&host, &repo, &sym_file).unwrap(),
            Some(expected_blob(b"v2"))
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    trait StampHelper {
        fn pipe_stamp(self) -> FileStamp;
    }
    impl StampHelper for FileStat {
        fn pipe_stamp(self) -> FileStamp {
            FileStamp::from_stat(&self)
        }
    }
}
