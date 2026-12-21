//! Daemon file-watcher coordinator coupling [`xqua_os::FsWatcher`] with
//! [`WarmHashCache`] and bounded `WatchConfig` limits.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use xqua_home::WatchConfig;
use xqua_os::{
    FsWatcher, Host, RescanReason, Result, WatchEvent, WatchOptions, WatchRootId,
    simplify_windows_verbatim,
};

use crate::hash_cache::{RepoKey, WarmHashCache, WarmHashCacheStats};

const PUMP_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Stable error/log code for a [`RescanReason`].
pub fn rescan_reason_code(reason: &RescanReason) -> &'static str {
    reason.error_code()
}

/// Snapshot of daemon watch service counters and embedded hash cache stats.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchServiceStats {
    pub enabled: bool,
    pub watched_roots: usize,
    pub max_roots: u32,
    pub max_dirs_per_root: u32,
    pub events_applied: u64,
    pub rescan_overflow: u64,
    pub rescan_limit_exceeded: u64,
    pub rescan_root_changed: u64,
    pub rescan_unsupported: u64,
    pub rescan_start_timeout: u64,
    pub rescan_io: u64,
    pub hash_cache: WarmHashCacheStats,
}

#[derive(Default)]
struct WatchCounters {
    events_applied: u64,
    rescan_overflow: u64,
    rescan_limit_exceeded: u64,
    rescan_root_changed: u64,
    rescan_unsupported: u64,
    rescan_start_timeout: u64,
    rescan_io: u64,
}

impl WatchCounters {
    fn record_rescan(&mut self, reason: &RescanReason) {
        match reason {
            RescanReason::Overflow => self.rescan_overflow = self.rescan_overflow.saturating_add(1),
            RescanReason::WatchLimitExceeded => {
                self.rescan_limit_exceeded = self.rescan_limit_exceeded.saturating_add(1);
            }
            RescanReason::RootChanged | RescanReason::Unmount => {
                self.rescan_root_changed = self.rescan_root_changed.saturating_add(1);
            }
            RescanReason::Unsupported => {
                self.rescan_unsupported = self.rescan_unsupported.saturating_add(1);
            }
            RescanReason::StartTimeout => {
                self.rescan_start_timeout = self.rescan_start_timeout.saturating_add(1);
            }
            RescanReason::Io => self.rescan_io = self.rescan_io.saturating_add(1),
        }
    }
}

struct WatchState {
    repos: BTreeMap<RepoKey, WatchRootId>,
    roots: BTreeMap<WatchRootId, RepoKey>,
    counters: WatchCounters,
}

impl WatchState {
    fn new() -> Self {
        Self {
            repos: BTreeMap::new(),
            roots: BTreeMap::new(),
            counters: WatchCounters::default(),
        }
    }
}

/// Manages OS/simulated watchers and feeds invalidation batches into
/// [`WarmHashCache`] with clean, ordered shutdown.
pub struct DaemonWatchService {
    config: WatchConfig,
    watcher: Option<Arc<dyn FsWatcher>>,
    cache: Arc<WarmHashCache>,
    shutdown: AtomicBool,
    joined: AtomicBool,
    next_root_id: AtomicU64,
    synthetic_root_seq: AtomicU64,
    state: Mutex<WatchState>,
    pump_handle: Mutex<Option<JoinHandle<()>>>,
}

impl DaemonWatchService {
    /// Construct a watch service without spawning a background pump thread.
    /// Call [`Self::start_pump`] in production `xquad`; tests drive
    /// [`Self::drain_and_apply_events`] deterministically.
    pub fn new(config: WatchConfig, watcher: Option<Arc<dyn FsWatcher>>) -> Arc<Self> {
        let active_watcher = if config.enabled { watcher } else { None };
        let cache = Arc::new(WarmHashCache::new(
            config.hash_cache_bytes,
            config.hash_cache_max_entries,
        ));
        Arc::new(Self {
            config,
            watcher: active_watcher,
            cache,
            shutdown: AtomicBool::new(false),
            joined: AtomicBool::new(false),
            next_root_id: AtomicU64::new(1),
            synthetic_root_seq: AtomicU64::new(1 << 62),
            state: Mutex::new(WatchState::new()),
            pump_handle: Mutex::new(None),
        })
    }

    /// Construct a disabled watch service with zero background threads or cache memory.
    pub fn disabled() -> Arc<Self> {
        Self::new(
            WatchConfig {
                enabled: false,
                hash_cache_bytes: 0,
                hash_cache_max_entries: 0,
                ..WatchConfig::default()
            },
            None,
        )
    }

    /// Start the production watch service using the platform [`xqua_os::OsWatcher`]
    /// and spawn its event pump thread when enabled and supported.
    pub fn start(config: WatchConfig) -> Arc<Self> {
        if !config.enabled {
            return Self::new(config, None);
        }
        let watcher = if xqua_os::watch_backend_name() == "unsupported" {
            None
        } else {
            Some(Arc::new(xqua_os::new_os_watcher()) as Arc<dyn FsWatcher>)
        };
        let service = Self::new(config, watcher);
        if service.watcher.is_none() {
            lock_state(&service.state)
                .counters
                .record_rescan(&RescanReason::Unsupported);
        } else {
            service.start_pump();
        }
        service
    }

    /// Spawn the background event-pump thread if a watcher is active and none is running.
    pub fn start_pump(self: &Arc<Self>) {
        if self.watcher.is_none() || self.shutdown.load(Ordering::Acquire) {
            return;
        }
        let mut slot = lock_state(&self.pump_handle);
        if slot.is_some() {
            return;
        }
        let weak = Arc::downgrade(self);
        let handle = thread::spawn(move || {
            loop {
                let Some(svc) = weak.upgrade() else {
                    break;
                };
                if svc.shutdown.load(Ordering::Acquire) {
                    break;
                }
                let _ = svc.drain_and_apply_events();
                thread::sleep(PUMP_POLL_INTERVAL);
            }
        });
        *slot = Some(handle);
    }

    /// Borrow the underlying [`WarmHashCache`].
    pub fn cache(&self) -> &Arc<WarmHashCache> {
        &self.cache
    }

    /// Register `path` for watching and warm hash caching.
    ///
    /// Never fails builds when `enabled = false`, `max_roots` is reached, or the
    /// watcher cannot watch the directory: instead degrades the root so lookups
    /// fall back cleanly to `file_stat` + BLAKE3.
    pub fn register_repo(&self, host: &Host<'_>, path: &Path) -> Result<RepoKey> {
        let repo = RepoKey::from_host(host, path)
            .map_err(|e| xqua_os::Error::from_io("watch.root_changed", e))?;
        {
            let st = lock_state(&self.state);
            if st.repos.contains_key(&repo) {
                return Ok(repo);
            }
        }
        let Some(watcher) = &self.watcher else {
            return Ok(repo);
        };
        if self.shutdown.load(Ordering::Acquire) {
            return Ok(repo);
        }
        let at_cap = lock_state(&self.state).repos.len() >= self.config.max_roots as usize;
        if at_cap {
            self.degrade_unwatched_repo(repo.clone(), RescanReason::WatchLimitExceeded);
            return Ok(repo);
        }
        let root_dev = host
            .fs
            .file_stat(repo.as_path())
            .ok()
            .flatten()
            .map(|s| s.dev);
        let opts = WatchOptions {
            max_dirs: self.config.max_dirs_per_root as usize,
            ..WatchOptions::default()
        };
        let root_id = WatchRootId(self.next_root_id.fetch_add(1, Ordering::AcqRel));
        if let Err(err) = watcher.add_root(root_id, repo.as_path(), &opts) {
            let reason = classify_watch_error(&err.code);
            self.degrade_unwatched_repo(repo.clone(), reason);
            return Ok(repo);
        }
        let mut st = lock_state(&self.state);
        if st.repos.contains_key(&repo) {
            drop(st);
            watcher.remove_root(root_id);
            return Ok(repo);
        }
        if st.repos.len() >= self.config.max_roots as usize {
            st.counters.record_rescan(&RescanReason::WatchLimitExceeded);
            drop(st);
            watcher.remove_root(root_id);
            let syn = self.next_synthetic_root_id();
            self.cache.mark_repo_degraded(
                repo.clone(),
                syn,
                rescan_reason_code(&RescanReason::WatchLimitExceeded),
            );
            return Ok(repo);
        }
        st.repos.insert(repo.clone(), root_id);
        st.roots.insert(root_id, repo.clone());
        drop(st);
        self.cache.register_root(repo.clone(), root_id, root_dev);
        Ok(repo)
    }

    /// Unregister `repo`, bump global `watch_epoch`, clear its cache entries,
    /// and remove its OS watch root.
    pub fn unregister_repo(&self, repo: &RepoKey) -> bool {
        let root_id = {
            let mut st = lock_state(&self.state);
            let Some(id) = st.repos.remove(repo) else {
                drop(st);
                self.cache.unregister_root(repo);
                return false;
            };
            st.roots.remove(&id);
            id
        };
        self.cache.unregister_root(repo);
        if let Some(watcher) = &self.watcher {
            watcher.remove_root(root_id);
        }
        true
    }

    /// Drain all queued watcher events and apply them to [`WarmHashCache`].
    /// Every invalidation batch increments global `watch_epoch`.
    pub fn drain_and_apply_events(&self) -> usize {
        let Some(watcher) = &self.watcher else {
            return 0;
        };
        let events = watcher.drain_events();
        if events.is_empty() {
            return 0;
        }
        let mut applied = 0usize;
        let mut path_batches: BTreeMap<WatchRootId, Vec<PathBuf>> = BTreeMap::new();
        let mut dir_batches: Vec<(WatchRootId, PathBuf)> = Vec::new();
        let mut rescans: Vec<(WatchRootId, RescanReason)> = Vec::new();

        for event in events {
            match event {
                WatchEvent::Modify { root, path }
                | WatchEvent::Create { root, path }
                | WatchEvent::Remove { root, path } => {
                    path_batches.entry(root).or_default().push(path);
                    applied += 1;
                }
                WatchEvent::DirChanged { root, path } => {
                    dir_batches.push((root, path));
                    applied += 1;
                }
                WatchEvent::Rescan { root, reason } => {
                    rescans.push((root, reason));
                    applied += 1;
                }
            }
        }

        let root_paths: BTreeMap<WatchRootId, RepoKey> = if applied > 0 {
            let mut st = lock_state(&self.state);
            st.counters.events_applied = st.counters.events_applied.saturating_add(applied as u64);
            for (_, reason) in &rescans {
                st.counters.record_rescan(reason);
            }
            st.roots.clone()
        } else {
            BTreeMap::new()
        };

        for (root, paths) in path_batches {
            let resolved: Vec<PathBuf> = match root_paths.get(&root) {
                Some(repo) => paths
                    .into_iter()
                    .map(|p| {
                        if p.is_absolute() {
                            p
                        } else {
                            repo.as_path().join(p)
                        }
                    })
                    .collect(),
                None => paths,
            };
            self.cache.invalidate_paths(root, &resolved);
        }
        for (root, dir) in dir_batches {
            let resolved = if dir.is_absolute() {
                dir
            } else if let Some(repo) = root_paths.get(&root) {
                repo.as_path().join(dir)
            } else {
                dir
            };
            self.cache.invalidate_prefix(root, &resolved);
        }
        for (root, reason) in rescans {
            self.cache.mark_degraded(root, rescan_reason_code(&reason));
        }
        applied
    }

    /// Look up or stream-hash a file for `workdir` using `WarmHashCache`,
    /// lazily registering `workdir` on first use.
    pub fn hash_file_for_workdir(
        &self,
        host: &Host<'_>,
        workdir: &Path,
        path: &Path,
    ) -> Result<Option<String>> {
        if !self.config.enabled || !self.cache.is_enabled() {
            let repo = RepoKey::from_canonical(simplify_windows_verbatim(workdir.to_path_buf()));
            return Ok(self
                .cache
                .get_or_hash_file(host, &repo, path)?
                .map(|k| k.as_str().to_string()));
        }
        let repo = self.register_repo(host, workdir)?;
        Ok(self
            .cache
            .get_or_hash_file(host, &repo, path)?
            .map(|k| k.as_str().to_string()))
    }

    /// Signal the pump thread and underlying watcher to stop and bump `watch_epoch`.
    pub fn notify_shutdown(&self) {
        if !self.shutdown.swap(true, Ordering::AcqRel) {
            self.cache.bump_epoch();
            if let Some(watcher) = &self.watcher {
                watcher.notify_shutdown();
            }
        }
    }

    /// Idempotent shutdown: joins the pump thread, stops and joins the OS watcher,
    /// clears registered roots, and advances `watch_epoch`.
    pub fn join(&self) {
        self.notify_shutdown();
        if self.joined.swap(true, Ordering::AcqRel) {
            return;
        }
        let handle = lock_state(&self.pump_handle).take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        if let Some(watcher) = &self.watcher {
            watcher.join();
        }
        let mut st = lock_state(&self.state);
        st.repos.clear();
        st.roots.clear();
        drop(st);
        self.cache.clear_all();
    }

    /// Snapshot service and cache counters for daemon status frames.
    pub fn stats(&self) -> WatchServiceStats {
        let st = lock_state(&self.state);
        WatchServiceStats {
            enabled: self.config.enabled && self.watcher.is_some(),
            watched_roots: st.repos.len(),
            max_roots: self.config.max_roots,
            max_dirs_per_root: self.config.max_dirs_per_root,
            events_applied: st.counters.events_applied,
            rescan_overflow: st.counters.rescan_overflow,
            rescan_limit_exceeded: st.counters.rescan_limit_exceeded,
            rescan_root_changed: st.counters.rescan_root_changed,
            rescan_unsupported: st.counters.rescan_unsupported,
            rescan_start_timeout: st.counters.rescan_start_timeout,
            rescan_io: st.counters.rescan_io,
            hash_cache: self.cache.stats(),
        }
    }

    fn degrade_unwatched_repo(&self, repo: RepoKey, reason: RescanReason) {
        lock_state(&self.state).counters.record_rescan(&reason);
        let syn = self.next_synthetic_root_id();
        self.cache
            .mark_repo_degraded(repo, syn, rescan_reason_code(&reason));
    }

    fn next_synthetic_root_id(&self) -> WatchRootId {
        WatchRootId(self.synthetic_root_seq.fetch_add(1, Ordering::AcqRel))
    }
}

fn classify_watch_error(code: &str) -> RescanReason {
    match code {
        "watch.overflow" => RescanReason::Overflow,
        "watch.limit_exceeded" => RescanReason::WatchLimitExceeded,
        "watch.root_changed" => RescanReason::RootChanged,
        "watch.unsupported" => RescanReason::Unsupported,
        "watch.start_timeout" => RescanReason::StartTimeout,
        _ => RescanReason::Io,
    }
}

fn lock_state<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    struct FakeWatcher {
        events: Mutex<VecDeque<WatchEvent>>,
        watched: Mutex<Vec<(WatchRootId, PathBuf, WatchOptions)>>,
        unwatched: Mutex<Vec<WatchRootId>>,
        shutdown_called: AtomicBool,
        joined: AtomicBool,
    }

    impl FakeWatcher {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                events: Mutex::new(VecDeque::new()),
                watched: Mutex::new(Vec::new()),
                unwatched: Mutex::new(Vec::new()),
                shutdown_called: AtomicBool::new(false),
                joined: AtomicBool::new(false),
            })
        }

        fn push(&self, event: WatchEvent) {
            lock_state(&self.events).push_back(event);
        }
    }

    impl FsWatcher for FakeWatcher {
        fn add_root(&self, id: WatchRootId, root: &Path, opts: &WatchOptions) -> Result<()> {
            lock_state(&self.watched).push((id, root.to_path_buf(), opts.clone()));
            Ok(())
        }

        fn remove_root(&self, id: WatchRootId) {
            lock_state(&self.unwatched).push(id);
        }

        fn drain_events(&self) -> Vec<WatchEvent> {
            lock_state(&self.events).drain(..).collect()
        }

        fn wait_events(&self, _timeout: Duration) -> Vec<WatchEvent> {
            self.drain_events()
        }

        fn notify_shutdown(&self) {
            self.shutdown_called.store(true, Ordering::SeqCst);
        }

        fn join(&self) {
            self.notify_shutdown();
            self.joined.store(true, Ordering::SeqCst);
        }
    }

    use xqua_os::{Clock, NoFailpoints, RealFs};

    struct FutureClock {
        wall_ms: u64,
    }

    impl Clock for FutureClock {
        fn mono_ns(&self) -> u64 {
            0
        }

        fn wall_ms(&self) -> u64 {
            self.wall_ms
        }
    }

    #[test]
    fn test_overflow_rescan_degrades_root_and_clears_cache() {
        let dir = xqua_test_support::scratch("watch-overflow");
        let file = dir.join("lib.rs");
        std::fs::write(&file, b"hello").expect("write");
        let fs = RealFs;
        let clock = FutureClock {
            wall_ms: Host::real().clock.wall_ms().saturating_add(10_000),
        };
        let host = Host::new(&fs, &clock, &NoFailpoints);
        let fake = FakeWatcher::new();
        let cfg = WatchConfig {
            enabled: true,
            max_roots: 4,
            max_dirs_per_root: 128,
            hash_cache_bytes: 1024 * 1024,
            hash_cache_max_entries: 64,
        };
        let svc = DaemonWatchService::new(cfg, Some(fake.clone()));
        let repo = svc.register_repo(&host, &dir).expect("register");
        let root_id = svc.cache().active_root_id(&repo).expect("root id");
        let _ = svc
            .hash_file_for_workdir(&host, &dir, &file)
            .expect("hash")
            .expect("some");
        assert_eq!(svc.cache().stats().entries, 1);

        let epoch_before = svc.cache().watch_epoch();
        fake.push(WatchEvent::Rescan {
            root: root_id,
            reason: RescanReason::Overflow,
        });
        let applied = svc.drain_and_apply_events();
        assert_eq!(applied, 1);
        assert!(svc.cache().is_degraded(&repo));
        assert_eq!(svc.cache().stats().entries, 0);
        assert!(svc.cache().watch_epoch() > epoch_before);
        let st = svc.stats();
        assert_eq!(st.rescan_overflow, 1);
        assert_eq!(st.hash_cache.degraded_roots, 1);

        svc.join();
        assert!(fake.shutdown_called.load(Ordering::SeqCst));
        assert!(fake.joined.load(Ordering::SeqCst));
        assert_eq!(svc.stats().watched_roots, 0);
    }

    #[test]
    fn test_modify_event_invalidates_path_and_bumps_epoch() {
        let dir = xqua_test_support::scratch("watch-modify");
        let file = dir.join("main.rs");
        std::fs::write(&file, b"v1").expect("write");
        let fs = RealFs;
        let clock = FutureClock {
            wall_ms: Host::real().clock.wall_ms().saturating_add(10_000),
        };
        let host = Host::new(&fs, &clock, &NoFailpoints);
        let fake = FakeWatcher::new();
        let cfg = WatchConfig {
            enabled: true,
            max_roots: 4,
            max_dirs_per_root: 128,
            hash_cache_bytes: 1024 * 1024,
            hash_cache_max_entries: 64,
        };
        let svc = DaemonWatchService::new(cfg, Some(fake.clone()));
        let repo = svc.register_repo(&host, &dir).expect("register");
        let root_id = svc.cache().active_root_id(&repo).expect("root id");
        let canon_file = host.fs.canonicalize(&file).expect("canon");
        let _ = svc
            .hash_file_for_workdir(&host, &dir, &canon_file)
            .expect("hash")
            .expect("some");
        assert_eq!(svc.cache().stats().entries, 1);
        let epoch_before = svc.cache().watch_epoch();

        fake.push(WatchEvent::Modify {
            root: root_id,
            path: canon_file,
        });
        assert_eq!(svc.drain_and_apply_events(), 1);
        assert_eq!(svc.cache().stats().entries, 0);
        assert!(svc.cache().watch_epoch() > epoch_before);
        assert!(!svc.cache().is_degraded(&repo));
    }

    #[test]
    fn test_max_roots_cap_degrades_extra_root() {
        let dir_a = xqua_test_support::scratch("watch-cap-a");
        let dir_b = xqua_test_support::scratch("watch-cap-b");
        let host = Host::real();
        let fake = FakeWatcher::new();
        let cfg = WatchConfig {
            enabled: true,
            max_roots: 1,
            max_dirs_per_root: 64,
            hash_cache_bytes: 1024 * 1024,
            hash_cache_max_entries: 64,
        };
        let svc = DaemonWatchService::new(cfg, Some(fake.clone()));
        let repo_a = svc.register_repo(&host, &dir_a).expect("a");
        let repo_b = svc.register_repo(&host, &dir_b).expect("b");
        assert!(!svc.cache().is_degraded(&repo_a));
        assert!(svc.cache().is_degraded(&repo_b));
        assert_eq!(svc.stats().watched_roots, 1);
        assert_eq!(svc.stats().rescan_limit_exceeded, 1);
        assert_eq!(lock_state(&fake.watched).len(), 1);
    }

    #[test]
    fn test_disabled_config_skips_watcher() {
        let dir = xqua_test_support::scratch("watch-disabled");
        let file = dir.join("f.txt");
        std::fs::write(&file, b"data").expect("write");
        let host = Host::real();
        let fake = FakeWatcher::new();
        let cfg = WatchConfig {
            enabled: false,
            ..WatchConfig::default()
        };
        let svc = DaemonWatchService::new(cfg, Some(fake.clone()));
        let digest = svc
            .hash_file_for_workdir(&host, &dir, &file)
            .expect("hash")
            .expect("some");
        assert_eq!(digest.len(), 64);
        assert!(lock_state(&fake.watched).is_empty());
        assert!(!svc.stats().enabled);
    }
}
