//! Deterministic in-memory [`FsWatcher`] implementation for tests and simulation.

use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::{Arc, Condvar, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use xqua_os::{
    Error, FsWatcher, RescanReason, Result, WatchEvent, WatchOptions, WatchRootId, is_ignored_path,
};

struct SimWatchState {
    roots: BTreeMap<WatchRootId, WatchOptions>,
    events: VecDeque<WatchEvent>,
    add_root_error: Option<RescanReason>,
    shutdown: bool,
    joined: bool,
}

impl SimWatchState {
    fn new() -> Self {
        Self {
            roots: BTreeMap::new(),
            events: VecDeque::new(),
            add_root_error: None,
            shutdown: false,
            joined: false,
        }
    }
}

struct SimWatchShared {
    state: Mutex<SimWatchState>,
    cv: Condvar,
}

impl SimWatchShared {
    fn new() -> Self {
        Self {
            state: Mutex::new(SimWatchState::new()),
            cv: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, SimWatchState> {
        self.state.lock().expect("sim watch")
    }
}

/// Deterministic [`FsWatcher`] driven by a paired [`SimWatcherControl`].
pub struct SimWatcher {
    shared: Arc<SimWatchShared>,
}

impl SimWatcher {
    /// Construct a paired watcher and control handle sharing state.
    pub fn new_pair() -> (Self, SimWatcherControl) {
        let shared = Arc::new(SimWatchShared::new());
        let control = SimWatcherControl {
            shared: Arc::clone(&shared),
        };
        (Self { shared }, control)
    }

    /// Return another control handle bound to this watcher.
    pub fn control(&self) -> SimWatcherControl {
        SimWatcherControl {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl FsWatcher for SimWatcher {
    fn add_root(&self, id: WatchRootId, _root: &Path, opts: &WatchOptions) -> Result<()> {
        let mut state = self.shared.lock();
        if let Some(reason) = state.add_root_error {
            return Err(rescan_error(reason));
        }
        state.roots.insert(id, opts.clone());
        Ok(())
    }

    fn remove_root(&self, id: WatchRootId) {
        let mut state = self.shared.lock();
        state.roots.remove(&id);
    }

    fn drain_events(&self) -> Vec<WatchEvent> {
        let mut state = self.shared.lock();
        state.events.drain(..).collect()
    }

    fn wait_events(&self, timeout: Duration) -> Vec<WatchEvent> {
        let mut state = self.shared.lock();
        if state.events.is_empty() && !state.shutdown {
            if let Some(deadline) = Instant::now().checked_add(timeout) {
                loop {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let (guard, timeout_res) = self
                        .shared
                        .cv
                        .wait_timeout(state, remaining)
                        .expect("sim watch");
                    state = guard;
                    if !state.events.is_empty() || state.shutdown || timeout_res.timed_out() {
                        break;
                    }
                }
            } else {
                while state.events.is_empty() && !state.shutdown {
                    state = self.shared.cv.wait(state).expect("sim watch");
                }
            }
        }
        state.events.drain(..).collect()
    }

    fn notify_shutdown(&self) {
        let mut state = self.shared.lock();
        state.shutdown = true;
        self.shared.cv.notify_all();
    }

    fn join(&self) {
        let mut state = self.shared.lock();
        state.shutdown = true;
        state.joined = true;
        self.shared.cv.notify_all();
    }
}

/// Test controller for injecting events and faults into a [`SimWatcher`].
#[derive(Clone)]
pub struct SimWatcherControl {
    shared: Arc<SimWatchShared>,
}

impl SimWatcherControl {
    /// Enqueue `event`, dropping ignored non-rescan events for registered roots.
    pub fn inject_event(&self, event: WatchEvent) {
        let mut state = self.shared.lock();
        if let Some((root, path)) = event_root_and_path(&event)
            && let Some(opts) = state.roots.get(&root)
            && is_ignored_path(path, &opts.ignore_prefixes)
        {
            return;
        }
        state.events.push_back(event);
        self.shared.cv.notify_all();
    }

    /// Enqueue `WatchEvent::Rescan { root, reason: RescanReason::Overflow }`.
    pub fn inject_overflow(&self, root: WatchRootId) {
        self.inject_rescan(root, RescanReason::Overflow);
    }

    /// Enqueue `WatchEvent::Rescan { root, reason }`.
    pub fn inject_rescan(&self, root: WatchRootId, reason: RescanReason) {
        let mut state = self.shared.lock();
        state.events.push_back(WatchEvent::Rescan { root, reason });
        self.shared.cv.notify_all();
    }

    /// Force subsequent `add_root` calls to fail with `reason`, or clear with `None`.
    pub fn set_add_root_error(&self, reason: Option<RescanReason>) {
        let mut state = self.shared.lock();
        state.add_root_error = reason;
    }

    /// Currently registered root IDs in ascending deterministic order.
    pub fn registered_roots(&self) -> Vec<WatchRootId> {
        let state = self.shared.lock();
        state.roots.keys().copied().collect()
    }

    /// Whether `notify_shutdown` (or `join`) has been called.
    pub fn is_shutdown(&self) -> bool {
        self.shared.lock().shutdown
    }

    /// Whether `join` has been called.
    pub fn is_joined(&self) -> bool {
        self.shared.lock().joined
    }
}

fn event_root_and_path(event: &WatchEvent) -> Option<(WatchRootId, &Path)> {
    match event {
        WatchEvent::Modify { root, path }
        | WatchEvent::Create { root, path }
        | WatchEvent::Remove { root, path }
        | WatchEvent::DirChanged { root, path } => Some((*root, path.as_path())),
        WatchEvent::Rescan { .. } => None,
    }
}

fn rescan_error(reason: RescanReason) -> Error {
    let (code, message) = match reason {
        RescanReason::Unsupported => ("watch.unsupported", "simulated unsupported watcher"),
        RescanReason::WatchLimitExceeded => {
            ("watch.limit_exceeded", "simulated watch limit exceeded")
        }
        RescanReason::Overflow => ("watch.overflow", "simulated watcher overflow"),
        RescanReason::RootChanged => ("watch.root_changed", "simulated watch root changed"),
        RescanReason::StartTimeout => ("watch.start_timeout", "simulated watcher start timeout"),
        RescanReason::Unmount => ("watch.io", "simulated root unmount"),
        RescanReason::Io => ("watch.io", "simulated watcher io error"),
    };
    Error::operational(code, message)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn test_opts(ignore_prefixes: Vec<PathBuf>) -> WatchOptions {
        WatchOptions {
            max_dirs: 64,
            ignore_prefixes,
        }
    }

    #[test]
    fn test_ignore_pruning_filters_ignored_paths_and_keeps_neighbors() {
        let (watcher, ctrl) = SimWatcher::new_pair();
        let root = WatchRootId(1);
        watcher
            .add_root(
                root,
                Path::new("/repo"),
                &test_opts(vec![PathBuf::from("generated")]),
            )
            .expect("add root");

        for ignored in [
            "target/debug/app",
            "node_modules/pkg/index.js",
            "pkg/__pycache__/mod.pyc",
            ".git/objects/aa/bb",
            "generated/out.rs",
        ] {
            ctrl.inject_event(WatchEvent::Modify {
                root,
                path: PathBuf::from(ignored),
            });
        }
        for kept in ["src/target_foo.rs", ".git/HEAD", "src/lib.rs"] {
            ctrl.inject_event(WatchEvent::Modify {
                root,
                path: PathBuf::from(kept),
            });
        }

        let events = watcher.drain_events();
        assert_eq!(
            events,
            vec![
                WatchEvent::Modify {
                    root,
                    path: PathBuf::from("src/target_foo.rs"),
                },
                WatchEvent::Modify {
                    root,
                    path: PathBuf::from(".git/HEAD"),
                },
                WatchEvent::Modify {
                    root,
                    path: PathBuf::from("src/lib.rs"),
                },
            ]
        );
    }

    #[test]
    fn test_overflow_emits_rescan_overflow() {
        let (watcher, ctrl) = SimWatcher::new_pair();
        let root = WatchRootId(7);
        ctrl.inject_overflow(root);
        assert_eq!(
            watcher.drain_events(),
            vec![WatchEvent::Rescan {
                root,
                reason: RescanReason::Overflow,
            }]
        );
        assert!(watcher.drain_events().is_empty());
    }

    #[test]
    fn test_root_add_remove_and_error_injection() {
        let (watcher, ctrl) = SimWatcher::new_pair();
        let opts = test_opts(Vec::new());
        let r1 = WatchRootId(1);
        let r2 = WatchRootId(2);
        let r3 = WatchRootId(3);

        watcher
            .add_root(r2, Path::new("/b"), &opts)
            .expect("add r2");
        watcher
            .add_root(r1, Path::new("/a"), &opts)
            .expect("add r1");
        assert_eq!(ctrl.registered_roots(), vec![r1, r2]);

        watcher.remove_root(r1);
        assert_eq!(ctrl.registered_roots(), vec![r2]);

        for (reason, expected_code) in [
            (RescanReason::WatchLimitExceeded, "watch.limit_exceeded"),
            (RescanReason::Unsupported, "watch.unsupported"),
            (RescanReason::StartTimeout, "watch.start_timeout"),
        ] {
            ctrl.set_add_root_error(Some(reason));
            let err = watcher
                .add_root(r3, Path::new("/c"), &opts)
                .expect_err("simulated error");
            assert_eq!(err.code, expected_code);
            assert_eq!(err.exit, xqua_os::EXIT_OPERATIONAL);
        }
        assert_eq!(ctrl.registered_roots(), vec![r2]);

        ctrl.set_add_root_error(None);
        watcher
            .add_root(r3, Path::new("/c"), &opts)
            .expect("add r3");
        assert_eq!(ctrl.registered_roots(), vec![r2, r3]);
    }

    #[test]
    fn test_shutdown_and_join_flags_and_wait_wakeup() {
        let (watcher, ctrl) = SimWatcher::new_pair();
        let ctrl_clone = watcher.control();
        assert!(!ctrl.is_shutdown());
        assert!(!ctrl.is_joined());

        let handle = std::thread::spawn(move || watcher.wait_events(Duration::from_secs(5)));
        std::thread::sleep(Duration::from_millis(20));
        ctrl_clone.inject_overflow(WatchRootId(9));
        let events = handle.join().expect("join waiter");
        assert_eq!(
            events,
            vec![WatchEvent::Rescan {
                root: WatchRootId(9),
                reason: RescanReason::Overflow,
            }]
        );

        let (watcher2, ctrl2) = SimWatcher::new_pair();
        let watcher2 = Arc::new(watcher2);
        let waiter2 = Arc::clone(&watcher2);
        let handle2 = std::thread::spawn(move || waiter2.wait_events(Duration::from_secs(5)));
        std::thread::sleep(Duration::from_millis(20));
        watcher2.notify_shutdown();
        assert!(ctrl2.is_shutdown());
        assert!(!ctrl2.is_joined());
        assert!(handle2.join().expect("join waiter2").is_empty());
        watcher2.join();
        assert!(ctrl2.is_joined());

        let (watcher3, ctrl3) = SimWatcher::new_pair();
        ctrl3.inject_rescan(WatchRootId(2), RescanReason::RootChanged);
        assert_eq!(
            watcher3.drain_events(),
            vec![WatchEvent::Rescan {
                root: WatchRootId(2),
                reason: RescanReason::RootChanged,
            }]
        );
        assert!(!ctrl3.is_shutdown());
        watcher3.join();
        assert!(ctrl3.is_shutdown());
        assert!(ctrl3.is_joined());
    }
}
