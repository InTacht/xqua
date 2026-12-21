//! Native OS filesystem watcher seam and shared event types.

use std::{
    collections::{BTreeSet, VecDeque},
    path::{Component, Path, PathBuf},
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

use crate::Result;

/// Default cap on watched subdirectories per root.
pub const DEFAULT_MAX_WATCH_DIRS: usize = 4_096;

/// Upper bound on buffered events before collapsing affected roots to `Overflow`.
const MAX_PENDING_EVENTS: usize = 16_384;

/// Opaque identifier for a registered watch root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WatchRootId(pub u64);

/// Options controlling how a root directory is watched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchOptions {
    /// Maximum number of directories registered for this root before degrading.
    pub max_dirs: usize,
    /// Relative path prefixes ignored during recursive walk and event delivery.
    pub ignore_prefixes: Vec<PathBuf>,
}

impl Default for WatchOptions {
    fn default() -> Self {
        Self {
            max_dirs: DEFAULT_MAX_WATCH_DIRS,
            ignore_prefixes: Vec::new(),
        }
    }
}

/// Reason a watched root must fall back to a full rescan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RescanReason {
    /// Event queue overflowed or the kernel reported dropped events.
    Overflow,
    /// Directory count or OS watch descriptor limit exceeded.
    WatchLimitExceeded,
    /// The root directory was deleted, replaced, or moved.
    RootChanged,
    /// The backing filesystem was unmounted.
    Unmount,
    /// Native file watching is unavailable on this platform.
    Unsupported,
    /// Watcher initialization did not complete within the startup timeout.
    StartTimeout,
    /// An OS I/O error occurred while watching.
    Io,
}

impl RescanReason {
    /// Stable dotted error code matching the Wave 6b error table.
    pub fn error_code(self) -> &'static str {
        match self {
            Self::Overflow => "watch.overflow",
            Self::WatchLimitExceeded => "watch.limit_exceeded",
            Self::RootChanged | Self::Unmount => "watch.root_changed",
            Self::Unsupported => "watch.unsupported",
            Self::StartTimeout => "watch.start_timeout",
            Self::Io => "watch.io",
        }
    }
}

/// Filesystem change notification relative to a registered watch root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchEvent {
    /// File contents or metadata changed.
    Modify { root: WatchRootId, path: PathBuf },
    /// File or entry was created or moved into place.
    Create { root: WatchRootId, path: PathBuf },
    /// File or entry was removed or moved out.
    Remove { root: WatchRootId, path: PathBuf },
    /// Directory subtree changed (create, remove, or rename of a directory).
    DirChanged { root: WatchRootId, path: PathBuf },
    /// Watch coverage is incomplete; callers must degrade and rescan.
    Rescan {
        root: WatchRootId,
        reason: RescanReason,
    },
}

impl WatchEvent {
    /// Return the root identifier associated with this event.
    pub fn root(&self) -> WatchRootId {
        match self {
            Self::Modify { root, .. }
            | Self::Create { root, .. }
            | Self::Remove { root, .. }
            | Self::DirChanged { root, .. }
            | Self::Rescan { root, .. } => *root,
        }
    }
}

/// Return true if `rel_path` should be pruned from recursive watches and events.
///
/// Prunes exact directory components `target`, `node_modules`, and `__pycache__`,
/// the compound component sequence `.git/objects`, and any caller-provided
/// component-wise `ignore_prefixes`. Files like `src/target_foo.rs` and
/// `.git/HEAD` remain watched.
pub fn is_ignored_path(rel_path: &Path, ignore_prefixes: &[PathBuf]) -> bool {
    let mut prev_is_git = false;
    let mut components = Vec::new();
    for comp in rel_path.components() {
        let Component::Normal(seg) = comp else {
            prev_is_git = false;
            continue;
        };
        if seg == "target" || seg == "node_modules" || seg == "__pycache__" {
            return true;
        }
        if prev_is_git && seg == "objects" {
            return true;
        }
        prev_is_git = seg == ".git";
        components.push(seg);
    }

    for prefix in ignore_prefixes {
        let pref_segs: Vec<_> = prefix
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s),
                _ => None,
            })
            .collect();
        if !pref_segs.is_empty()
            && components.len() >= pref_segs.len()
            && components[..pref_segs.len()] == pref_segs[..]
        {
            return true;
        }
    }
    false
}

/// Thread-safe bounded event queue with condvar wakeup and overflow collapse.
pub struct WatchEventQueue {
    state: Mutex<QueueState>,
    cv: Condvar,
    cap: usize,
}

struct QueueState {
    events: VecDeque<WatchEvent>,
    shutdown: bool,
}

impl Default for WatchEventQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchEventQueue {
    /// Create a queue using [`MAX_PENDING_EVENTS`] as its soft bound.
    pub fn new() -> Self {
        Self::with_cap(MAX_PENDING_EVENTS)
    }

    /// Create a queue with an explicit capacity before collapsing to `Overflow`.
    pub fn with_cap(cap: usize) -> Self {
        Self {
            state: Mutex::new(QueueState {
                events: VecDeque::new(),
                shutdown: false,
            }),
            cv: Condvar::new(),
            cap: cap.max(1),
        }
    }

    /// Push a single event, collapsing to `Rescan { Overflow }` when full.
    pub fn push(&self, event: WatchEvent) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        push_locked(&mut guard, self.cap, event);
        self.cv.notify_all();
    }

    /// Push a batch of events under a single lock acquisition.
    pub fn push_batch(&self, events: impl IntoIterator<Item = WatchEvent>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut any = false;
        for event in events {
            push_locked(&mut guard, self.cap, event);
            any = true;
        }
        if any {
            self.cv.notify_all();
        }
    }

    /// Drain all currently queued events without blocking.
    pub fn drain(&self) -> Vec<WatchEvent> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.events.drain(..).collect()
    }

    /// Wait up to `timeout` for at least one event or shutdown, then drain all.
    pub fn wait(&self, timeout: Duration) -> Vec<WatchEvent> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.events.is_empty() && !guard.shutdown && !timeout.is_zero() {
            let deadline = Instant::now() + timeout;
            loop {
                let now = Instant::now();
                if now >= deadline || !guard.events.is_empty() || guard.shutdown {
                    break;
                }
                let rem = deadline.saturating_duration_since(now);
                let (next, _) = self
                    .cv
                    .wait_timeout(guard, rem)
                    .unwrap_or_else(|e| e.into_inner());
                guard = next;
            }
        }
        guard.events.drain(..).collect()
    }

    /// Wake all threads waiting in [`Self::wait`].
    pub fn notify_shutdown(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.shutdown = true;
        self.cv.notify_all();
    }
}

fn push_locked(state: &mut QueueState, cap: usize, event: WatchEvent) {
    if state.events.len() >= cap {
        let mut roots = BTreeSet::new();
        for existing in state.events.drain(..) {
            roots.insert(existing.root());
        }
        roots.insert(event.root());
        for root in roots {
            state.events.push_back(WatchEvent::Rescan {
                root,
                reason: RescanReason::Overflow,
            });
        }
        return;
    }
    state.events.push_back(event);
}

/// Trait implemented by native OS watchers and deterministic simulation watchers.
pub trait FsWatcher: Send + Sync {
    /// Register a directory root for recursive change notifications.
    fn add_root(&self, id: WatchRootId, root: &Path, opts: &WatchOptions) -> Result<()>;
    /// Stop watching a previously registered root.
    fn remove_root(&self, id: WatchRootId);
    /// Drain all pending events without blocking.
    fn drain_events(&self) -> Vec<WatchEvent>;
    /// Wait up to `timeout` for events or shutdown, then drain all pending events.
    fn wait_events(&self, timeout: Duration) -> Vec<WatchEvent>;
    /// Signal background watcher threads to exit promptly.
    fn notify_shutdown(&self);
    /// Join all background watcher threads and release OS resources.
    fn join(&self);
}

/// Native OS filesystem watcher wrapping the host platform backend.
pub struct OsWatcher {
    inner: crate::sys::watch::OsWatchBackend,
}

impl OsWatcher {
    fn new() -> Self {
        Self {
            inner: crate::sys::watch::OsWatchBackend::new(),
        }
    }
}

impl FsWatcher for OsWatcher {
    fn add_root(&self, id: WatchRootId, root: &Path, opts: &WatchOptions) -> Result<()> {
        self.inner.add_root(id, root, opts)
    }

    fn remove_root(&self, id: WatchRootId) {
        self.inner.remove_root(id);
    }

    fn drain_events(&self) -> Vec<WatchEvent> {
        self.inner.drain_events()
    }

    fn wait_events(&self, timeout: Duration) -> Vec<WatchEvent> {
        self.inner.wait_events(timeout)
    }

    fn notify_shutdown(&self) {
        self.inner.notify_shutdown();
    }

    fn join(&self) {
        self.inner.join();
    }
}

impl Drop for OsWatcher {
    fn drop(&mut self) {
        self.notify_shutdown();
        self.join();
    }
}

/// Construct a new native OS filesystem watcher for the current platform.
pub fn new_os_watcher() -> OsWatcher {
    OsWatcher::new()
}

/// Return the static name of the active OS watch backend.
pub fn watch_backend_name() -> &'static str {
    crate::sys::watch::backend_name()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_ignored_path_rules() {
        let prefixes = vec![PathBuf::from("vendor/gen"), PathBuf::from(".cache")];
        assert!(is_ignored_path(Path::new("target"), &prefixes));
        assert!(is_ignored_path(Path::new("target/debug/app"), &prefixes));
        assert!(is_ignored_path(
            Path::new("crates/a/target/x.rs"),
            &prefixes
        ));
        assert!(is_ignored_path(
            Path::new("node_modules/pkg/index.js"),
            &prefixes
        ));
        assert!(is_ignored_path(
            Path::new("pkg/__pycache__/mod.pyc"),
            &prefixes
        ));
        assert!(is_ignored_path(Path::new(".git/objects"), &prefixes));
        assert!(is_ignored_path(Path::new(".git/objects/ab/cd"), &prefixes));
        assert!(is_ignored_path(Path::new("vendor/gen/out.rs"), &prefixes));
        assert!(is_ignored_path(Path::new(".cache/data"), &prefixes));

        assert!(!is_ignored_path(Path::new("src/target_foo.rs"), &prefixes));
        assert!(!is_ignored_path(Path::new("src/my_target.rs"), &prefixes));
        assert!(!is_ignored_path(Path::new(".git/HEAD"), &prefixes));
        assert!(!is_ignored_path(Path::new(".git/index"), &prefixes));
        assert!(!is_ignored_path(
            Path::new(".git/objects_custom/a"),
            &prefixes
        ));
        assert!(!is_ignored_path(Path::new("vendor/gen2/a"), &prefixes));
    }

    #[test]
    fn test_event_queue_overflow_collapses_to_rescan() {
        let q = WatchEventQueue::with_cap(2);
        let r1 = WatchRootId(1);
        let r2 = WatchRootId(2);
        q.push(WatchEvent::Modify {
            root: r1,
            path: PathBuf::from("a.rs"),
        });
        q.push(WatchEvent::Modify {
            root: r2,
            path: PathBuf::from("b.rs"),
        });
        q.push(WatchEvent::Create {
            root: r1,
            path: PathBuf::from("c.rs"),
        });
        let drained = q.drain();
        assert_eq!(
            drained,
            vec![
                WatchEvent::Rescan {
                    root: r1,
                    reason: RescanReason::Overflow,
                },
                WatchEvent::Rescan {
                    root: r2,
                    reason: RescanReason::Overflow,
                },
            ]
        );
    }
}
