//! Linux `inotify` filesystem watcher backend.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CString, OsStr},
    fs, io,
    os::unix::{ffi::OsStrExt, io::RawFd},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use crate::{
    Error, Result,
    watch::{
        RescanReason, WatchEvent, WatchEventQueue, WatchOptions, WatchRootId, is_ignored_path,
    },
};

const WATCH_MASK: u32 = libc::IN_MODIFY
    | libc::IN_ATTRIB
    | libc::IN_CLOSE_WRITE
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF
    | libc::IN_ONLYDIR;

const EVENT_BUF_BYTES: usize = 64 * 1024;

#[repr(C, align(8))]
struct AlignedBuf([u8; EVENT_BUF_BYTES]);

pub fn backend_name() -> &'static str {
    "inotify"
}

struct RootState {
    root: PathBuf,
    opts: WatchOptions,
    wds: BTreeSet<i32>,
}

#[derive(Default)]
struct WatchTable {
    roots: BTreeMap<WatchRootId, RootState>,
    wd_to_dirs: BTreeMap<i32, Vec<(WatchRootId, PathBuf)>>,
}

struct Shared {
    inotify_fd: RawFd,
    wake_r: RawFd,
    wake_w: RawFd,
    shutdown: AtomicBool,
    table: Mutex<WatchTable>,
    events: WatchEventQueue,
}

impl Drop for Shared {
    fn drop(&mut self) {
        // SAFETY: `Shared` is only dropped after `join()` completes and no
        // worker thread holds references to these descriptors.
        #[allow(unsafe_code)]
        unsafe {
            for fd in [self.inotify_fd, self.wake_r, self.wake_w] {
                if fd >= 0 {
                    let _ = libc::close(fd);
                }
            }
        }
    }
}

pub struct OsWatchBackend {
    shared: Arc<Shared>,
    init_error: Option<String>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl OsWatchBackend {
    pub fn new() -> Self {
        match init_fds() {
            Ok((inotify_fd, wake_r, wake_w)) => Self {
                shared: Arc::new(Shared {
                    inotify_fd,
                    wake_r,
                    wake_w,
                    shutdown: AtomicBool::new(false),
                    table: Mutex::new(WatchTable::default()),
                    events: WatchEventQueue::new(),
                }),
                init_error: None,
                thread: Mutex::new(None),
            },
            Err(err) => Self {
                shared: Arc::new(Shared {
                    inotify_fd: -1,
                    wake_r: -1,
                    wake_w: -1,
                    shutdown: AtomicBool::new(true),
                    table: Mutex::new(WatchTable::default()),
                    events: WatchEventQueue::new(),
                }),
                init_error: Some(err.to_string()),
                thread: Mutex::new(None),
            },
        }
    }

    fn ensure_thread(&self) -> Result<()> {
        let mut slot = self.thread.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() || self.shared.shutdown.load(Ordering::Acquire) {
            return Ok(());
        }
        let shared = Arc::clone(&self.shared);
        let handle = thread::Builder::new()
            .name("xqua-watch-linux".to_string())
            .spawn(move || poll_loop(shared))
            .map_err(|e| Error::from_io("watch.io", e))?;
        *slot = Some(handle);
        Ok(())
    }

    pub fn add_root(&self, id: WatchRootId, root: &Path, opts: &WatchOptions) -> Result<()> {
        if let Some(ref msg) = self.init_error {
            self.shared.events.push(WatchEvent::Rescan {
                root: id,
                reason: RescanReason::Io,
            });
            return Err(Error::operational("watch.io", msg.clone()));
        }
        self.ensure_thread()?;
        let root_abs = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let mut emitted = Vec::new();
        let result = {
            let mut table = self.shared.table.lock().unwrap_or_else(|e| e.into_inner());
            remove_root_locked(self.shared.inotify_fd, &mut table, id);
            table.roots.insert(
                id,
                RootState {
                    root: root_abs.clone(),
                    opts: opts.clone(),
                    wds: BTreeSet::new(),
                },
            );
            match add_dir_recursive(
                self.shared.inotify_fd,
                &mut table,
                id,
                &root_abs,
                Path::new(""),
                opts,
            ) {
                Ok(()) => Ok(()),
                Err(WalkAbort::LimitExceeded) => {
                    remove_root_locked(self.shared.inotify_fd, &mut table, id);
                    emitted.push(WatchEvent::Rescan {
                        root: id,
                        reason: RescanReason::WatchLimitExceeded,
                    });
                    Err(Error::operational(
                        RescanReason::WatchLimitExceeded.error_code(),
                        format!("watch directory limit exceeded for {}", root.display()),
                    ))
                }
                Err(WalkAbort::Io(err)) => {
                    remove_root_locked(self.shared.inotify_fd, &mut table, id);
                    emitted.push(WatchEvent::Rescan {
                        root: id,
                        reason: RescanReason::Io,
                    });
                    Err(Error::from_io(RescanReason::Io.error_code(), err))
                }
            }
        };
        if !emitted.is_empty() {
            self.shared.events.push_batch(emitted);
        }
        result
    }

    pub fn remove_root(&self, id: WatchRootId) {
        if self.shared.inotify_fd < 0 {
            return;
        }
        let mut table = self.shared.table.lock().unwrap_or_else(|e| e.into_inner());
        remove_root_locked(self.shared.inotify_fd, &mut table, id);
    }

    pub fn drain_events(&self) -> Vec<WatchEvent> {
        self.shared.events.drain()
    }

    pub fn wait_events(&self, timeout: Duration) -> Vec<WatchEvent> {
        self.shared.events.wait(timeout)
    }

    pub fn notify_shutdown(&self) {
        self.shared.shutdown.store(true, Ordering::Release);
        if self.shared.wake_w >= 0 {
            let byte = [1u8; 1];
            // SAFETY: `wake_w` is a valid non-blocking pipe write fd owned by
            // `self.shared` until after `join()` and `Shared::drop`.
            #[allow(unsafe_code)]
            unsafe {
                let _ = libc::write(self.shared.wake_w, byte.as_ptr().cast(), 1);
            }
        }
        self.shared.events.notify_shutdown();
    }

    pub fn join(&self) {
        let handle = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(h) = handle {
            let _ = h.join();
        }
        if self.shared.inotify_fd >= 0 {
            let mut table = self.shared.table.lock().unwrap_or_else(|e| e.into_inner());
            let all_wds: Vec<i32> = table.wd_to_dirs.keys().copied().collect();
            for wd in all_wds {
                rm_watch(self.shared.inotify_fd, wd);
            }
            table.wd_to_dirs.clear();
            table.roots.clear();
        }
    }
}

fn init_fds() -> io::Result<(RawFd, RawFd, RawFd)> {
    // SAFETY: `inotify_init1` and `pipe2` initialize kernel descriptors with
    // `CLOEXEC | NONBLOCK`; on any partial error created fds are closed.
    #[allow(unsafe_code)]
    unsafe {
        let inotify_fd = libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK);
        if inotify_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut fds = [0 as libc::c_int; 2];
        if libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) != 0 {
            let err = io::Error::last_os_error();
            let _ = libc::close(inotify_fd);
            return Err(err);
        }
        Ok((inotify_fd, fds[0], fds[1]))
    }
}

enum WalkAbort {
    LimitExceeded,
    Io(io::Error),
}

fn add_dir_recursive(
    inotify_fd: RawFd,
    table: &mut WatchTable,
    root_id: WatchRootId,
    root_abs: &Path,
    start_rel: &Path,
    opts: &WatchOptions,
) -> std::result::Result<(), WalkAbort> {
    let mut stack = vec![start_rel.to_path_buf()];
    while let Some(rel) = stack.pop() {
        if !rel.as_os_str().is_empty() && is_ignored_path(&rel, &opts.ignore_prefixes) {
            continue;
        }
        let current_count = table.roots.get(&root_id).map(|r| r.wds.len()).unwrap_or(0);
        if current_count >= opts.max_dirs {
            return Err(WalkAbort::LimitExceeded);
        }
        let abs = if rel.as_os_str().is_empty() {
            root_abs.to_path_buf()
        } else {
            root_abs.join(&rel)
        };
        let c_abs = match CString::new(abs.as_os_str().as_bytes()) {
            Ok(c) => c,
            Err(_) => continue,
        };
        // SAFETY: `inotify_fd` is valid and `c_abs` is a NUL-terminated path.
        #[allow(unsafe_code)]
        let wd = unsafe { libc::inotify_add_watch(inotify_fd, c_abs.as_ptr(), WATCH_MASK) };
        if wd < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENOSPC) => return Err(WalkAbort::LimitExceeded),
                Some(libc::ENOENT | libc::ENOTDIR | libc::EACCES | libc::EPERM)
                    if !rel.as_os_str().is_empty() =>
                {
                    continue;
                }
                _ => return Err(WalkAbort::Io(err)),
            }
        }
        if let Some(rs) = table.roots.get_mut(&root_id) {
            rs.wds.insert(wd);
        }
        let entries = table.wd_to_dirs.entry(wd).or_default();
        if !entries
            .iter()
            .any(|(existing_root, existing_rel)| *existing_root == root_id && *existing_rel == rel)
        {
            entries.push((root_id, rel.clone()));
        }

        let read_dir = match fs::read_dir(&abs) {
            Ok(rd) => rd,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) && !rel.as_os_str().is_empty() =>
            {
                continue;
            }
            Err(err) => return Err(WalkAbort::Io(err)),
        };
        for entry in read_dir {
            let Ok(entry) = entry else {
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                stack.push(rel.join(entry.file_name()));
            }
        }
    }
    Ok(())
}

fn remove_root_locked(inotify_fd: RawFd, table: &mut WatchTable, id: WatchRootId) {
    let Some(state) = table.roots.remove(&id) else {
        return;
    };
    for wd in state.wds {
        if let Some(entries) = table.wd_to_dirs.get_mut(&wd) {
            entries.retain(|(root, _)| *root != id);
            if entries.is_empty() {
                table.wd_to_dirs.remove(&wd);
                rm_watch(inotify_fd, wd);
            }
        }
    }
}

fn rm_watch(inotify_fd: RawFd, wd: i32) {
    // SAFETY: `inotify_fd` is valid; kernel ignores already-removed wds (`EINVAL`).
    #[allow(unsafe_code)]
    unsafe {
        let _ = libc::inotify_rm_watch(inotify_fd, wd);
    }
}

fn poll_loop(shared: Arc<Shared>) {
    let mut buf = AlignedBuf([0u8; EVENT_BUF_BYTES]);
    while !shared.shutdown.load(Ordering::Acquire) {
        let mut pfds = [
            libc::pollfd {
                fd: shared.inotify_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: shared.wake_r,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `pfds` references valid fds owned by `shared` for the duration
        // of this thread.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            let roots: Vec<WatchRootId> = {
                let table = shared.table.lock().unwrap_or_else(|e| e.into_inner());
                table.roots.keys().copied().collect()
            };
            shared
                .events
                .push_batch(roots.into_iter().map(|root| WatchEvent::Rescan {
                    root,
                    reason: RescanReason::Io,
                }));
            break;
        }
        if (pfds[1].revents & libc::POLLIN) != 0 {
            drain_wake_pipe(shared.wake_r);
        }
        if shared.shutdown.load(Ordering::Acquire) {
            break;
        }
        if (pfds[0].revents & libc::POLLIN) != 0 {
            read_and_dispatch(&shared, &mut buf);
        }
    }
}

fn drain_wake_pipe(wake_r: RawFd) {
    let mut scratch = [0u8; 64];
    loop {
        // SAFETY: `wake_r` is a valid non-blocking pipe read fd.
        #[allow(unsafe_code)]
        let n = unsafe { libc::read(wake_r, scratch.as_mut_ptr().cast(), scratch.len()) };
        if n <= 0 {
            break;
        }
    }
}

fn read_and_dispatch(shared: &Shared, buf: &mut AlignedBuf) {
    let header_size = std::mem::size_of::<libc::inotify_event>();
    loop {
        // SAFETY: `inotify_fd` is valid and non-blocking; `buf.0` is writable
        // for `buf.0.len()` bytes.
        #[allow(unsafe_code)]
        let n = unsafe { libc::read(shared.inotify_fd, buf.0.as_mut_ptr().cast(), buf.0.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                break;
            }
            let roots: Vec<WatchRootId> = {
                let table = shared.table.lock().unwrap_or_else(|e| e.into_inner());
                table.roots.keys().copied().collect()
            };
            shared
                .events
                .push_batch(roots.into_iter().map(|root| WatchEvent::Rescan {
                    root,
                    reason: RescanReason::Io,
                }));
            break;
        }
        if n == 0 {
            break;
        }
        let filled = n as usize;
        let mut offset = 0usize;
        let mut emitted = Vec::new();
        {
            let mut table = shared.table.lock().unwrap_or_else(|e| e.into_inner());
            while offset + header_size <= filled {
                // SAFETY: `offset + header_size <= filled <= buf.0.len()`;
                // `read_unaligned` handles arbitrary kernel record packing.
                #[allow(unsafe_code)]
                let ev: libc::inotify_event =
                    unsafe { std::ptr::read_unaligned(buf.0.as_ptr().add(offset).cast()) };
                let name_start = offset + header_size;
                let name_len = ev.len as usize;
                let Some(record_end) = name_start.checked_add(name_len) else {
                    break;
                };
                if record_end > filled {
                    break;
                }
                let raw_name = &buf.0[name_start..record_end];
                let name_end = raw_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(raw_name.len());
                let name = OsStr::from_bytes(&raw_name[..name_end]);
                handle_inotify_event(shared.inotify_fd, &mut table, &ev, name, &mut emitted);
                offset = record_end;
            }
        }
        if !emitted.is_empty() {
            shared.events.push_batch(emitted);
        }
    }
}

fn handle_inotify_event(
    inotify_fd: RawFd,
    table: &mut WatchTable,
    ev: &libc::inotify_event,
    name: &OsStr,
    emitted: &mut Vec<WatchEvent>,
) {
    let mask = ev.mask;
    if (mask & libc::IN_Q_OVERFLOW) != 0 {
        for &root in table.roots.keys() {
            emitted.push(WatchEvent::Rescan {
                root,
                reason: RescanReason::Overflow,
            });
        }
        return;
    }

    if (mask & libc::IN_IGNORED) != 0 {
        if let Some(entries) = table.wd_to_dirs.remove(&ev.wd) {
            for (root, _) in entries {
                if let Some(rs) = table.roots.get_mut(&root) {
                    rs.wds.remove(&ev.wd);
                }
            }
        }
        return;
    }

    let targets = match table.wd_to_dirs.get(&ev.wd) {
        Some(list) => list.clone(),
        None => return,
    };

    for (root, rel_dir) in targets {
        let Some(rs) = table.roots.get(&root) else {
            continue;
        };
        let root_abs = rs.root.clone();
        let opts = rs.opts.clone();

        if (mask & libc::IN_UNMOUNT) != 0 {
            emitted.push(WatchEvent::Rescan {
                root,
                reason: RescanReason::Unmount,
            });
            continue;
        }

        if rel_dir.as_os_str().is_empty()
            && (mask & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF)) != 0
        {
            emitted.push(WatchEvent::Rescan {
                root,
                reason: RescanReason::RootChanged,
            });
            continue;
        }

        let rel_path = if name.is_empty() {
            rel_dir.clone()
        } else {
            rel_dir.join(name)
        };
        if !rel_path.as_os_str().is_empty() && is_ignored_path(&rel_path, &opts.ignore_prefixes) {
            continue;
        }

        let is_dir = (mask & libc::IN_ISDIR) != 0;
        if is_dir && (mask & (libc::IN_CREATE | libc::IN_MOVED_TO)) != 0 {
            match add_dir_recursive(inotify_fd, table, root, &root_abs, &rel_path, &opts) {
                Ok(()) => {}
                Err(WalkAbort::LimitExceeded) => {
                    emitted.push(WatchEvent::Rescan {
                        root,
                        reason: RescanReason::WatchLimitExceeded,
                    });
                }
                Err(WalkAbort::Io(_)) => {
                    emitted.push(WatchEvent::Rescan {
                        root,
                        reason: RescanReason::Io,
                    });
                }
            }
            emitted.push(WatchEvent::DirChanged {
                root,
                path: rel_path,
            });
        } else if is_dir && (mask & (libc::IN_DELETE | libc::IN_MOVED_FROM)) != 0 {
            emitted.push(WatchEvent::DirChanged {
                root,
                path: rel_path,
            });
        } else if (mask & (libc::IN_CREATE | libc::IN_MOVED_TO)) != 0 {
            emitted.push(WatchEvent::Create {
                root,
                path: rel_path,
            });
        } else if (mask & (libc::IN_DELETE | libc::IN_MOVED_FROM)) != 0 {
            emitted.push(WatchEvent::Remove {
                root,
                path: rel_path,
            });
        } else if (mask & (libc::IN_MODIFY | libc::IN_ATTRIB | libc::IN_CLOSE_WRITE)) != 0 {
            emitted.push(WatchEvent::Modify {
                root,
                path: rel_path,
            });
        } else if (mask & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF)) != 0 {
            emitted.push(WatchEvent::DirChanged {
                root,
                path: rel_dir,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait_for(
        watcher: &OsWatchBackend,
        timeout: Duration,
        pred: impl Fn(&WatchEvent) -> bool,
    ) -> Option<WatchEvent> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let now = std::time::Instant::now();
            if now >= deadline {
                return None;
            }
            let events = watcher.wait_events(deadline.saturating_duration_since(now));
            if let Some(ev) = events.into_iter().find(&pred) {
                return Some(ev);
            }
        }
    }

    #[test]
    fn test_linux_inotify_moved_to_dir_rename_and_clean_join() {
        let base = xqua_test_support::scratch("inotify-moved-to");
        let root = base.join("repo");
        let outside = base.join("outside_dir");
        fs::create_dir_all(&root).expect("mkdir repo");
        fs::create_dir_all(&outside).expect("mkdir outside");
        fs::write(outside.join("init.rs"), b"v1").expect("write init");

        let watcher = OsWatchBackend::new();
        let id = WatchRootId(1);
        watcher
            .add_root(id, &root, &WatchOptions::default())
            .expect("add_root");

        let moved = root.join("moved_in");
        fs::rename(&outside, &moved).expect("rename dir in");

        let dir_ev = wait_for(
            &watcher,
            Duration::from_secs(3),
            |ev| matches!(ev, WatchEvent::DirChanged { root: r, path } if *r == id && path == Path::new("moved_in")),
        );
        assert!(dir_ev.is_some(), "expected DirChanged for moved_in");

        fs::write(moved.join("added.rs"), b"v2").expect("write added");
        let file_ev = wait_for(&watcher, Duration::from_secs(3), |ev| {
            matches!(
                ev,
                WatchEvent::Create { root: r, path } | WatchEvent::Modify { root: r, path }
                    if *r == id && path == Path::new("moved_in/added.rs")
            )
        });
        assert!(file_ev.is_some(), "expected event for moved_in/added.rs");

        watcher.notify_shutdown();
        watcher.join();
        assert!(watcher.shared.table.lock().unwrap().wd_to_dirs.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_linux_inotify_ignore_pruning() {
        let base = xqua_test_support::scratch("inotify-ignore");
        let root = base.join("repo");
        fs::create_dir_all(root.join("target/debug")).expect("mkdir target");
        fs::create_dir_all(root.join(".git/objects/ab")).expect("mkdir git objects");
        fs::create_dir_all(root.join("src")).expect("mkdir src");

        let watcher = OsWatchBackend::new();
        let id = WatchRootId(2);
        watcher
            .add_root(id, &root, &WatchOptions::default())
            .expect("add_root");

        fs::write(root.join("target/debug/noise"), b"x").expect("write noise");
        fs::write(root.join(".git/objects/ab/cd"), b"x").expect("write obj");
        fs::write(root.join("src/target_foo.rs"), b"ok").expect("write kept");

        let kept = wait_for(&watcher, Duration::from_secs(3), |ev| {
            matches!(
                ev,
                WatchEvent::Create { root: r, path } | WatchEvent::Modify { root: r, path }
                    if *r == id && path == Path::new("src/target_foo.rs")
            )
        });
        assert!(kept.is_some(), "expected event for src/target_foo.rs");

        let remaining = watcher.drain_events();
        assert!(
            remaining.iter().all(|ev| match ev {
                WatchEvent::Modify { path, .. }
                | WatchEvent::Create { path, .. }
                | WatchEvent::Remove { path, .. }
                | WatchEvent::DirChanged { path, .. } => {
                    !is_ignored_path(path, &[])
                }
                WatchEvent::Rescan { .. } => true,
            }),
            "ignored path leaked: {remaining:?}"
        );

        watcher.notify_shutdown();
        watcher.join();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_linux_inotify_watch_limit_emits_rescan_and_cleans_wds() {
        let base = xqua_test_support::scratch("inotify-limit");
        let root = base.join("repo");
        fs::create_dir_all(root.join("d1")).expect("d1");
        fs::create_dir_all(root.join("d2")).expect("d2");
        fs::create_dir_all(root.join("d3")).expect("d3");

        let watcher = OsWatchBackend::new();
        let id = WatchRootId(3);
        let opts = WatchOptions {
            max_dirs: 2,
            ignore_prefixes: Vec::new(),
        };
        let err = watcher
            .add_root(id, &root, &opts)
            .expect_err("must hit max_dirs");
        assert_eq!(err.code, "watch.limit_exceeded");
        let events = watcher.drain_events();
        assert!(events.contains(&WatchEvent::Rescan {
            root: id,
            reason: RescanReason::WatchLimitExceeded,
        }));
        assert!(watcher.shared.table.lock().unwrap().wd_to_dirs.is_empty());

        watcher.notify_shutdown();
        watcher.join();
        let _ = fs::remove_dir_all(&base);
    }
}
