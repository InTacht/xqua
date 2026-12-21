//! macOS `FSEvents` filesystem watcher backend (direct framework linking, no `build.rs`).

use std::{
    collections::BTreeMap,
    ffi::{CStr, OsStr, c_char, c_void},
    fs,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr::NonNull,
    sync::{Arc, Condvar, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};

use crate::{
    Error, Result,
    watch::{
        RescanReason, WatchEvent, WatchEventQueue, WatchOptions, WatchRootId, is_ignored_path,
    },
};

type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFStringRef = *const c_void;
type CFArrayRef = *const c_void;
type CFRunLoopRef = *mut c_void;
type CFRunLoopMode = CFStringRef;
type CFTimeInterval = f64;
type CFIndex = isize;
type CFRunLoopRunResult = i32;
type CFStringEncoding = u32;

type FSEventStreamRef = *mut c_void;
type ConstFSEventStreamRef = *const c_void;
type FSEventStreamEventId = u64;
type FSEventStreamCreateFlags = u32;
type FSEventStreamEventFlags = u32;

const K_CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;
const K_FS_EVENT_STREAM_EVENT_ID_SINCE_NOW: FSEventStreamEventId = u64::MAX;

const K_FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER: FSEventStreamCreateFlags = 0x0000_0002;
const K_FS_EVENT_STREAM_CREATE_FLAG_WATCH_ROOT: FSEventStreamCreateFlags = 0x0000_0004;
const K_FS_EVENT_STREAM_CREATE_FLAG_FILE_EVENTS: FSEventStreamCreateFlags = 0x0000_0010;

const K_FS_EVENT_STREAM_EVENT_FLAG_MUST_SCAN_SUB_DIRS: FSEventStreamEventFlags = 0x0000_0001;
const K_FS_EVENT_STREAM_EVENT_FLAG_USER_DROPPED: FSEventStreamEventFlags = 0x0000_0002;
const K_FS_EVENT_STREAM_EVENT_FLAG_KERNEL_DROPPED: FSEventStreamEventFlags = 0x0000_0004;
const K_FS_EVENT_STREAM_EVENT_FLAG_ROOT_CHANGED: FSEventStreamEventFlags = 0x0000_0020;
const K_FS_EVENT_STREAM_EVENT_FLAG_UNMOUNT: FSEventStreamEventFlags = 0x0000_0080;
const K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_CREATED: FSEventStreamEventFlags = 0x0000_0100;
const K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_REMOVED: FSEventStreamEventFlags = 0x0000_0200;
const K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_INODE_META_MOD: FSEventStreamEventFlags = 0x0000_0400;
const K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_RENAMED: FSEventStreamEventFlags = 0x0000_0800;
const K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_MODIFIED: FSEventStreamEventFlags = 0x0000_1000;
const K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_IS_DIR: FSEventStreamEventFlags = 0x0002_0000;

const STREAM_LATENCY_SECS: CFTimeInterval = 0.05;
const RUN_LOOP_SLICE_SECS: CFTimeInterval = 0.25;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);

#[repr(C)]
struct CFArrayCallBacks {
    _opaque: [u8; 0],
}

#[repr(C)]
struct FSEventStreamContext {
    version: CFIndex,
    info: *mut c_void,
    retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    release: Option<unsafe extern "C" fn(*const c_void)>,
    copy_description: Option<unsafe extern "C" fn(*const c_void) -> CFStringRef>,
}

type FSEventStreamCallback = unsafe extern "C" fn(
    stream_ref: ConstFSEventStreamRef,
    client_call_back_info: *mut c_void,
    num_events: usize,
    event_paths: *mut c_void,
    event_flags: *const FSEventStreamEventFlags,
    event_ids: *const FSEventStreamEventId,
);

#[link(name = "CoreFoundation", kind = "framework")]
#[allow(unsafe_code)]
unsafe extern "C" {
    static kCFRunLoopDefaultMode: CFStringRef;
    static kCFTypeArrayCallBacks: CFArrayCallBacks;
    fn CFRetain(cf: CFTypeRef) -> CFTypeRef;
    fn CFRelease(cf: CFTypeRef);
    fn CFStringCreateWithBytes(
        alloc: CFAllocatorRef,
        bytes: *const u8,
        num_bytes: CFIndex,
        encoding: CFStringEncoding,
        is_external_representation: u8,
    ) -> CFStringRef;
    fn CFArrayCreate(
        alloc: CFAllocatorRef,
        values: *const *const c_void,
        num_values: CFIndex,
        call_backs: *const CFArrayCallBacks,
    ) -> CFArrayRef;
    fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    fn CFRunLoopRunInMode(
        mode: CFRunLoopMode,
        seconds: CFTimeInterval,
        return_after_source_handled: u8,
    ) -> CFRunLoopRunResult;
    fn CFRunLoopStop(rl: CFRunLoopRef);
}

#[link(name = "CoreServices", kind = "framework")]
#[allow(unsafe_code)]
unsafe extern "C" {
    fn FSEventStreamCreate(
        allocator: CFAllocatorRef,
        callback: FSEventStreamCallback,
        context: *const FSEventStreamContext,
        paths_to_watch: CFArrayRef,
        since_when: FSEventStreamEventId,
        latency: CFTimeInterval,
        flags: FSEventStreamCreateFlags,
    ) -> FSEventStreamRef;
    fn FSEventStreamScheduleWithRunLoop(
        stream_ref: FSEventStreamRef,
        run_loop: CFRunLoopRef,
        run_loop_mode: CFStringRef,
    );
    fn FSEventStreamStart(stream_ref: FSEventStreamRef) -> u8;
    fn FSEventStreamStop(stream_ref: FSEventStreamRef);
    fn FSEventStreamInvalidate(stream_ref: FSEventStreamRef);
    fn FSEventStreamRelease(stream_ref: FSEventStreamRef);
}

pub fn backend_name() -> &'static str {
    "fsevents"
}

struct SendRunLoop(NonNull<c_void>);

// SAFETY: The `CFRunLoopRef` is retained via `CFRetain` before storage and is
// only passed to `CFRunLoopStop` (thread-safe per CoreFoundation docs) and
// `CFRelease` while holding the `RunLoopState` mutex.
#[allow(unsafe_code)]
unsafe impl Send for SendRunLoop {}

struct RunLoopState {
    stopped: bool,
    run_loop: Option<SendRunLoop>,
}

struct StartupLatch {
    status: Mutex<Option<std::result::Result<(), String>>>,
    cv: Condvar,
}

impl StartupLatch {
    fn new() -> Self {
        Self {
            status: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn complete(&self, res: std::result::Result<(), String>) {
        let mut guard = self.status.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(res);
        self.cv.notify_all();
    }

    fn wait_timeout(&self, timeout: Duration) -> Option<std::result::Result<(), String>> {
        let guard = self.status.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return guard.clone();
        }
        let (next, _) = self
            .cv
            .wait_timeout_while(guard, timeout, |st| st.is_none())
            .unwrap_or_else(|e| e.into_inner());
        next.clone()
    }
}

struct MacStreamContext {
    root_id: WatchRootId,
    root_canon: PathBuf,
    root_raw: PathBuf,
    ignore_prefixes: Vec<PathBuf>,
    events: Arc<WatchEventQueue>,
}

struct MacRootWatcher {
    state: Arc<Mutex<RunLoopState>>,
    thread: Option<JoinHandle<()>>,
}

impl MacRootWatcher {
    fn stop(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.stopped = true;
        if let Some(ref rl) = guard.run_loop {
            // SAFETY: `rl` was retained via `CFRetain` before insertion and is
            // not released until the watch thread clears `run_loop` under this
            // same mutex.
            #[allow(unsafe_code)]
            unsafe {
                CFRunLoopStop(rl.0.as_ptr());
            }
        }
    }

    fn join(&mut self) {
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

pub struct OsWatchBackend {
    events: Arc<WatchEventQueue>,
    roots: Mutex<BTreeMap<WatchRootId, MacRootWatcher>>,
}

impl OsWatchBackend {
    pub fn new() -> Self {
        Self {
            events: Arc::new(WatchEventQueue::new()),
            roots: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn add_root(&self, id: WatchRootId, root: &Path, opts: &WatchOptions) -> Result<()> {
        let old = {
            let mut roots = self.roots.lock().unwrap_or_else(|e| e.into_inner());
            roots.remove(&id)
        };
        if let Some(mut prev) = old {
            prev.stop();
            prev.join();
        }

        let root_raw = root.to_path_buf();
        let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let state = Arc::new(Mutex::new(RunLoopState {
            stopped: false,
            run_loop: None,
        }));
        let latch = Arc::new(StartupLatch::new());
        let ctx = Box::new(MacStreamContext {
            root_id: id,
            root_canon: root_canon.clone(),
            root_raw,
            ignore_prefixes: opts.ignore_prefixes.clone(),
            events: Arc::clone(&self.events),
        });

        let state_bg = Arc::clone(&state);
        let latch_bg = Arc::clone(&latch);
        let handle = thread::Builder::new()
            .name(format!("xqua-watch-mac-{}", id.0))
            .spawn(move || run_fsevents_thread(ctx, root_canon, state_bg, latch_bg))
            .map_err(|e| Error::from_io(RescanReason::Io.error_code(), e))?;

        let mut watcher = MacRootWatcher {
            state,
            thread: Some(handle),
        };

        match latch.wait_timeout(STARTUP_TIMEOUT) {
            Some(Ok(())) => {
                let mut roots = self.roots.lock().unwrap_or_else(|e| e.into_inner());
                roots.insert(id, watcher);
                Ok(())
            }
            Some(Err(msg)) => {
                watcher.stop();
                watcher.join();
                self.events.push(WatchEvent::Rescan {
                    root: id,
                    reason: RescanReason::Io,
                });
                Err(Error::operational(RescanReason::Io.error_code(), msg))
            }
            None => {
                watcher.stop();
                watcher.join();
                self.events.push(WatchEvent::Rescan {
                    root: id,
                    reason: RescanReason::StartTimeout,
                });
                Err(Error::operational(
                    RescanReason::StartTimeout.error_code(),
                    format!("fsevents watcher start timed out for {}", root.display()),
                ))
            }
        }
    }

    pub fn remove_root(&self, id: WatchRootId) {
        let removed = {
            let mut roots = self.roots.lock().unwrap_or_else(|e| e.into_inner());
            roots.remove(&id)
        };
        if let Some(mut w) = removed {
            w.stop();
            w.join();
        }
    }

    pub fn drain_events(&self) -> Vec<WatchEvent> {
        self.events.drain()
    }

    pub fn wait_events(&self, timeout: Duration) -> Vec<WatchEvent> {
        self.events.wait(timeout)
    }

    pub fn notify_shutdown(&self) {
        let roots = self.roots.lock().unwrap_or_else(|e| e.into_inner());
        for w in roots.values() {
            w.stop();
        }
        self.events.notify_shutdown();
    }

    pub fn join(&self) {
        let drained: Vec<MacRootWatcher> = {
            let mut roots = self.roots.lock().unwrap_or_else(|e| e.into_inner());
            roots.values().for_each(MacRootWatcher::stop);
            std::mem::take(&mut *roots).into_values().collect()
        };
        for mut w in drained {
            w.join();
        }
    }
}

fn run_fsevents_thread(
    ctx: Box<MacStreamContext>,
    root_canon: PathBuf,
    state: Arc<Mutex<RunLoopState>>,
    latch: Arc<StartupLatch>,
) {
    let ctx_ptr = Box::into_raw(ctx);
    let path_bytes = root_canon.as_os_str().as_bytes();
    let Ok(path_len) = CFIndex::try_from(path_bytes.len()) else {
        latch.complete(Err("watch root path too long".to_string()));
        // SAFETY: No stream was created, so `ctx_ptr` is uniquely owned here.
        #[allow(unsafe_code)]
        unsafe {
            drop(Box::from_raw(ctx_ptr));
        }
        return;
    };

    // SAFETY: CoreFoundation and FSEvents APIs are invoked with valid UTF-8
    // bytes, properly retained `CFRunLoopRef`, and `ctx_ptr` stays alive until
    // after `FSEventStreamStop`, `FSEventStreamInvalidate`, and
    // `FSEventStreamRelease` complete on this thread.
    #[allow(unsafe_code)]
    unsafe {
        let cf_path = CFStringCreateWithBytes(
            std::ptr::null(),
            path_bytes.as_ptr(),
            path_len,
            K_CF_STRING_ENCODING_UTF8,
            0,
        );
        if cf_path.is_null() {
            latch.complete(Err("CFStringCreateWithBytes failed".to_string()));
            drop(Box::from_raw(ctx_ptr));
            return;
        }
        let values = [cf_path];
        let cf_paths = CFArrayCreate(
            std::ptr::null(),
            values.as_ptr(),
            1,
            &raw const kCFTypeArrayCallBacks,
        );
        if cf_paths.is_null() {
            CFRelease(cf_path);
            latch.complete(Err("CFArrayCreate failed".to_string()));
            drop(Box::from_raw(ctx_ptr));
            return;
        }

        let stream_ctx = FSEventStreamContext {
            version: 0,
            info: ctx_ptr.cast(),
            retain: None,
            release: None,
            copy_description: None,
        };
        let flags = K_FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER
            | K_FS_EVENT_STREAM_CREATE_FLAG_WATCH_ROOT
            | K_FS_EVENT_STREAM_CREATE_FLAG_FILE_EVENTS;
        let stream = FSEventStreamCreate(
            std::ptr::null(),
            fsevents_callback,
            &stream_ctx,
            cf_paths,
            K_FS_EVENT_STREAM_EVENT_ID_SINCE_NOW,
            STREAM_LATENCY_SECS,
            flags,
        );
        CFRelease(cf_paths);
        CFRelease(cf_path);

        if stream.is_null() {
            latch.complete(Err("FSEventStreamCreate failed".to_string()));
            drop(Box::from_raw(ctx_ptr));
            return;
        }

        let rl = CFRunLoopGetCurrent();
        if rl.is_null() {
            FSEventStreamRelease(stream);
            latch.complete(Err("CFRunLoopGetCurrent returned null".to_string()));
            drop(Box::from_raw(ctx_ptr));
            return;
        }

        FSEventStreamScheduleWithRunLoop(stream, rl, kCFRunLoopDefaultMode);
        if FSEventStreamStart(stream) == 0 {
            FSEventStreamInvalidate(stream);
            FSEventStreamRelease(stream);
            latch.complete(Err("FSEventStreamStart failed".to_string()));
            drop(Box::from_raw(ctx_ptr));
            return;
        }

        CFRetain(rl.cast_const());
        let already_stopped = {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.stopped {
                true
            } else {
                guard.run_loop = NonNull::new(rl).map(SendRunLoop);
                false
            }
        };

        latch.complete(Ok(()));

        if !already_stopped {
            loop {
                let stopped = state.lock().unwrap_or_else(|e| e.into_inner()).stopped;
                if stopped {
                    break;
                }
                CFRunLoopRunInMode(kCFRunLoopDefaultMode, RUN_LOOP_SLICE_SECS, 0);
            }
        }

        FSEventStreamStop(stream);
        FSEventStreamInvalidate(stream);
        FSEventStreamRelease(stream);

        {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(stored) = guard.run_loop.take() {
                CFRelease(stored.0.as_ptr().cast_const());
            } else if already_stopped {
                CFRelease(rl.cast_const());
            }
        }

        drop(Box::from_raw(ctx_ptr));
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn fsevents_callback(
    _stream_ref: ConstFSEventStreamRef,
    client_call_back_info: *mut c_void,
    num_events: usize,
    event_paths: *mut c_void,
    event_flags: *const FSEventStreamEventFlags,
    _event_ids: *const FSEventStreamEventId,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if client_call_back_info.is_null() || event_paths.is_null() || event_flags.is_null() {
            return;
        }
        // SAFETY: `client_call_back_info` is the `Box<MacStreamContext>` kept
        // alive until after `FSEventStreamRelease`; `event_paths` is a
        // `num_events`-element `char**` array and `event_flags` has
        // `num_events` elements for this callback invocation.
        let ctx = unsafe { &*(client_call_back_info as *const MacStreamContext) };
        let paths = event_paths as *const *const c_char;
        let mut emitted = Vec::with_capacity(num_events);

        for i in 0..num_events {
            let flags = unsafe { *event_flags.add(i) };
            if (flags
                & (K_FS_EVENT_STREAM_EVENT_FLAG_MUST_SCAN_SUB_DIRS
                    | K_FS_EVENT_STREAM_EVENT_FLAG_USER_DROPPED
                    | K_FS_EVENT_STREAM_EVENT_FLAG_KERNEL_DROPPED))
                != 0
            {
                emitted.push(WatchEvent::Rescan {
                    root: ctx.root_id,
                    reason: RescanReason::Overflow,
                });
                continue;
            }
            if (flags & K_FS_EVENT_STREAM_EVENT_FLAG_UNMOUNT) != 0 {
                emitted.push(WatchEvent::Rescan {
                    root: ctx.root_id,
                    reason: RescanReason::Unmount,
                });
                continue;
            }
            if (flags & K_FS_EVENT_STREAM_EVENT_FLAG_ROOT_CHANGED) != 0 {
                emitted.push(WatchEvent::Rescan {
                    root: ctx.root_id,
                    reason: RescanReason::RootChanged,
                });
                continue;
            }

            let c_ptr = unsafe { *paths.add(i) };
            if c_ptr.is_null() {
                continue;
            }
            let raw_bytes = unsafe { CStr::from_ptr(c_ptr).to_bytes() };
            let abs = Path::new(OsStr::from_bytes(raw_bytes));
            let rel = abs
                .strip_prefix(&ctx.root_canon)
                .or_else(|_| abs.strip_prefix(&ctx.root_raw))
                .unwrap_or(abs)
                .to_path_buf();
            if !rel.as_os_str().is_empty() && is_ignored_path(&rel, &ctx.ignore_prefixes) {
                continue;
            }

            let is_dir = (flags & K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_IS_DIR) != 0;
            if is_dir
                && (flags
                    & (K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_CREATED
                        | K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_REMOVED
                        | K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_RENAMED))
                    != 0
            {
                emitted.push(WatchEvent::DirChanged {
                    root: ctx.root_id,
                    path: rel,
                });
            } else if (flags & K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_RENAMED) != 0 {
                if fs::symlink_metadata(abs).is_ok() {
                    emitted.push(WatchEvent::Create {
                        root: ctx.root_id,
                        path: rel,
                    });
                } else {
                    emitted.push(WatchEvent::Remove {
                        root: ctx.root_id,
                        path: rel,
                    });
                }
            } else if (flags & K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_CREATED) != 0 {
                emitted.push(WatchEvent::Create {
                    root: ctx.root_id,
                    path: rel,
                });
            } else if (flags & K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_REMOVED) != 0 {
                emitted.push(WatchEvent::Remove {
                    root: ctx.root_id,
                    path: rel,
                });
            } else if (flags
                & (K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_MODIFIED
                    | K_FS_EVENT_STREAM_EVENT_FLAG_ITEM_INODE_META_MOD))
                != 0
            {
                emitted.push(WatchEvent::Modify {
                    root: ctx.root_id,
                    path: rel,
                });
            }
        }

        if !emitted.is_empty() {
            ctx.events.push_batch(emitted);
        }
    }));
}
