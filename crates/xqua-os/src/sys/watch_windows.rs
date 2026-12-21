//! Windows `ReadDirectoryChangesW` filesystem watcher backend and `file_nlink`.

use std::{
    collections::BTreeMap,
    fs, io,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_NOT_FOUND,
        ERROR_NOTIFY_ENUM_DIR, ERROR_OPERATION_ABORTED, ERROR_PATH_NOT_FOUND, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED,
        FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED,
        FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_CREATION,
        FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
        FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_INFORMATION, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING,
        ReadDirectoryChangesW,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Threading::{CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects},
    },
};

use crate::{
    Error, Result,
    watch::{
        RescanReason, WatchEvent, WatchEventQueue, WatchOptions, WatchRootId, is_ignored_path,
    },
};

const BUFFER_U32_LEN: usize = 16_384; // 64 KiB, 4-byte aligned for FILE_NOTIFY_INFORMATION.
const NOTIFY_FILTER: u32 = FILE_NOTIFY_CHANGE_FILE_NAME
    | FILE_NOTIFY_CHANGE_DIR_NAME
    | FILE_NOTIFY_CHANGE_ATTRIBUTES
    | FILE_NOTIFY_CHANGE_SIZE
    | FILE_NOTIFY_CHANGE_LAST_WRITE
    | FILE_NOTIFY_CHANGE_CREATION;

pub fn backend_name() -> &'static str {
    "rdcw"
}

/// Return the hard-link count of `path` without following reparse points, or
/// `Ok(None)` when `path` does not exist.
pub fn file_nlink(path: &Path) -> io::Result<Option<u64>> {
    let wide = wide_path(path);
    // SAFETY: `wide` is NUL-terminated UTF-16; handle is closed by `WinHandle`.
    #[allow(unsafe_code)]
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        let error = io::Error::last_os_error();
        if matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        ) || matches!(error.raw_os_error(), Some(2 | 3 | 123 | 267))
        {
            return Ok(None);
        }
        return Err(error);
    }
    let guard = WinHandle(handle);
    // SAFETY: `guard.0` is an open file handle.
    #[allow(unsafe_code)]
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    #[allow(unsafe_code)]
    let ok = unsafe { GetFileInformationByHandle(guard.0, &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(u64::from(info.nNumberOfLinks)))
}

pub fn reflink_new(_src: &Path, _dst: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "reflink_new is unsupported on Windows",
    ))
}

struct WinHandle(HANDLE);

// SAFETY: Win32 directory and event kernel handles may be transferred to the
// watcher thread; `CloseHandle` runs exactly once on drop.
#[allow(unsafe_code)]
unsafe impl Send for WinHandle {}

impl Drop for WinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Handle is uniquely owned by `WinHandle`.
            #[allow(unsafe_code)]
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

struct SharedEvent(HANDLE);

// SAFETY: Manual-reset Win32 event handles are thread-safe kernel objects;
// `SetEvent` and `WaitForMultipleObjects` are synchronized by the kernel.
#[allow(unsafe_code)]
unsafe impl Send for SharedEvent {}
#[allow(unsafe_code)]
unsafe impl Sync for SharedEvent {}

impl Drop for SharedEvent {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Last `Arc<SharedEvent>` owner closes the event handle.
            #[allow(unsafe_code)]
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

struct WinRootWatcher {
    stop_event: Arc<SharedEvent>,
    thread: Option<JoinHandle<()>>,
}

impl WinRootWatcher {
    fn stop(&self) {
        // SAFETY: `stop_event.0` is kept valid by `Arc<SharedEvent>`.
        #[allow(unsafe_code)]
        unsafe {
            let _ = SetEvent(self.stop_event.0);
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
    roots: Mutex<BTreeMap<WatchRootId, WinRootWatcher>>,
}

impl OsWatchBackend {
    pub fn new() -> Self {
        Self {
            events: Arc::new(WatchEventQueue::new()),
            roots: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn add_root(&self, id: WatchRootId, root: &Path, opts: &WatchOptions) -> Result<()> {
        if matches!(crate::sys::fs_kind_real(root), Ok(crate::FsKind::Network)) {
            self.events.push(WatchEvent::Rescan {
                root: id,
                reason: RescanReason::Unsupported,
            });
            return Err(Error::operational(
                RescanReason::Unsupported.error_code(),
                format!(
                    "network mount is unsupported by rdcw watcher: {}",
                    root.display()
                ),
            ));
        }
        let dir_handle = open_watch_dir(root).map_err(|e| {
            self.events.push(WatchEvent::Rescan {
                root: id,
                reason: RescanReason::Io,
            });
            Error::from_io(RescanReason::Io.error_code(), e)
        })?;
        let stop_event = Arc::new(create_manual_event(false).map(|h| SharedEvent(h.release()))?);
        let io_event = create_manual_event(false)?;

        let root_abs = root.to_path_buf();
        let ignore_prefixes = opts.ignore_prefixes.clone();
        let events = Arc::clone(&self.events);
        let stop_bg = Arc::clone(&stop_event);

        let handle = thread::Builder::new()
            .name(format!("xqua-watch-win-{}", id.0))
            .spawn(move || {
                run_rdcw_thread(
                    id,
                    root_abs,
                    dir_handle,
                    stop_bg,
                    io_event,
                    ignore_prefixes,
                    events,
                )
            })
            .map_err(|e| Error::from_io(RescanReason::Io.error_code(), e))?;

        let old = {
            let mut roots = self.roots.lock().unwrap_or_else(|e| e.into_inner());
            roots.insert(
                id,
                WinRootWatcher {
                    stop_event,
                    thread: Some(handle),
                },
            )
        };
        if let Some(mut prev) = old {
            prev.stop();
            prev.join();
        }
        Ok(())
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
        let drained: Vec<WinRootWatcher> = {
            let mut roots = self.roots.lock().unwrap_or_else(|e| e.into_inner());
            roots.values().for_each(WinRootWatcher::stop);
            std::mem::take(&mut *roots).into_values().collect()
        };
        for mut w in drained {
            w.join();
        }
    }
}

impl WinHandle {
    fn release(mut self) -> HANDLE {
        let h = self.0;
        self.0 = std::ptr::null_mut();
        h
    }
}

fn wide_path(path: &Path) -> Vec<u16> {
    let mut out: Vec<u16> = path.as_os_str().encode_wide().collect();
    out.push(0);
    out
}

fn open_watch_dir(root: &Path) -> io::Result<WinHandle> {
    let wide = wide_path(root);
    // SAFETY: `wide` is NUL-terminated UTF-16; returned handle is owned by `WinHandle`.
    #[allow(unsafe_code)]
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(WinHandle(handle))
    }
}

fn create_manual_event(initial: bool) -> Result<WinHandle> {
    // SAFETY: Creates an unnamed manual-reset Win32 event.
    #[allow(unsafe_code)]
    let handle = unsafe { CreateEventW(std::ptr::null(), 1, i32::from(initial), std::ptr::null()) };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        Err(Error::from_io(
            RescanReason::Io.error_code(),
            io::Error::last_os_error(),
        ))
    } else {
        Ok(WinHandle(handle))
    }
}

fn run_rdcw_thread(
    root_id: WatchRootId,
    root_abs: PathBuf,
    dir_handle: WinHandle,
    stop_event: Arc<SharedEvent>,
    io_event: WinHandle,
    ignore_prefixes: Vec<PathBuf>,
    events: Arc<WatchEventQueue>,
) {
    let mut buf = vec![0u32; BUFFER_U32_LEN];
    let buf_bytes = (buf.len() * std::mem::size_of::<u32>()) as u32;
    // SAFETY: `OVERLAPPED` is a plain Win32 struct valid when zero-initialized.
    #[allow(unsafe_code)]
    let mut ov: Box<OVERLAPPED> = Box::new(unsafe { std::mem::zeroed() });
    let mut io_pending = false;

    loop {
        if !io_pending {
            // Reset event and clear OVERLAPPED before issuing ReadDirectoryChangesW.
            // SAFETY: `io_event.0` is valid and no I/O is pending on `ov`.
            #[allow(unsafe_code)]
            unsafe {
                if ResetEvent(io_event.0) == 0 {
                    events.push(WatchEvent::Rescan {
                        root: root_id,
                        reason: RescanReason::Io,
                    });
                    break;
                }
                *ov = std::mem::zeroed();
                ov.hEvent = io_event.0;
            }
            let ov_ptr: *mut OVERLAPPED = &mut *ov;
            // SAFETY: `dir_handle.0` is opened with `FILE_FLAG_OVERLAPPED`; `buf`
            // and heap-pinned `ov` stay alive and unmodified until
            // `GetOverlappedResult` completes or `CancelIoEx` confirms no IRP.
            #[allow(unsafe_code)]
            let ok = unsafe {
                ReadDirectoryChangesW(
                    dir_handle.0,
                    buf.as_mut_ptr().cast(),
                    buf_bytes,
                    1,
                    NOTIFY_FILTER,
                    std::ptr::null_mut(),
                    ov_ptr,
                    None,
                )
            };
            if ok != 0 {
                io_pending = true;
            } else {
                // SAFETY: Reading last Win32 error immediately after failed call.
                #[allow(unsafe_code)]
                let err = unsafe { GetLastError() };
                if err == ERROR_IO_PENDING {
                    io_pending = true;
                } else if err == ERROR_NOTIFY_ENUM_DIR {
                    events.push(WatchEvent::Rescan {
                        root: root_id,
                        reason: RescanReason::Overflow,
                    });
                    continue;
                } else if matches!(
                    err,
                    ERROR_ACCESS_DENIED | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND
                ) {
                    events.push(WatchEvent::Rescan {
                        root: root_id,
                        reason: RescanReason::RootChanged,
                    });
                    break;
                } else {
                    events.push(WatchEvent::Rescan {
                        root: root_id,
                        reason: RescanReason::Io,
                    });
                    break;
                }
            }
        }

        let wait_handles = [stop_event.0, io_event.0];
        // SAFETY: Both event handles remain valid for the duration of this thread.
        #[allow(unsafe_code)]
        let status = unsafe { WaitForMultipleObjects(2, wait_handles.as_ptr(), 0, INFINITE) };
        if status == WAIT_OBJECT_0 {
            break;
        }
        if status != WAIT_OBJECT_0 + 1 {
            events.push(WatchEvent::Rescan {
                root: root_id,
                reason: RescanReason::Io,
            });
            break;
        }

        let mut bytes = 0u32;
        let ov_ptr: *const OVERLAPPED = &*ov;
        // SAFETY: `io_event` signaled completion of the pending request on `ov`.
        #[allow(unsafe_code)]
        let ok = unsafe { GetOverlappedResult(dir_handle.0, ov_ptr, &mut bytes, 1) };
        io_pending = false;

        if ok == 0 {
            // SAFETY: Reading last Win32 error immediately after failed call.
            #[allow(unsafe_code)]
            let err = unsafe { GetLastError() };
            if err == ERROR_OPERATION_ABORTED {
                break;
            }
            if err == ERROR_NOTIFY_ENUM_DIR {
                events.push(WatchEvent::Rescan {
                    root: root_id,
                    reason: RescanReason::Overflow,
                });
                continue;
            }
            let reason = if matches!(
                err,
                ERROR_ACCESS_DENIED | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND
            ) {
                RescanReason::RootChanged
            } else {
                RescanReason::Io
            };
            events.push(WatchEvent::Rescan {
                root: root_id,
                reason,
            });
            break;
        }

        if bytes == 0 {
            events.push(WatchEvent::Rescan {
                root: root_id,
                reason: RescanReason::Overflow,
            });
            continue;
        }

        let parsed =
            parse_notify_buffer(root_id, &root_abs, &buf, bytes as usize, &ignore_prefixes);
        if !parsed.is_empty() {
            events.push_batch(parsed);
        }
    }

    if io_pending {
        let ov_ptr: *const OVERLAPPED = &*ov;
        // SAFETY: Cancel only the in-flight request tied to `ov_ptr`, then wait
        // for completion unless `CancelIoEx` reports `ERROR_NOT_FOUND` (no
        // pending I/O). Handle both `ERROR_NOT_FOUND` and
        // `ERROR_OPERATION_ABORTED` before freeing `ov` and `buf`.
        #[allow(unsafe_code)]
        unsafe {
            let cancel_ok = CancelIoEx(dir_handle.0, ov_ptr);
            let cancel_err = if cancel_ok == 0 { GetLastError() } else { 0 };
            if cancel_ok != 0 || cancel_err != ERROR_NOT_FOUND {
                let mut bytes = 0u32;
                let res_ok = GetOverlappedResult(dir_handle.0, ov_ptr, &mut bytes, 1);
                if res_ok == 0 {
                    let err = GetLastError();
                    let _ = err == ERROR_OPERATION_ABORTED || err == ERROR_NOT_FOUND;
                }
            }
        }
    }

    drop(ov);
    drop(buf);
}

fn parse_notify_buffer(
    root: WatchRootId,
    root_abs: &Path,
    buf: &[u32],
    bytes_len: usize,
    ignore_prefixes: &[PathBuf],
) -> Vec<WatchEvent> {
    let mut out = Vec::new();
    let max_bytes = bytes_len.min(buf.len() * std::mem::size_of::<u32>());
    let base_ptr = buf.as_ptr() as *const u8;
    let header_min = std::mem::size_of::<FILE_NOTIFY_INFORMATION>();
    let name_offset = std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
    let mut offset = 0usize;

    while offset + header_min <= max_bytes {
        // SAFETY: `offset + header_min <= max_bytes <= buf byte len`;
        // `read_unaligned` handles any entry offset alignment safely.
        #[allow(unsafe_code)]
        let info: FILE_NOTIFY_INFORMATION =
            unsafe { std::ptr::read_unaligned(base_ptr.add(offset).cast()) };
        let name_bytes = info.FileNameLength as usize;
        let Some(name_start) = offset.checked_add(name_offset) else {
            break;
        };
        let Some(name_end) = name_start.checked_add(name_bytes) else {
            break;
        };
        if name_end > max_bytes || name_bytes % 2 != 0 {
            break;
        }
        let u16_len = name_bytes / 2;
        let mut units = Vec::with_capacity(u16_len);
        for i in 0..u16_len {
            // SAFETY: `name_start + i * 2 + 2 <= name_end <= max_bytes`.
            #[allow(unsafe_code)]
            let unit =
                unsafe { std::ptr::read_unaligned(base_ptr.add(name_start + i * 2).cast::<u16>()) };
            units.push(unit);
        }
        let rel = PathBuf::from(std::ffi::OsString::from_wide(&units));
        if rel.as_os_str().is_empty() || !is_ignored_path(&rel, ignore_prefixes) {
            let abs = root_abs.join(&rel);
            let ev = match info.Action {
                FILE_ACTION_ADDED | FILE_ACTION_RENAMED_NEW_NAME => {
                    if fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_dir()) {
                        WatchEvent::DirChanged { root, path: rel }
                    } else {
                        WatchEvent::Create { root, path: rel }
                    }
                }
                FILE_ACTION_REMOVED | FILE_ACTION_RENAMED_OLD_NAME => {
                    WatchEvent::Remove { root, path: rel }
                }
                FILE_ACTION_MODIFIED => WatchEvent::Modify { root, path: rel },
                _ => WatchEvent::Modify { root, path: rel },
            };
            out.push(ev);
        }

        if info.NextEntryOffset == 0 {
            break;
        }
        let Some(next) = offset.checked_add(info.NextEntryOffset as usize) else {
            break;
        };
        if next <= offset {
            break;
        }
        offset = next;
    }

    out
}
