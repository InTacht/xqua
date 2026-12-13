#![allow(unsafe_code)]

use std::{
    fs::File,
    io,
    os::windows::io::AsRawHandle,
    path::Path,
    process::{Child, Command, ExitStatus},
    sync::{
        Mutex, Once,
        atomic::{AtomicBool, Ordering},
    },
};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_IO_PENDING, GetLastError,
        HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, CreateSymbolicLinkW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileBasicInfo, GetDiskFreeSpaceExW,
        GetDriveTypeW, GetFileInformationByHandle, GetFileInformationByHandleEx,
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, OPEN_EXISTING,
        SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE, SYMBOLIC_LINK_FLAG_DIRECTORY, UnlockFileEx,
    },
    System::{
        Console::{
            CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_SHUTDOWN_EVENT,
            SetConsoleCtrlHandler,
        },
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        JobObjects::{AssignProcessToJobObject, CreateJobObjectW, TerminateJobObject},
        Threading::{
            CreateEventW, CreateSemaphoreW, OpenProcess, PROCESS_TERMINATE, ReleaseSemaphore,
            ResetEvent, TerminateProcess, WaitForSingleObject,
        },
        WindowsProgramming::DRIVE_REMOTE,
    },
};

use crate::seam::FsKind;

/// File flag required for kernel-blocking `LockFileEx` waits on `RealLock`.
pub const LOCK_OPEN_FLAGS: u32 = FILE_FLAG_OVERLAPPED;

const ERROR_LOCK_VIOLATION: i32 = 33;
/// 100 ns intervals between 1601-01-01 and 1970-01-01.
const WINDOWS_TO_UNIX_EPOCH_100NS: i128 = 116_444_736_000_000_000;

/// Serializes all child spawns so temporary `HANDLE_FLAG_INHERIT` bits never
/// leak into concurrent sibling spawns or probes.
static SPAWN_INHERIT_LOCK: Mutex<()> = Mutex::new(());

fn overlapped() -> OVERLAPPED {
    unsafe { std::mem::zeroed() }
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct InheritGuard<'a>(Vec<&'a File>);

impl Drop for InheritGuard<'_> {
    fn drop(&mut self) {
        for file in &self.0 {
            let _ = set_inheritable(file, false);
        }
    }
}

pub fn try_flock(file: &File, exclusive: bool) -> io::Result<bool> {
    let handle = file.as_raw_handle() as HANDLE;
    let mut op = overlapped();
    let mut flags = LOCKFILE_FAIL_IMMEDIATELY;
    if exclusive {
        flags |= LOCKFILE_EXCLUSIVE_LOCK;
    }
    let ok = unsafe { LockFileEx(handle, flags, 0, u32::MAX, u32::MAX, &mut op) };
    if ok != 0 {
        Ok(true)
    } else {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_LOCK_VIOLATION) {
            Ok(false)
        } else {
            Err(error)
        }
    }
}

pub fn unlock(file: &File) -> io::Result<()> {
    let handle = file.as_raw_handle() as HANDLE;
    let mut op = overlapped();
    let ok = unsafe { UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut op) };
    if ok != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
        let mut bytes = 0u32;
        let done = unsafe { GetOverlappedResult(handle, &mut op, &mut bytes, 1) };
        if done != 0 {
            return Ok(());
        }
        return Err(io::Error::last_os_error());
    }
    Err(error)
}

fn lock_flags(exclusive: bool, fail_immediately: bool) -> u32 {
    let mut flags = 0;
    if fail_immediately {
        flags |= LOCKFILE_FAIL_IMMEDIATELY;
    }
    if exclusive {
        flags |= LOCKFILE_EXCLUSIVE_LOCK;
    }
    flags
}

fn new_overlapped(event: HANDLE) -> Box<OVERLAPPED> {
    let mut ov = Box::new(overlapped());
    ov.hEvent = event;
    ov
}

/// Overlapped Win32 lock state for [`crate::RealLock`].
///
/// Holds a lazily created manual-reset Win32 event and a heap-pinned
/// `Box<OVERLAPPED>` while a blocking `LockFileEx` IRP is in flight, so moving
/// `RealLock` never relocates the kernel `OVERLAPPED` pointer.
pub struct WinLockState {
    event: HANDLE,
    pending: Option<(Box<OVERLAPPED>, bool)>,
}

impl Default for WinLockState {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: `event` is a Win32 manual-reset event handle valid across threads,
// `Box<OVERLAPPED>` is uniquely owned by `WinLockState`, and all operations take
// `&mut self`.
unsafe impl Send for WinLockState {}

impl WinLockState {
    pub fn new() -> Self {
        Self {
            event: std::ptr::null_mut(),
            pending: None,
        }
    }

    fn ensure_event(&mut self) -> io::Result<HANDLE> {
        if self.event.is_null() {
            let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if event.is_null() || event == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            self.event = event;
        }
        if unsafe { ResetEvent(self.event) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(self.event)
    }

    /// Cancel any in-flight `LockFileEx` request and block in
    /// `GetOverlappedResult(..., TRUE)` before `Box<OVERLAPPED>` can drop.
    /// Returns `true` if the kernel granted the lock concurrently with
    /// cancellation; the caller must unlock the file.
    pub fn cancel_pending(&mut self, file: &File) -> bool {
        let Some((mut ov, _)) = self.pending.take() else {
            return false;
        };
        let handle = file.as_raw_handle() as HANDLE;
        let ptr: *mut OVERLAPPED = &mut *ov;
        unsafe {
            let _ = CancelIoEx(handle, ptr);
        }
        let mut bytes = 0u32;
        let granted = unsafe { GetOverlappedResult(handle, ptr, &mut bytes, 1) } != 0;
        drop(ov);
        granted
    }

    pub fn try_acquire(&mut self, file: &File, exclusive: bool) -> io::Result<bool> {
        let handle = file.as_raw_handle() as HANDLE;
        if let Some((_, pending_excl)) = self.pending {
            if pending_excl != exclusive {
                if self.cancel_pending(file) {
                    unlock(file)?;
                }
            } else {
                let status = unsafe { WaitForSingleObject(self.event, 0) };
                match status {
                    WAIT_OBJECT_0 => {
                        let (mut ov, _) = self.pending.take().expect("pending checked above");
                        let ptr: *mut OVERLAPPED = &mut *ov;
                        let mut bytes = 0u32;
                        let ok = unsafe { GetOverlappedResult(handle, ptr, &mut bytes, 1) };
                        if ok != 0 {
                            return Ok(true);
                        }
                        let error = io::Error::last_os_error();
                        if error.raw_os_error() == Some(ERROR_LOCK_VIOLATION) {
                            return Ok(false);
                        }
                        return Err(error);
                    }
                    WAIT_TIMEOUT => return Ok(false),
                    // Covers WAIT_FAILED and any unexpected wait status.
                    _ => return Err(io::Error::last_os_error()),
                }
            }
        }

        let event = self.ensure_event()?;
        let mut ov = new_overlapped(event);
        let ptr: *mut OVERLAPPED = &mut *ov;
        let flags = lock_flags(exclusive, true);
        let ok = unsafe { LockFileEx(handle, flags, 0, u32::MAX, u32::MAX, ptr) };
        if ok != 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(code) if code == ERROR_LOCK_VIOLATION => Ok(false),
            Some(code) if code == ERROR_IO_PENDING as i32 => {
                let mut bytes = 0u32;
                let done = unsafe { GetOverlappedResult(handle, ptr, &mut bytes, 1) };
                if done != 0 {
                    Ok(true)
                } else {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION) {
                        Ok(false)
                    } else {
                        Err(err)
                    }
                }
            }
            _ => Err(error),
        }
    }

    pub fn acquire_within(
        &mut self,
        file: &File,
        exclusive: bool,
        slice: std::time::Duration,
    ) -> io::Result<bool> {
        let handle = file.as_raw_handle() as HANDLE;
        if let Some((_, pending_excl)) = self.pending
            && pending_excl != exclusive
            && self.cancel_pending(file)
        {
            unlock(file)?;
        }
        if self.pending.is_none() {
            let event = self.ensure_event()?;
            let mut ov = new_overlapped(event);
            let ptr: *mut OVERLAPPED = &mut *ov;
            let flags = lock_flags(exclusive, false);
            let ok = unsafe { LockFileEx(handle, flags, 0, u32::MAX, u32::MAX, ptr) };
            if ok != 0 {
                return Ok(true);
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(error);
            }
            self.pending = Some((ov, exclusive));
        }
        let slice_ms = slice.as_millis().clamp(1, u128::from(u32::MAX - 1)) as u32;
        let status = unsafe { WaitForSingleObject(self.event, slice_ms) };
        match status {
            WAIT_OBJECT_0 => {
                let (mut ov, _) = self.pending.take().expect("pending stored above");
                let ptr: *mut OVERLAPPED = &mut *ov;
                let mut bytes = 0u32;
                let ok = unsafe { GetOverlappedResult(handle, ptr, &mut bytes, 1) };
                if ok != 0 {
                    Ok(true)
                } else {
                    Err(io::Error::last_os_error())
                }
            }
            WAIT_TIMEOUT => Ok(false),
            // Covers WAIT_FAILED and any unexpected wait status.
            _ => {
                let error = io::Error::last_os_error();
                if self.cancel_pending(file) {
                    let _ = unlock(file);
                }
                Err(error)
            }
        }
    }
}

impl Drop for WinLockState {
    fn drop(&mut self) {
        debug_assert!(self.pending.is_none());
        if !self.event.is_null() && self.event != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.event);
            }
            self.event = std::ptr::null_mut();
        }
    }
}

fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let mut out: Vec<u16> = path.as_os_str().encode_wide().collect();
    out.push(0);
    out
}

fn wide_str(text: &str) -> Vec<u16> {
    let mut out: Vec<u16> = text.encode_utf16().collect();
    out.push(0);
    out
}

/// Spawn `cmd` serialized under `SPAWN_INHERIT_LOCK` with no extra inherited
/// handles.
pub fn spawn_serialized(cmd: &mut Command) -> io::Result<Child> {
    let _lock = SPAWN_INHERIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    cmd.spawn()
}

pub struct SysChild {
    child: Child,
    job: HANDLE,
}

impl Drop for SysChild {
    fn drop(&mut self) {
        if self.job != INVALID_HANDLE_VALUE && !self.job.is_null() {
            unsafe {
                CloseHandle(self.job);
            }
        }
    }
}

impl SysChild {
    pub fn spawn_with_inherit(
        cmd: &mut Command,
        inherit: &[&File],
        _foreground: bool,
        restrict_job: bool,
    ) -> io::Result<Self> {
        // Create and configure the kill-on-close Job Object BEFORE spawning
        // so setup failures never leak a live child process.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job == INVALID_HANDLE_VALUE || job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job_guard = HandleGuard(job);
        super::windows_sandbox::apply_job_restrictions(job_guard.0, restrict_job)?;

        // Hold SPAWN_INHERIT_LOCK across handle flag toggling and CreateProcessW;
        // `guard` drops first to reset HANDLE_FLAG_INHERIT = 0 before releasing the lock.
        let mut child = {
            let _lock = SPAWN_INHERIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let mut guard = InheritGuard(Vec::with_capacity(inherit.len()));
            for file in inherit {
                set_inheritable(file, true)?;
                guard.0.push(file);
            }
            cmd.spawn()?
        };

        let process = child.as_raw_handle().cast::<std::ffi::c_void>() as HANDLE;
        let assigned = unsafe { AssignProcessToJobObject(job_guard.0, process) };
        if assigned == 0 {
            let error = io::Error::last_os_error();
            let already_exited = error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
                && matches!(child.try_wait(), Ok(Some(_)));
            if !already_exited {
                if matches!(child.try_wait(), Ok(None)) {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                if restrict_job {
                    return Err(io::Error::new(
                        error.kind(),
                        format!("sandbox.setup_failed: {error}"),
                    ));
                }
                return Err(error);
            }
        }
        let job = job_guard.0;
        std::mem::forget(job_guard);
        Ok(Self { child, job })
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    pub fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.child.stderr.take()
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.wait()
    }

    pub fn kill_tree(&mut self) -> io::Result<()> {
        if !self.job.is_null() && self.job != INVALID_HANDLE_VALUE {
            let ok = unsafe { TerminateJobObject(self.job, 1) };
            if ok != 0 {
                return Ok(());
            }
        }
        self.child.kill()
    }
}

/// Let `cmd`'s child inherit `file`. Prefer `ProcessTree::spawn_with_inherit`
/// so handle inheritance is serialized under `SPAWN_INHERIT_LOCK` and reset
/// immediately after spawn.
pub fn inherit_in_child(_cmd: &mut std::process::Command, file: &File) {
    let _ = set_inheritable(file, true);
}

/// Mark a file handle inheritable (or not) so a spawned child can hold the
/// same lock handle.
pub fn set_inheritable(file: &File, inheritable: bool) -> io::Result<()> {
    let handle = file.as_raw_handle() as HANDLE;
    let flags = if inheritable { HANDLE_FLAG_INHERIT } else { 0 };
    let ok = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, flags) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Windows needs no supervisor mode: the caller's Job Object is created with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so closing it (including on process
/// death) terminates the whole tree.
pub fn run_supervisor_if_requested() {}

/// Terminate a single process by id. Group semantics are provided by the Job
/// Object a spawned tree owns.
pub fn kill_group(pid: u32) -> io::Result<()> {
    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let ok = unsafe { TerminateProcess(handle, 1) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Terminate a single process by id.
pub fn kill_pid(pid: u32) -> io::Result<()> {
    kill_group(pid)
}

/// Terminate a single process by id (Windows parity with Unix `SIGTERM`).
pub fn terminate_pid(pid: u32) -> io::Result<()> {
    kill_pid(pid)
}

pub fn random_16() -> io::Result<[u8; 16]> {
    let mut out = [0u8; 16];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            out.as_mut_ptr(),
            out.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(out)
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

pub fn fs_kind_real(path: &Path) -> io::Result<FsKind> {
    let root = path.ancestors().last().unwrap_or(path);
    let mut buffer = wide(root);
    let kind = unsafe { GetDriveTypeW(buffer.as_mut_ptr()) };
    if kind == DRIVE_REMOTE {
        Ok(FsKind::Network)
    } else {
        Ok(FsKind::Local)
    }
}

pub fn reflink(_src: &Path, _dst: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "block clone needs FSCTL_DUPLICATE_EXTENTS_TO_FILE",
    ))
}

pub fn dir_link(src: &Path, dst: &Path) -> io::Result<()> {
    let target = wide(src);
    let link = wide(dst);
    let flags = SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
    let ok = unsafe { CreateSymbolicLinkW(link.as_ptr(), target.as_ptr(), flags) };
    if ok != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Bytes available to an unprivileged writer on the filesystem holding `path`.
pub fn free_bytes(path: &Path) -> io::Result<Option<u64>> {
    let dir = if path.is_file() {
        path.parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    } else {
        path
    };
    let wide_path = wide(dir);
    let mut available: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide_path.as_ptr(),
            &mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        Ok(Some(available))
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Owned named Win32 semaphore backing `Jobserver` on Windows.
#[derive(Debug)]
pub struct WinSemaphore(HANDLE);

// SAFETY: Win32 semaphore handles are thread-safe kernel objects; wait and
// release are synchronized by the kernel, and CloseHandle runs only in Drop.
unsafe impl Send for WinSemaphore {}
unsafe impl Sync for WinSemaphore {}

impl WinSemaphore {
    pub fn create(name: &str, tokens: usize) -> io::Result<Self> {
        if name.is_empty() || name.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid jobserver semaphore name",
            ));
        }
        let initial = i32::try_from(tokens).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "jobserver token count exceeds i32::MAX",
            )
        })?;
        let wide_name = wide_str(name);
        let handle =
            unsafe { CreateSemaphoreW(std::ptr::null(), initial, i32::MAX, wide_name.as_ptr()) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let last = unsafe { GetLastError() };
        if last == ERROR_ALREADY_EXISTS {
            unsafe {
                CloseHandle(handle);
            }
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("jobserver semaphore already exists: {name}"),
            ));
        }
        Ok(Self(handle))
    }

    pub fn wait_ms(&self, millis: u32) -> io::Result<bool> {
        let status = unsafe { WaitForSingleObject(self.0, millis) };
        match status {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn release(&self) -> io::Result<()> {
        let ok = unsafe { ReleaseSemaphore(self.0, 1, std::ptr::null_mut()) };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl Drop for WinSemaphore {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Symlink-safe metadata with nanosecond timestamps via Win32 handle queries.
pub fn file_stat(path: &Path) -> io::Result<Option<super::FileStat>> {
    let wide_path = wide(path);
    let handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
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
    let _guard = HandleGuard(handle);

    let mut by_handle: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut by_handle) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut basic: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            (&mut basic as *mut FILE_BASIC_INFO).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    let to_unix_ns = |ft: i64| -> i128 { (i128::from(ft) - WINDOWS_TO_UNIX_EPOCH_100NS) * 100 };
    let mtime_ns = to_unix_ns(basic.LastWriteTime);
    let ctime_ns = if basic.ChangeTime == 0 {
        mtime_ns
    } else {
        to_unix_ns(basic.ChangeTime)
    };
    let attrs = by_handle.dwFileAttributes;
    let is_symlink = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    let is_dir = !is_symlink && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    Ok(Some(super::FileStat {
        dev: u64::from(by_handle.dwVolumeSerialNumber),
        ino: (u64::from(by_handle.nFileIndexHigh) << 32) | u64::from(by_handle.nFileIndexLow),
        size: (u64::from(by_handle.nFileSizeHigh) << 32) | u64::from(by_handle.nFileSizeLow),
        mtime_ns,
        ctime_ns,
        is_dir,
        is_symlink,
        mode: 0o644,
    }))
}

static TERMINATION: AtomicBool = AtomicBool::new(false);
static TERMINATION_ONCE: Once = Once::new();

unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> windows_sys::core::BOOL {
    match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT => {
            TERMINATION.store(true, Ordering::SeqCst);
            1
        }
        _ => 0,
    }
}

/// Turn Ctrl-C, Ctrl-Break, console close, and shutdown events into a flag
/// the caller polls, installed at most once per process.
pub fn install_termination_flag() {
    TERMINATION_ONCE.call_once(|| unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    });
}

/// True once a console termination event arrived after
/// [`install_termination_flag`].
pub fn termination_requested() -> bool {
    TERMINATION.load(Ordering::SeqCst)
}
