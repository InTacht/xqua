#![allow(unsafe_code)]

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs::File,
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus},
    sync::{
        Arc, Mutex, Once,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED,
        ERROR_ALREADY_EXISTS, ERROR_BAD_EXE_FORMAT, ERROR_BROKEN_PIPE, ERROR_DIRECTORY,
        ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_NO_DATA,
        ERROR_OPERATION_ABORTED, ERROR_PATH_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
        ERROR_PIPE_NOT_CONNECTED, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
        HANDLE_FLAG_INHERIT, HLOCAL, INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce,
        Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT},
        Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
        EqualSid, GetLengthSid, GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor,
        IsValidSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, CreateSymbolicLinkW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_NONE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_TYPE_UNKNOWN, FileBasicInfo, GetDiskFreeSpaceExW, GetDriveTypeW,
        GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType,
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, PIPE_ACCESS_INBOUND, ReadFile, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE,
        SYMBOLIC_LINK_FLAG_DIRECTORY, SearchPathW, UnlockFileEx, WriteFile,
    },
    System::{
        Console::{
            CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_SHUTDOWN_EVENT, GetStdHandle,
            STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
            SetConsoleCtrlHandler,
        },
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        JobObjects::{AssignProcessToJobObject, CreateJobObjectW, TerminateJobObject},
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
        },
        SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateEventW,
            CreateProcessAsUserW, CreateProcessW, CreateSemaphoreW, DETACHED_PROCESS,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
            GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
            LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcess, OpenProcessToken,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            PROCESS_INFORMATION, PROCESS_TERMINATE, ReleaseSemaphore, ResetEvent, ResumeThread,
            STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
            WaitForSingleObject,
        },
        WindowsProgramming::DRIVE_REMOTE,
    },
};

use super::windows_sandbox::HandleGuard;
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
        let done = unsafe { GetOverlappedResult(handle, &op, &mut bytes, 1) };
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

pub(crate) enum EnvSpec<'a> {
    /// Exact environment map: zero variables inherited from parent `std::env::vars_os()`.
    Exact(&'a BTreeMap<String, String>),
    /// Overlay `Command::get_envs()` on top of `std::env::vars_os()` (legacy `Command` callers).
    InheritOverlay(&'a Command),
}

pub(crate) struct WinSpawnSpec<'a> {
    pub program: &'a OsStr,
    pub args: Vec<&'a OsStr>,
    pub cwd: Option<&'a Path>,
    pub env: EnvSpec<'a>,
    pub inherit: &'a [&'a File],
    pub stdio: crate::process::SupervisedStdio,
    pub restrict_job: bool,
}

pub struct SysChild {
    process: HANDLE,
    pid: u32,
    job: HANDLE,
    stdout: Option<std::process::ChildStdout>,
    stderr: Option<std::process::ChildStderr>,
    status: Option<ExitStatus>,
}

// SAFETY: `SysChild` uniquely owns Win32 process and Job Object kernel handles plus
// `ChildStdout`/`ChildStderr`. All wait, terminate, and close operations are thread-safe.
unsafe impl Send for SysChild {}

impl Drop for SysChild {
    fn drop(&mut self) {
        // Close Job Object first so `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` terminates
        // the root process and every descendant before closing `process`.
        if !self.job.is_null() && self.job != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.job);
            }
            self.job = std::ptr::null_mut();
        }
        if !self.process.is_null() && self.process != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.process);
            }
            self.process = std::ptr::null_mut();
        }
    }
}

struct AttrListGuard(LPPROC_THREAD_ATTRIBUTE_LIST);

impl Drop for AttrListGuard {
    fn drop(&mut self) {
        unsafe {
            DeleteProcThreadAttributeList(self.0);
        }
    }
}

struct SuspendedProcessGuard {
    process: HANDLE,
    thread: HANDLE,
    armed: bool,
}

impl SuspendedProcessGuard {
    fn disarm_take_process(&mut self) -> HANDLE {
        self.armed = false;
        let process = self.process;
        self.process = std::ptr::null_mut();
        process
    }
}

impl Drop for SuspendedProcessGuard {
    fn drop(&mut self) {
        if self.armed && !self.process.is_null() && self.process != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = TerminateProcess(self.process, 1);
                let _ = WaitForSingleObject(self.process, 5_000);
            }
        }
        if !self.thread.is_null() && self.thread != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.thread);
            }
            self.thread = std::ptr::null_mut();
        }
        if self.armed && !self.process.is_null() && self.process != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.process);
            }
            self.process = std::ptr::null_mut();
        }
    }
}

fn wrap_win_setup(restrict_job: bool, stage: &str, err: io::Error) -> io::Error {
    if restrict_job {
        super::windows_sandbox::setup_failed(stage, err)
    } else {
        err
    }
}

// Create a single-instance owner-only pipe pair where the parent read end is
// overlapped (`FILE_FLAG_OVERLAPPED`) and the child write end is synchronous.
// Rust std `ChildStdout`/`ChildStderr` execute overlapped `ReadFileEx` + `SleepEx`
// and deadlock indefinitely on synchronous `CreatePipe` handles.
fn create_non_inheritable_pipe() -> io::Result<(HandleGuard, HandleGuard)> {
    let sec = PipeSecurity::current_user()?;
    let sa = sec.security_attributes();
    let client_sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0,
    };
    let pid = std::process::id();
    for attempt in 0..4u8 {
        let rand = random_16()?;
        let mut hex = String::with_capacity(32);
        for b in rand {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let pipe_name = format!(r"\\.\pipe\xqua-stdio-{pid}-{hex}");
        let wide_name = wide_str(&pipe_name);
        let read_h = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUFFER_SIZE,
                PIPE_BUFFER_SIZE,
                0,
                &sa,
            )
        };
        if read_h == INVALID_HANDLE_VALUE || read_h.is_null() {
            let err = io::Error::last_os_error();
            let raw = err.raw_os_error();
            if attempt < 3
                && (raw == Some(ERROR_ACCESS_DENIED as i32) || raw == Some(ERROR_PIPE_BUSY as i32))
            {
                continue;
            }
            return Err(err);
        }
        let read_guard = HandleGuard(read_h);
        let write_h = unsafe {
            CreateFileW(
                wide_name.as_ptr(),
                GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                0,
                &client_sa,
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                std::ptr::null_mut(),
            )
        };
        if write_h == INVALID_HANDLE_VALUE || write_h.is_null() {
            return Err(io::Error::last_os_error());
        }
        return Ok((read_guard, HandleGuard(write_h)));
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "exhausted retries creating unique stdio named pipe",
    ))
}

fn set_raw_inheritable(handle: HANDLE, inheritable: bool) -> io::Result<()> {
    let flags = if inheritable { HANDLE_FLAG_INHERIT } else { 0 };
    if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, flags) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn open_inheritable_nul() -> io::Result<HandleGuard> {
    let nul_name = wide_str(r"\\.\NUL");
    let nul_sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let handle = unsafe {
        CreateFileW(
            nul_name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &nul_sa,
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(HandleGuard(handle))
    }
}

fn dup_std_handle(std_id: STD_HANDLE) -> io::Result<HandleGuard> {
    let raw = unsafe { GetStdHandle(std_id) };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return open_inheritable_nul();
    }
    let file_type = unsafe { GetFileType(raw) };
    if file_type == FILE_TYPE_UNKNOWN && unsafe { GetLastError() } != 0 {
        return open_inheritable_nul();
    }
    let mut dup: HANDLE = std::ptr::null_mut();
    let current = unsafe { GetCurrentProcess() };
    if unsafe { DuplicateHandle(current, raw, current, &mut dup, 0, 1, DUPLICATE_SAME_ACCESS) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(HandleGuard(dup))
}

impl SysChild {
    pub(crate) fn spawn_win(spec: &WinSpawnSpec<'_>) -> io::Result<Self> {
        use crate::process::SupervisedStdio;

        let restricted_token = if spec.restrict_job {
            Some(super::windows_sandbox::create_restricted_primary_token()?)
        } else {
            None
        };

        let (env_block, child_path, is_exact) = build_env_block_and_path(&spec.env)?;
        let simplified_cwd = spec
            .cwd
            .map(|dir| crate::simplify_windows_verbatim(dir.to_path_buf()));
        let cwd_wide = match simplified_cwd.as_deref() {
            Some(dir) if !dir.as_os_str().is_empty() => Some(wide_checked(dir.as_os_str())?),
            _ => None,
        };
        let (app_wide, mut cmd_line) = resolve_win_launch(
            spec.program,
            &spec.args,
            simplified_cwd.as_deref(),
            child_path.as_deref(),
            is_exact,
        )?;

        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job == INVALID_HANDLE_VALUE || job.is_null() {
            return Err(wrap_win_setup(
                spec.restrict_job,
                "create_job",
                io::Error::last_os_error(),
            ));
        }
        let job_guard = HandleGuard(job);
        super::windows_sandbox::apply_job_extended_limits(job_guard.0, spec.restrict_job)?;

        let (stdout_read_guard, stdout_write_init, stderr_read_guard, stderr_write_init) =
            match spec.stdio {
                SupervisedStdio::PipedNullStdin | SupervisedStdio::PipedInheritStdin => {
                    let (sr, sw) = create_non_inheritable_pipe()
                        .map_err(|e| wrap_win_setup(spec.restrict_job, "stdio_setup", e))?;
                    let (er, ew) = create_non_inheritable_pipe()
                        .map_err(|e| wrap_win_setup(spec.restrict_job, "stdio_setup", e))?;
                    (Some(sr), Some(sw), Some(er), Some(ew))
                }
                SupervisedStdio::InheritForeground => (None, None, None, None),
            };

        let (mut pi_guard, pid) = {
            let _lock = SPAWN_INHERIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            // Keep pipe write ends strictly inside `_lock` so any early `?` or unwind
            // closes them before `SPAWN_INHERIT_LOCK` is released.
            let stdout_write_guard = stdout_write_init;
            let stderr_write_guard = stderr_write_init;
            let mut inherit_guard = InheritGuard(Vec::with_capacity(spec.inherit.len()));

            let (stdin_guard, stdout_dup_guard, stderr_dup_guard) = match spec.stdio {
                SupervisedStdio::PipedNullStdin => {
                    let stdin = open_inheritable_nul()
                        .map_err(|e| wrap_win_setup(spec.restrict_job, "stdio_setup", e))?;
                    if let Some(ref sw) = stdout_write_guard {
                        set_raw_inheritable(sw.0, true)
                            .map_err(|e| wrap_win_setup(spec.restrict_job, "stdio_setup", e))?;
                    }
                    if let Some(ref ew) = stderr_write_guard {
                        set_raw_inheritable(ew.0, true)
                            .map_err(|e| wrap_win_setup(spec.restrict_job, "stdio_setup", e))?;
                    }
                    (stdin, None, None)
                }
                SupervisedStdio::PipedInheritStdin => {
                    let stdin = dup_std_handle(STD_INPUT_HANDLE)
                        .map_err(|e| wrap_win_setup(spec.restrict_job, "stdio_setup", e))?;
                    if let Some(ref sw) = stdout_write_guard {
                        set_raw_inheritable(sw.0, true)
                            .map_err(|e| wrap_win_setup(spec.restrict_job, "stdio_setup", e))?;
                    }
                    if let Some(ref ew) = stderr_write_guard {
                        set_raw_inheritable(ew.0, true)
                            .map_err(|e| wrap_win_setup(spec.restrict_job, "stdio_setup", e))?;
                    }
                    (stdin, None, None)
                }
                SupervisedStdio::InheritForeground => {
                    let stdin = dup_std_handle(STD_INPUT_HANDLE)
                        .map_err(|e| wrap_win_setup(spec.restrict_job, "stdio_setup", e))?;
                    let stdout = dup_std_handle(STD_OUTPUT_HANDLE)
                        .map_err(|e| wrap_win_setup(spec.restrict_job, "stdio_setup", e))?;
                    let stderr = dup_std_handle(STD_ERROR_HANDLE)
                        .map_err(|e| wrap_win_setup(spec.restrict_job, "stdio_setup", e))?;
                    (stdin, Some(stdout), Some(stderr))
                }
            };

            let h_stdin = stdin_guard.0;
            let h_stdout = stdout_write_guard
                .as_ref()
                .or(stdout_dup_guard.as_ref())
                .map_or(std::ptr::null_mut(), |g| g.0);
            let h_stderr = stderr_write_guard
                .as_ref()
                .or(stderr_dup_guard.as_ref())
                .map_or(std::ptr::null_mut(), |g| g.0);

            for file in spec.inherit {
                set_inheritable(file, true)
                    .map_err(|e| wrap_win_setup(spec.restrict_job, "stdio_setup", e))?;
                inherit_guard.0.push(file);
            }

            let mut handles: Vec<HANDLE> = Vec::with_capacity(3 + spec.inherit.len());
            let mut push_unique = |h: HANDLE| {
                if !h.is_null() && h != INVALID_HANDLE_VALUE && !handles.contains(&h) {
                    handles.push(h);
                }
            };
            push_unique(h_stdin);
            push_unique(h_stdout);
            push_unique(h_stderr);
            for file in spec.inherit {
                push_unique(file.as_raw_handle() as HANDLE);
            }

            let mut mitigation: u64 = super::windows_sandbox::WINDOWS_MITIGATION_POLICY;
            let attr_count: u32 = if spec.restrict_job { 2 } else { 1 };
            let mut attr_size: usize = 0;
            let ok = unsafe {
                InitializeProcThreadAttributeList(
                    std::ptr::null_mut(),
                    attr_count,
                    0,
                    &mut attr_size,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
                    return Err(wrap_win_setup(spec.restrict_job, "attr_list", err));
                }
            }
            let word_len = attr_size.div_ceil(std::mem::size_of::<usize>()).max(1);
            let mut attr_buf = vec![0usize; word_len];
            let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
            if unsafe {
                InitializeProcThreadAttributeList(attr_list, attr_count, 0, &mut attr_size)
            } == 0
            {
                return Err(wrap_win_setup(
                    spec.restrict_job,
                    "attr_list",
                    io::Error::last_os_error(),
                ));
            }
            let _attr_guard = AttrListGuard(attr_list);

            if unsafe {
                UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    handles.as_ptr().cast(),
                    handles.len() * std::mem::size_of::<HANDLE>(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                )
            } == 0
            {
                return Err(wrap_win_setup(
                    spec.restrict_job,
                    "attr_list",
                    io::Error::last_os_error(),
                ));
            }

            if spec.restrict_job
                && unsafe {
                    UpdateProcThreadAttribute(
                        attr_list,
                        0,
                        PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
                        (&mut mitigation as *mut u64).cast(),
                        std::mem::size_of::<u64>(),
                        std::ptr::null_mut(),
                        std::ptr::null(),
                    )
                } == 0
            {
                return Err(wrap_win_setup(
                    true,
                    "mitigation_policy",
                    io::Error::last_os_error(),
                ));
            }

            let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
            si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = h_stdin;
            si.StartupInfo.hStdOutput = h_stdout;
            si.StartupInfo.hStdError = h_stderr;
            si.lpAttributeList = attr_list;

            let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
            let creation_flags =
                CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;
            let app_ptr = app_wide.as_ref().map_or(std::ptr::null(), |w| w.as_ptr());
            let cwd_ptr = cwd_wide.as_ref().map_or(std::ptr::null(), |w| w.as_ptr());
            let ok = if let Some(ref token) = restricted_token {
                unsafe {
                    CreateProcessAsUserW(
                        token.0,
                        app_ptr,
                        cmd_line.as_mut_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        1,
                        creation_flags,
                        env_block.as_ptr().cast(),
                        cwd_ptr,
                        (&si as *const STARTUPINFOEXW).cast(),
                        &mut pi,
                    )
                }
            } else {
                unsafe {
                    CreateProcessW(
                        app_ptr,
                        cmd_line.as_mut_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        1,
                        creation_flags,
                        env_block.as_ptr().cast(),
                        cwd_ptr,
                        (&si as *const STARTUPINFOEXW).cast(),
                        &mut pi,
                    )
                }
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                if spec.restrict_job {
                    let missing_target = matches!(
                        err.raw_os_error().map(|c| c as u32),
                        Some(
                            ERROR_FILE_NOT_FOUND
                                | ERROR_PATH_NOT_FOUND
                                | ERROR_DIRECTORY
                                | ERROR_BAD_EXE_FORMAT
                        )
                    );
                    if missing_target {
                        return Err(err);
                    }
                    return Err(super::windows_sandbox::setup_failed(
                        "create_process_as_user",
                        err,
                    ));
                }
                return Err(err);
            }

            let pid = pi.dwProcessId;
            let guard = SuspendedProcessGuard {
                process: pi.hProcess,
                thread: pi.hThread,
                armed: true,
            };
            // Drop guards explicitly so `inherit_guard` and child stdio handles reset
            // and close strictly before `_lock` releases.
            drop(_attr_guard);
            drop(stderr_dup_guard);
            drop(stdout_dup_guard);
            drop(stdin_guard);
            drop(inherit_guard);
            drop(stderr_write_guard);
            drop(stdout_write_guard);
            (guard, pid)
        };

        // Close restricted token handle now that the kernel holds its reference on the
        // created process.
        drop(restricted_token);

        if unsafe { AssignProcessToJobObject(job_guard.0, pi_guard.process) } == 0 {
            let err = io::Error::last_os_error();
            return Err(wrap_win_setup(spec.restrict_job, "assign_job", err));
        }

        if spec.restrict_job {
            super::windows_sandbox::apply_job_ui_restrictions(job_guard.0)?;
        }

        if unsafe { ResumeThread(pi_guard.thread) } == u32::MAX {
            let err = io::Error::last_os_error();
            return Err(wrap_win_setup(spec.restrict_job, "resume_thread", err));
        }

        let process = pi_guard.disarm_take_process();
        drop(pi_guard);
        let job = job_guard.into_raw();
        let stdout = stdout_read_guard.map(|g| {
            let owned = unsafe { OwnedHandle::from_raw_handle(g.into_raw() as RawHandle) };
            std::process::ChildStdout::from(owned)
        });
        let stderr = stderr_read_guard.map(|g| {
            let owned = unsafe { OwnedHandle::from_raw_handle(g.into_raw() as RawHandle) };
            std::process::ChildStderr::from(owned)
        });

        Ok(Self {
            process,
            pid,
            job,
            stdout,
            stderr,
            status: None,
        })
    }

    pub fn spawn_with_inherit(
        cmd: &mut Command,
        inherit: &[&File],
        _foreground: bool,
        restrict_job: bool,
    ) -> io::Result<Self> {
        let args: Vec<&OsStr> = cmd.get_args().collect();
        let spec = WinSpawnSpec {
            program: cmd.get_program(),
            args,
            cwd: cmd.get_current_dir(),
            env: EnvSpec::InheritOverlay(cmd),
            inherit,
            stdio: crate::process::SupervisedStdio::InheritForeground,
            restrict_job,
        };
        Self::spawn_win(&spec)
    }

    pub fn id(&self) -> u32 {
        self.pid
    }

    pub fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.stderr.take()
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.status {
            return Ok(Some(status));
        }
        match unsafe { WaitForSingleObject(self.process, 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0u32;
                if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                let status = ExitStatus::from_raw(code);
                self.status = Some(status);
                Ok(Some(status))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.status {
            return Ok(status);
        }
        match unsafe { WaitForSingleObject(self.process, INFINITE) } {
            WAIT_OBJECT_0 => {
                let mut code = 0u32;
                if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                let status = ExitStatus::from_raw(code);
                self.status = Some(status);
                Ok(status)
            }
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Block until the child has exited.
    pub fn wait_exited(&mut self) -> io::Result<()> {
        self.wait().map(|_| ())
    }

    pub fn kill_tree(&mut self) -> io::Result<()> {
        if !self.job.is_null() && self.job != INVALID_HANDLE_VALUE {
            let ok = unsafe { TerminateJobObject(self.job, 1) };
            if ok != 0 {
                return Ok(());
            }
        }
        let ok = unsafe { TerminateProcess(self.process, 1) };
        if ok != 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
            && unsafe { WaitForSingleObject(self.process, 0) } == WAIT_OBJECT_0
        {
            return Ok(());
        }
        Err(err)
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
pub fn run_supervisor_if_requested() {
    crate::self_exe::self_exe();
}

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
    disk_space(path).map(|(available, _)| Some(available))
}

/// Total size of the volume holding `path`. `GetDiskFreeSpaceExW` reports the
/// caller's quota when per-user quotas are on.
pub fn total_bytes(path: &Path) -> io::Result<u64> {
    disk_space(path).map(|(_, total)| total)
}

/// Bytes of physical memory.
pub(crate) fn physical_memory() -> Option<u64> {
    let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    (ok != 0).then_some(status.ullTotalPhys)
}

/// `(available, total)` bytes for the caller on the volume holding `path`.
fn disk_space(path: &Path) -> io::Result<(u64, u64)> {
    let dir = if path.is_file() {
        path.parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    } else {
        path
    };
    let wide_path = wide(dir);
    let mut available: u64 = 0;
    let mut total: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide_path.as_ptr(),
            &mut available,
            &mut total,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        Ok((available, total))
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

/// Open `path` for reading; Windows has no FIFO in the file tree to wait for.
pub fn open_read_nonblocking(path: &Path) -> io::Result<std::fs::File> {
    std::fs::File::open(path)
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

/// True if signals only set the flag, so that waiting code has to poll it.
pub fn termination_flag_installed() -> bool {
    TERMINATION_ONCE.is_completed()
}

/// True once a console termination event arrived after
/// [`install_termination_flag`].
pub fn termination_requested() -> bool {
    TERMINATION.load(Ordering::SeqCst)
}

/// Detached Win32 child spawned with an isolated `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
pub struct WinDetachedChild {
    process: HANDLE,
    pid: u32,
}

// SAFETY: `WinDetachedChild` uniquely owns a Win32 process handle (`WaitForSingleObject`,
// `GetExitCodeProcess`, and `CloseHandle` are thread-safe kernel operations).
unsafe impl Send for WinDetachedChild {}

impl WinDetachedChild {
    pub fn id(&self) -> u32 {
        self.pid
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match unsafe { WaitForSingleObject(self.process, 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0u32;
                if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(ExitStatus::from_raw(code)))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }
}

impl Drop for WinDetachedChild {
    fn drop(&mut self) {
        if !self.process.is_null() && self.process != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.process);
            }
        }
    }
}

fn wide_units_checked(value: &OsStr) -> io::Result<Vec<u16>> {
    let units: Vec<u16> = value.encode_wide().collect();
    if units.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "nul byte in Windows command value",
        ));
    }
    Ok(units)
}

fn wide_checked(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut units = wide_units_checked(value)?;
    units.push(0);
    Ok(units)
}

fn push_win_arg(cmd: &mut Vec<u16>, arg: &OsStr, force_quote: bool) -> io::Result<()> {
    let units: Vec<u16> = arg.encode_wide().collect();
    if units.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "nul byte in Windows command argument",
        ));
    }
    let needs_quote = force_quote
        || units.is_empty()
        || units
            .iter()
            .any(|&u| u == b' ' as u16 || u == b'\t' as u16 || u == b'"' as u16);
    if !needs_quote {
        cmd.extend_from_slice(&units);
        return Ok(());
    }
    cmd.push(b'"' as u16);
    let mut backslashes = 0usize;
    for &u in &units {
        if u == b'\\' as u16 {
            backslashes += 1;
            cmd.push(u);
        } else if u == b'"' as u16 {
            for _ in 0..=backslashes {
                cmd.push(b'\\' as u16);
            }
            backslashes = 0;
            cmd.push(b'"' as u16);
        } else {
            backslashes = 0;
            cmd.push(u);
        }
    }
    for _ in 0..backslashes {
        cmd.push(b'\\' as u16);
    }
    cmd.push(b'"' as u16);
    Ok(())
}

fn build_win_command_line<'a>(
    program: &OsStr,
    args: impl Iterator<Item = &'a OsStr>,
) -> io::Result<Vec<u16>> {
    let mut cmd = Vec::new();
    push_win_arg(&mut cmd, program, false)?;
    for arg in args {
        cmd.push(b' ' as u16);
        push_win_arg(&mut cmd, arg, false)?;
    }
    cmd.push(0);
    Ok(cmd)
}

fn upper_utf16_ascii(units: &[u16]) -> Vec<u16> {
    units
        .iter()
        .map(|&u| {
            if (b'a' as u16..=b'z' as u16).contains(&u) {
                u - 32
            } else {
                u
            }
        })
        .collect()
}

fn is_valid_win_env_key(units: &[u16]) -> bool {
    !units.is_empty()
        && !units.contains(&0)
        && units != [b'=' as u16]
        && !units[1..].contains(&(b'=' as u16))
}

fn validate_env_key(key: &OsStr) -> io::Result<Vec<u16>> {
    let units: Vec<u16> = key.encode_wide().collect();
    if !is_valid_win_env_key(&units) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Windows environment variable name",
        ));
    }
    Ok(units)
}

fn validate_env_val(val: &OsStr) -> io::Result<Vec<u16>> {
    let units: Vec<u16> = val.encode_wide().collect();
    if units.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "nul byte in Windows environment variable value",
        ));
    }
    Ok(units)
}

fn encode_env_map(map: BTreeMap<Vec<u16>, (Vec<u16>, Vec<u16>)>) -> (Vec<u16>, Option<Vec<u16>>) {
    let path_key = upper_utf16_ascii(&"PATH".encode_utf16().collect::<Vec<u16>>());
    let child_path = map.get(&path_key).and_then(|(_, v)| {
        if v.is_empty() {
            None
        } else {
            let mut w = v.clone();
            w.push(0);
            Some(w)
        }
    });
    let mut block = Vec::new();
    for (_, (k, v)) in map {
        block.extend_from_slice(&k);
        block.push(b'=' as u16);
        block.extend_from_slice(&v);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    (block, child_path)
}

type WinEnvMap = BTreeMap<Vec<u16>, (Vec<u16>, Vec<u16>)>;

fn build_win_env_map_from(
    base: impl Iterator<Item = (OsString, OsString)>,
    command: &Command,
) -> io::Result<WinEnvMap> {
    let mut map: WinEnvMap = BTreeMap::new();
    for (k, v) in base {
        let k_units: Vec<u16> = k.encode_wide().collect();
        if !is_valid_win_env_key(&k_units) {
            continue;
        }
        let v_units: Vec<u16> = v.encode_wide().collect();
        if v_units.contains(&0) {
            continue;
        }
        map.insert(upper_utf16_ascii(&k_units), (k_units, v_units));
    }
    for (k, v) in command.get_envs() {
        let k_units = validate_env_key(k)?;
        let upper = upper_utf16_ascii(&k_units);
        match v {
            Some(val) => {
                let v_units = validate_env_val(val)?;
                map.insert(upper, (k_units, v_units));
            }
            None => {
                map.remove(&upper);
            }
        }
    }
    Ok(map)
}

/// Return true if stdout's pipe or socket has closed on the reader side.
pub fn stdout_closed() -> bool {
    false
}

#[cfg(test)]
fn build_win_env_block_from(
    base: impl Iterator<Item = (OsString, OsString)>,
    command: &Command,
) -> io::Result<Vec<u16>> {
    let map = build_win_env_map_from(base, command)?;
    Ok(encode_env_map(map).0)
}

fn build_win_env_block(command: &Command) -> io::Result<Vec<u16>> {
    let map = build_win_env_map_from(std::env::vars_os(), command)?;
    Ok(encode_env_map(map).0)
}

fn build_env_block_and_path(env: &EnvSpec<'_>) -> io::Result<(Vec<u16>, Option<Vec<u16>>, bool)> {
    match env {
        EnvSpec::Exact(exact) => {
            let mut map: BTreeMap<Vec<u16>, (Vec<u16>, Vec<u16>)> = BTreeMap::new();
            for (k, v) in *exact {
                let k_units = validate_env_key(OsStr::new(k))?;
                let v_units = validate_env_val(OsStr::new(v))?;
                map.insert(upper_utf16_ascii(&k_units), (k_units, v_units));
            }
            let (block, child_path) = encode_env_map(map);
            Ok((block, child_path, true))
        }
        EnvSpec::InheritOverlay(command) => {
            let map = build_win_env_map_from(std::env::vars_os(), command)?;
            let (block, child_path) = encode_env_map(map);
            Ok((block, child_path, false))
        }
    }
}

fn search_path_one(
    search_path: Option<&[u16]>,
    file_name: &[u16],
    ext: Option<&[u16]>,
) -> io::Result<Option<PathBuf>> {
    const MAX_WIN_PATH_UNITS: usize = 32_768;

    let path_ptr = search_path.map_or(std::ptr::null(), |s| s.as_ptr());
    let ext_ptr = ext.map_or(std::ptr::null(), |s| s.as_ptr());
    let needed = unsafe {
        SearchPathW(
            path_ptr,
            file_name.as_ptr(),
            ext_ptr,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if needed == 0 {
        return Ok(None);
    }
    if (needed as usize) > MAX_WIN_PATH_UNITS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "resolved executable path exceeds 32768 UTF-16 units",
        ));
    }
    let mut buf = vec![0u16; needed as usize];
    let written = unsafe {
        SearchPathW(
            path_ptr,
            file_name.as_ptr(),
            ext_ptr,
            buf.len() as u32,
            buf.as_mut_ptr(),
            std::ptr::null_mut(),
        )
    };
    if written == 0 || (written as usize) >= buf.len() {
        return Ok(None);
    }
    buf.truncate(written as usize);
    Ok(Some(PathBuf::from(OsString::from_wide(&buf))))
}

fn search_bare(search_path: Option<&[u16]>, program: &OsStr) -> io::Result<Option<PathBuf>> {
    let prog_nul = wide_checked(program)?;
    for ext in [".exe", ".cmd", ".bat"] {
        let ext_nul = wide_str(ext);
        if let Some(found) = search_path_one(search_path, &prog_nul, Some(&ext_nul))?
            && std::fs::metadata(&found).is_ok_and(|m| m.is_file())
        {
            return Ok(Some(found));
        }
    }
    let text = program.to_string_lossy();
    if text.contains('.') && !text.ends_with(['.', ' ']) {
        let lower = text.to_ascii_lowercase();
        if !lower.ends_with(".exe") && !lower.ends_with(".cmd") && !lower.ends_with(".bat") {
            for ext in [".exe", ".cmd", ".bat"] {
                let mut candidate = program.to_os_string();
                candidate.push(ext);
                let cand_nul = wide_checked(&candidate)?;
                if let Some(found) = search_path_one(search_path, &cand_nul, None)?
                    && std::fs::metadata(&found).is_ok_and(|m| m.is_file())
                {
                    return Ok(Some(found));
                }
            }
        }
    }
    Ok(None)
}

fn probe_candidate_path(candidate: &Path) -> Option<PathBuf> {
    if std::fs::metadata(candidate).is_ok_and(|m| m.is_file()) {
        return Some(candidate.to_path_buf());
    }
    let has_ext = candidate.extension().is_some_and(|e| !e.is_empty());
    if !has_ext {
        for ext in [".exe", ".cmd", ".bat"] {
            let mut os = candidate.as_os_str().to_os_string();
            os.push(ext);
            let with_ext = PathBuf::from(os);
            if std::fs::metadata(&with_ext).is_ok_and(|m| m.is_file()) {
                return Some(with_ext);
            }
        }
    }
    None
}

fn resolve_win_launch(
    program: &OsStr,
    args: &[&OsStr],
    cwd: Option<&Path>,
    child_path: Option<&[u16]>,
    is_exact: bool,
) -> io::Result<(Option<Vec<u16>>, Vec<u16>)> {
    let prog_units = wide_units_checked(program)?;
    if prog_units.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty Windows executable path",
        ));
    }
    let has_sep_or_drive = prog_units
        .iter()
        .any(|&u| u == b'\\' as u16 || u == b'/' as u16 || u == b':' as u16);

    let resolved: Option<PathBuf> = if has_sep_or_drive {
        let raw_path = Path::new(program);
        let has_prefix = matches!(
            raw_path.components().next(),
            Some(std::path::Component::Prefix(_))
        );
        let candidate = if raw_path.is_relative() && !has_prefix {
            match cwd {
                Some(dir) if !dir.as_os_str().is_empty() => dir.join(raw_path),
                _ => raw_path.to_path_buf(),
            }
        } else {
            raw_path.to_path_buf()
        };
        if let Some(found) = probe_candidate_path(&candidate) {
            Some(found)
        } else if super::windows_sandbox::is_batch_script(&candidate) {
            return Err(io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND as i32));
        } else {
            Some(candidate)
        }
    } else if is_exact {
        let Some(cp) = child_path else {
            return Err(io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND as i32));
        };
        let Some(found) = search_bare(Some(cp), program)? else {
            return Err(io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND as i32));
        };
        Some(found)
    } else {
        let mut found = match child_path {
            Some(cp) => search_bare(Some(cp), program)?,
            None => None,
        };
        if found.is_none() {
            found = search_bare(None, program)?;
        }
        if found.is_none() && super::windows_sandbox::is_batch_script(Path::new(program)) {
            return Err(io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND as i32));
        }
        found
    };

    let target = resolved.as_deref().unwrap_or_else(|| Path::new(program));
    if super::windows_sandbox::is_batch_script(target) {
        let cmd_exe = super::windows_sandbox::resolve_cmd_exe()?;
        let app_wide = Some(wide_checked(cmd_exe.as_os_str())?);
        let script_units = wide_units_checked(target.as_os_str())?;
        let arg_units: Vec<Vec<u16>> = args
            .iter()
            .map(|arg| wide_units_checked(arg))
            .collect::<io::Result<_>>()?;
        let cmd_line = super::windows_sandbox::make_bat_command_line(&script_units, &arg_units)?;
        Ok((app_wide, cmd_line))
    } else {
        let app_wide = resolved
            .as_deref()
            .map(|p| wide_checked(p.as_os_str()))
            .transpose()?;
        let cmd_line = build_win_command_line(program, args.iter().copied())?;
        Ok((app_wide, cmd_line))
    }
}

/// Spawn `command` detached (`CREATE_NO_WINDOW | DETACHED_PROCESS`) with
/// NUL stdio and `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` restricted strictly to NUL,
/// preventing inheritance of any caller stdout/stderr or pipe handles.
pub fn spawn_detached(command: &Command) -> io::Result<WinDetachedChild> {
    let mut cmd_line = build_win_command_line(command.get_program(), command.get_args())?;
    let env_block = build_win_env_block(command)?;
    let cwd_wide = match command.get_current_dir() {
        Some(dir) => {
            let units: Vec<u16> = dir.as_os_str().encode_wide().collect();
            if units.contains(&0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "nul byte in Windows current_dir",
                ));
            }
            let mut w = units;
            w.push(0);
            Some(w)
        }
        None => None,
    };
    let prog_units: Vec<u16> = command.get_program().encode_wide().collect();
    let app_wide = if prog_units
        .iter()
        .any(|&c| c == b'\\' as u16 || c == b'/' as u16)
    {
        let mut w = prog_units;
        w.push(0);
        Some(w)
    } else {
        None
    };

    let _lock = SPAWN_INHERIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let nul_name = wide_str(r"\\.\NUL");
    let nul_sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let nul_handle = unsafe {
        CreateFileW(
            nul_name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &nul_sa,
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if nul_handle == INVALID_HANDLE_VALUE || nul_handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let nul_guard = HandleGuard(nul_handle);
    let handles: [HANDLE; 1] = [nul_guard.0];

    let mut attr_size: usize = 0;
    let ok =
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size) };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(err);
        }
    }
    let word_len = attr_size.div_ceil(std::mem::size_of::<usize>()).max(1);
    let mut attr_buf = vec![0usize; word_len];
    let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _attr_guard = AttrListGuard(attr_list);
    if unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            handles.as_ptr().cast(),
            std::mem::size_of::<HANDLE>(),
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = nul_guard.0;
    si.StartupInfo.hStdOutput = nul_guard.0;
    si.StartupInfo.hStdError = nul_guard.0;
    si.lpAttributeList = attr_list;

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let flags = CREATE_NO_WINDOW
        | DETACHED_PROCESS
        | CREATE_UNICODE_ENVIRONMENT
        | EXTENDED_STARTUPINFO_PRESENT;
    let ok = unsafe {
        CreateProcessW(
            app_wide.as_ref().map_or(std::ptr::null(), |w| w.as_ptr()),
            cmd_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            flags,
            env_block.as_ptr().cast(),
            cwd_wide.as_ref().map_or(std::ptr::null(), |w| w.as_ptr()),
            (&si as *const STARTUPINFOEXW).cast(),
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if !pi.hThread.is_null() && pi.hThread != INVALID_HANDLE_VALUE {
        unsafe {
            CloseHandle(pi.hThread);
        }
    }
    Ok(WinDetachedChild {
        process: pi.hProcess,
        pid: pi.dwProcessId,
    })
}

const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
const PIPE_BUFFER_SIZE: u32 = 64 * 1024;
const FIRST_PIPE_RETRY_CAP: Duration = Duration::from_millis(250);
const FIRST_PIPE_RETRY_SLICE: Duration = Duration::from_millis(10);
const PIPE_BUSY_CAP: Duration = Duration::from_secs(5);
const PIPE_BUSY_SLICE_MS: u32 = 50;

struct SidBuf(Vec<u32>);

impl SidBuf {
    fn as_psid(&self) -> PSID {
        self.0.as_ptr() as PSID
    }
}

fn current_process_token_user() -> io::Result<SidBuf> {
    let mut token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let _token_guard = HandleGuard(token);

    let mut needed: u32 = 0;
    let ok = unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    if ok != 0 {
        return Err(io::Error::other(
            "GetTokenInformation unexpectedly succeeded with zero buffer",
        ));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
        return Err(err);
    }

    let byte_len =
        usize::try_from(needed).map_err(|_| io::Error::other("token user size overflow"))?;
    let word_len = byte_len.div_ceil(std::mem::size_of::<usize>()).max(1);
    let mut buf = vec![0usize; word_len];
    let buf_bytes = (word_len * std::mem::size_of::<usize>()) as u32;
    let mut returned: u32 = 0;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            buf_bytes,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let sid = token_user.User.Sid;
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(io::Error::other("process token user SID is invalid"));
    }
    let sid_len = unsafe { GetLengthSid(sid) } as usize;
    let mut sid_words = vec![0u32; sid_len.div_ceil(std::mem::size_of::<u32>()).max(1)];
    unsafe {
        std::ptr::copy_nonoverlapping(
            sid.cast::<u8>(),
            sid_words.as_mut_ptr().cast::<u8>(),
            sid_len,
        );
    }
    Ok(SidBuf(sid_words))
}

struct PipeSecurity {
    _owner_sid: SidBuf,
    _acl_buf: Vec<u32>,
    sd: Box<SECURITY_DESCRIPTOR>,
}

// SAFETY: `PipeSecurity` owns its SID, ACL, and heap-pinned `SECURITY_DESCRIPTOR`
// and never mutates them after construction.
unsafe impl Send for PipeSecurity {}
// SAFETY: Shared references only construct `SECURITY_ATTRIBUTES` pointing at the
// immutable `SECURITY_DESCRIPTOR`.
unsafe impl Sync for PipeSecurity {}

impl PipeSecurity {
    fn current_user() -> io::Result<Self> {
        let owner_sid = current_process_token_user()?;
        let sid_len = unsafe { GetLengthSid(owner_sid.as_psid()) } as usize;
        let acl_bytes = std::mem::size_of::<ACL>() + std::mem::size_of::<ACCESS_ALLOWED_ACE>()
            - std::mem::size_of::<u32>()
            + sid_len;
        let word_count = acl_bytes.div_ceil(std::mem::size_of::<u32>());
        let mut acl_buf = vec![0u32; word_count];
        let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();
        let acl_size = (word_count * std::mem::size_of::<u32>()) as u32;

        if unsafe { InitializeAcl(acl_ptr, acl_size, ACL_REVISION) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            AddAccessAllowedAce(
                acl_ptr,
                ACL_REVISION,
                GENERIC_READ | GENERIC_WRITE,
                owner_sid.as_psid(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }

        let mut sd: Box<SECURITY_DESCRIPTOR> = Box::new(unsafe { std::mem::zeroed() });
        let sd_ptr: PSECURITY_DESCRIPTOR = (&mut *sd as *mut SECURITY_DESCRIPTOR).cast();
        if unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { SetSecurityDescriptorOwner(sd_ptr, owner_sid.as_psid(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            _owner_sid: owner_sid,
            _acl_buf: acl_buf,
            sd,
        })
    }

    fn security_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&*self.sd as *const SECURITY_DESCRIPTOR)
                as *mut core::ffi::c_void,
            bInheritHandle: 0,
        }
    }
}

impl std::fmt::Debug for PipeSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipeSecurity").finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct EventHandle(HANDLE);

// SAFETY: Win32 event handles are kernel objects valid across threads and closed
// solely on Drop.
unsafe impl Send for EventHandle {}

impl EventHandle {
    fn new_manual_reset() -> io::Result<Self> {
        let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for EventHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[derive(Debug)]
struct WinPipeInner(HANDLE);

// SAFETY: Overlapped named pipe handles allow concurrent `ReadFile`/`WriteFile`
// across threads and are closed once when the last `Arc` drops.
unsafe impl Send for WinPipeInner {}
// SAFETY: Concurrent overlapped I/O on a shared pipe handle uses per-call
// `OVERLAPPED` and event allocations with no shared mutable userspace state.
unsafe impl Sync for WinPipeInner {}

impl Drop for WinPipeInner {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct PendingAccept {
    pipe: Option<WinPipeInner>,
    ov: Box<OVERLAPPED>,
    event: EventHandle,
    io_pending: bool,
    connected_immediately: bool,
}

// SAFETY: `PendingAccept` uniquely owns its pipe, `OVERLAPPED`, and event handle
// and accesses them only via `&mut self` or `Drop`.
unsafe impl Send for PendingAccept {}

impl std::fmt::Debug for PendingAccept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingAccept")
            .field("io_pending", &self.io_pending)
            .field("connected_immediately", &self.connected_immediately)
            .finish_non_exhaustive()
    }
}

impl PendingAccept {
    fn arm(pipe: WinPipeInner) -> io::Result<Self> {
        let event = EventHandle::new_manual_reset()?;
        let mut ov = new_overlapped(event.0);
        let ok = unsafe { ConnectNamedPipe(pipe.0, &mut *ov) };
        let (io_pending, connected_immediately) = if ok != 0 {
            (false, true)
        } else {
            match unsafe { GetLastError() } {
                ERROR_IO_PENDING => (true, false),
                ERROR_PIPE_CONNECTED => (false, true),
                _ => return Err(io::Error::last_os_error()),
            }
        };
        Ok(Self {
            pipe: Some(pipe),
            ov,
            event,
            io_pending,
            connected_immediately,
        })
    }

    fn into_pipe(mut self) -> WinPipeInner {
        self.io_pending = false;
        self.pipe.take().expect("PendingAccept pipe taken once")
    }
}

impl Drop for PendingAccept {
    fn drop(&mut self) {
        if let Some(ref pipe) = self.pipe
            && self.io_pending
        {
            let ptr: *const OVERLAPPED = &*self.ov;
            unsafe {
                let _ = CancelIoEx(pipe.0, ptr);
                let mut transferred = 0u32;
                let _ = GetOverlappedResult(pipe.0, ptr, &mut transferred, 1);
            }
            self.io_pending = false;
        }
    }
}

#[derive(Debug)]
pub struct WinIpcListener {
    wide_name: Vec<u16>,
    security: PipeSecurity,
    pending: Option<PendingAccept>,
}

impl WinIpcListener {
    pub fn bind(endpoint: &crate::ipc::IpcEndpoint) -> io::Result<Self> {
        let name = match endpoint {
            crate::ipc::IpcEndpoint::NamedPipe(name) => name,
            crate::ipc::IpcEndpoint::UnixSocket(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unix sockets are not supported on Windows",
                ));
            }
        };
        if name.is_empty() || name.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Windows named pipe path",
            ));
        }
        let wide_name = wide_str(name);
        let security = PipeSecurity::current_user()?;
        let start = Instant::now();
        let handle = loop {
            let sa = security.security_attributes();
            let handle = unsafe {
                CreateNamedPipeW(
                    wide_name.as_ptr(),
                    FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    PIPE_BUFFER_SIZE,
                    PIPE_BUFFER_SIZE,
                    0,
                    &sa,
                )
            };
            if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
                break handle;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                if start.elapsed() < FIRST_PIPE_RETRY_CAP {
                    std::thread::sleep(FIRST_PIPE_RETRY_SLICE);
                    continue;
                }
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("named pipe already exists or is squatted: {name}"),
                ));
            }
            return Err(err);
        };
        let pending = PendingAccept::arm(WinPipeInner(handle))?;
        Ok(Self {
            wide_name,
            security,
            pending: Some(pending),
        })
    }

    fn create_and_arm_replacement(&self) -> io::Result<PendingAccept> {
        let sa = self.security.security_attributes();
        let handle = unsafe {
            CreateNamedPipeW(
                self.wide_name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER_SIZE,
                PIPE_BUFFER_SIZE,
                0,
                &sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        PendingAccept::arm(WinPipeInner(handle))
    }

    pub fn accept_timeout(&mut self, timeout: Duration) -> io::Result<Option<WinIpcStream>> {
        if self.pending.is_none() {
            self.pending = Some(self.create_and_arm_replacement()?);
        }
        let pending = self.pending.as_mut().expect("pending initialized above");
        if !pending.connected_immediately {
            let wait_ms = if timeout.is_zero() {
                0
            } else {
                timeout.as_millis().clamp(1, u128::from(u32::MAX - 1)) as u32
            };
            let status = unsafe { WaitForSingleObject(pending.event.0, wait_ms) };
            match status {
                WAIT_OBJECT_0 => {
                    let pipe_handle = pending.pipe.as_ref().expect("pipe present").0;
                    let ptr: *const OVERLAPPED = &*pending.ov;
                    let mut transferred = 0u32;
                    let ok = unsafe { GetOverlappedResult(pipe_handle, ptr, &mut transferred, 1) };
                    pending.io_pending = false;
                    if ok == 0 {
                        let err = io::Error::last_os_error();
                        self.pending = None;
                        self.pending = Some(self.create_and_arm_replacement()?);
                        if matches!(
                            err.raw_os_error().map(|c| c as u32),
                            Some(ERROR_NO_DATA | ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED)
                        ) {
                            return Ok(None);
                        }
                        return Err(err);
                    }
                }
                WAIT_TIMEOUT => return Ok(None),
                _ => return Err(io::Error::last_os_error()),
            }
        }

        let accepted = self.pending.take().expect("pending present");
        let pipe = accepted.into_pipe();
        self.pending = Some(self.create_and_arm_replacement()?);
        Ok(Some(WinIpcStream {
            pipe: Arc::new(pipe),
            read_timeout: None,
        }))
    }
}

struct LocalSdGuard(PSECURITY_DESCRIPTOR);

impl Drop for LocalSdGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

fn verify_pipe_owner_against(handle: HANDLE, expected_sid: &SidBuf) -> io::Result<()> {
    let mut owner_sid: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let code = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    let _sd_guard = LocalSdGuard(sd);
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    if owner_sid.is_null() || unsafe { IsValidSid(owner_sid) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "daemon.peer_mismatch: named pipe owner SID is invalid",
        ));
    }
    if unsafe { EqualSid(owner_sid, expected_sid.as_psid()) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "daemon.peer_mismatch: named pipe owner SID does not match current user",
        ));
    }
    Ok(())
}

fn verify_pipe_owner(handle: HANDLE) -> io::Result<()> {
    let self_sid = current_process_token_user()?;
    verify_pipe_owner_against(handle, &self_sid)
}

fn map_read_error(err: io::Error) -> io::Result<usize> {
    match err.raw_os_error().map(|c| c as u32) {
        Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED) => Ok(0),
        Some(ERROR_OPERATION_ABORTED) => Err(io::Error::new(io::ErrorKind::TimedOut, err)),
        _ => Err(err),
    }
}

fn map_write_error(err: io::Error) -> io::Error {
    match err.raw_os_error().map(|c| c as u32) {
        Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED) => {
            io::Error::new(io::ErrorKind::BrokenPipe, err)
        }
        Some(ERROR_OPERATION_ABORTED) => io::Error::new(io::ErrorKind::TimedOut, err),
        _ => err,
    }
}

#[derive(Debug)]
pub struct WinIpcStream {
    pipe: Arc<WinPipeInner>,
    read_timeout: Option<Duration>,
}

impl WinIpcStream {
    pub fn connect(endpoint: &crate::ipc::IpcEndpoint) -> io::Result<Self> {
        let name = match endpoint {
            crate::ipc::IpcEndpoint::NamedPipe(name) => name,
            crate::ipc::IpcEndpoint::UnixSocket(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unix sockets are not supported on Windows",
                ));
            }
        };
        if name.is_empty() || name.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Windows named pipe path",
            ));
        }
        let wide_name = wide_str(name);
        let start = Instant::now();
        let handle = loop {
            let handle = unsafe {
                CreateFileW(
                    wide_name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_NONE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    std::ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
                break handle;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) {
                let elapsed = start.elapsed();
                if elapsed >= PIPE_BUSY_CAP {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("named pipe busy timeout: {name}"),
                    ));
                }
                let slice_ms = PIPE_BUSY_CAP
                    .saturating_sub(elapsed)
                    .as_millis()
                    .clamp(1, u128::from(PIPE_BUSY_SLICE_MS)) as u32;
                let wait_ok = unsafe { WaitNamedPipeW(wide_name.as_ptr(), slice_ms) };
                if wait_ok == 0 {
                    let wait_err = io::Error::last_os_error();
                    if wait_err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
                        return Err(wait_err);
                    }
                }
                continue;
            }
            return Err(err);
        };
        let pipe = WinPipeInner(handle);
        verify_pipe_owner(pipe.0)?;
        Ok(Self {
            pipe: Arc::new(pipe),
            read_timeout: None,
        })
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            pipe: Arc::clone(&self.pipe),
            read_timeout: self.read_timeout,
        })
    }

    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout = timeout;
        Ok(())
    }

    pub fn pair() -> io::Result<(Self, Self)> {
        static PAIR_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = PAIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let rand = crate::hex(&random_16()?);
        let endpoint = crate::ipc::IpcEndpoint::NamedPipe(format!(
            r"\\.\pipe\xqua-pair-{}-{seq}-{rand}",
            std::process::id()
        ));
        let mut listener = WinIpcListener::bind(&endpoint)?;
        let client = Self::connect(&endpoint)?;
        let server = listener
            .accept_timeout(Duration::from_secs(5))?
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "pipe pair accept timed out"))?;
        Ok((client, server))
    }
}

impl io::Read for WinIpcStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let to_read = buf.len().min(i32::MAX as usize) as u32;
        let event = EventHandle::new_manual_reset()?;
        let mut ov = new_overlapped(event.0);
        let mut bytes_read = 0u32;
        let ok = unsafe {
            ReadFile(
                self.pipe.0,
                buf.as_mut_ptr(),
                to_read,
                &mut bytes_read,
                &mut *ov,
            )
        };
        if ok != 0 {
            return Ok(bytes_read as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
            return map_read_error(err);
        }

        let wait_ms = match self.read_timeout {
            None => INFINITE,
            Some(d) if d.is_zero() => 0,
            Some(d) => d.as_millis().clamp(1, u128::from(u32::MAX - 1)) as u32,
        };
        let status = unsafe { WaitForSingleObject(event.0, wait_ms) };
        let ptr: *const OVERLAPPED = &*ov;
        match status {
            WAIT_OBJECT_0 => {
                let mut n = 0u32;
                let done = unsafe { GetOverlappedResult(self.pipe.0, ptr, &mut n, 1) };
                if done != 0 {
                    Ok(n as usize)
                } else {
                    map_read_error(io::Error::last_os_error())
                }
            }
            WAIT_TIMEOUT => {
                unsafe {
                    let _ = CancelIoEx(self.pipe.0, ptr);
                }
                let mut n = 0u32;
                let done = unsafe { GetOverlappedResult(self.pipe.0, ptr, &mut n, 1) };
                if done != 0 {
                    Ok(n as usize)
                } else {
                    map_read_error(io::Error::last_os_error())
                }
            }
            _ => {
                let wait_err = io::Error::last_os_error();
                unsafe {
                    let _ = CancelIoEx(self.pipe.0, ptr);
                    let mut n = 0u32;
                    let _ = GetOverlappedResult(self.pipe.0, ptr, &mut n, 1);
                }
                Err(wait_err)
            }
        }
    }
}

impl io::Write for WinIpcStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let to_write = buf.len().min(i32::MAX as usize) as u32;
        let event = EventHandle::new_manual_reset()?;
        let mut ov = new_overlapped(event.0);
        let mut written = 0u32;
        let ok = unsafe { WriteFile(self.pipe.0, buf.as_ptr(), to_write, &mut written, &mut *ov) };
        if ok != 0 {
            return Ok(written as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
            return Err(map_write_error(err));
        }

        let status = unsafe { WaitForSingleObject(event.0, INFINITE) };
        let ptr: *const OVERLAPPED = &*ov;
        match status {
            WAIT_OBJECT_0 => {
                let mut n = 0u32;
                let done = unsafe { GetOverlappedResult(self.pipe.0, ptr, &mut n, 1) };
                if done != 0 {
                    Ok(n as usize)
                } else {
                    Err(map_write_error(io::Error::last_os_error()))
                }
            }
            _ => {
                let wait_err = io::Error::last_os_error();
                unsafe {
                    let _ = CancelIoEx(self.pipe.0, ptr);
                    let mut n = 0u32;
                    let _ = GetOverlappedResult(self.pipe.0, ptr, &mut n, 1);
                }
                Err(wait_err)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub type LocalIpcListener = WinIpcListener;
pub type LocalIpcStream = WinIpcStream;

/// Stub on Windows; `MappedBytes::open` reads into an owned buffer so open
/// mapping handles never block `replace_file` renames.
pub struct SysMappedBytes;

impl SysMappedBytes {
    pub fn as_slice(&self) -> &[u8] {
        &[]
    }
}

pub fn mmap_read_only(_path: &Path) -> io::Result<Option<SysMappedBytes>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Foundation::GetHandleInformation;

    use super::*;

    #[test]
    fn test_pipe_owner_verification_rejects_mismatch() {
        let rand = crate::hex(&random_16().expect("random_16"));
        let ep = crate::ipc::IpcEndpoint::NamedPipe(format!(
            r"\\.\pipe\xqua-owner-test-{}-{rand}",
            std::process::id()
        ));
        let _listener = WinIpcListener::bind(&ep).expect("bind");
        let stream = WinIpcStream::connect(&ep).expect("connect");

        verify_pipe_owner(stream.pipe.0).expect("own sid matches");

        // Synthetic valid SID (S-1-99-42) that cannot match any real process user.
        let fake_bytes: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 99, 42, 0, 0, 0];
        let mut fake_words = [0u32; 3];
        unsafe {
            std::ptr::copy_nonoverlapping(
                fake_bytes.as_ptr(),
                fake_words.as_mut_ptr().cast::<u8>(),
                fake_bytes.len(),
            );
        }
        let fake_sid = SidBuf(fake_words.to_vec());
        let err = verify_pipe_owner_against(stream.pipe.0, &fake_sid)
            .expect_err("mismatched sid must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    fn utf16_to_string(units: &[u16]) -> String {
        let trimmed = units.strip_suffix(&[0]).unwrap_or(units);
        String::from_utf16_lossy(trimmed)
    }

    #[test]
    fn test_win_command_line_quoting() {
        let cmd = build_win_command_line(
            OsStr::new(r"C:\Program Files\xqua\xqua.exe"),
            [
                OsStr::new("simple"),
                OsStr::new(""),
                OsStr::new("has space"),
                OsStr::new(r#"with "quotes" and \"#),
                OsStr::new(r"trailing\"),
                OsStr::new(r"trailing space\"),
            ]
            .into_iter(),
        )
        .expect("command line");
        assert_eq!(
            utf16_to_string(&cmd),
            r#""C:\Program Files\xqua\xqua.exe" simple "" "has space" "with \"quotes\" and \\" trailing\ "trailing space\\""#
        );
    }

    #[test]
    fn test_win_env_block_case_insensitive_and_sorted() {
        let mut cmd = Command::new("cmd.exe");
        cmd.env("Path", r"D:\custom");
        cmd.env_remove("DROP_ME");
        cmd.env("aaa", "first");
        let base = vec![
            (OsString::from("PATH"), OsString::from(r"C:\Windows")),
            (OsString::from("drop_me"), OsString::from("gone")),
            (OsString::from("ZZZ"), OsString::from("last")),
        ];
        let block = build_win_env_block_from(base.into_iter(), &cmd).expect("env block");
        assert!(block.ends_with(&[0, 0]));
        let body = &block[..block.len() - 2];
        let entries: Vec<String> = body
            .split(|&u| u == 0)
            .map(String::from_utf16_lossy)
            .collect();
        assert_eq!(
            entries,
            vec![
                "aaa=first".to_string(),
                r"Path=D:\custom".to_string(),
                "ZZZ=last".to_string(),
            ]
        );

        let mut exact = BTreeMap::new();
        exact.insert("=C:".to_string(), r"C:\work".to_string());
        exact.insert("FOO".to_string(), "bar".to_string());
        let (exact_block, _, is_exact) =
            build_env_block_and_path(&EnvSpec::Exact(&exact)).expect("exact drive-cwd key");
        assert!(is_exact);
        let exact_entries: Vec<String> = exact_block[..exact_block.len() - 2]
            .split(|&u| u == 0)
            .map(String::from_utf16_lossy)
            .collect();
        assert_eq!(
            exact_entries,
            vec![r"=C:=C:\work".to_string(), "FOO=bar".to_string()]
        );

        for bad in ["", "=", "A=B"] {
            let mut bad_map = BTreeMap::new();
            bad_map.insert(bad.to_string(), "v".to_string());
            let err = build_env_block_and_path(&EnvSpec::Exact(&bad_map))
                .expect_err("invalid key must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "key={bad:?}");
        }
    }

    #[test]
    fn test_spawn_detached_runs_without_leaking_handles() {
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", "exit", "0"]);
        let mut child = spawn_detached(&cmd).expect("spawn_detached");
        assert!(child.id() != 0);
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "detached child did not exit within 5 s"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "unexpected exit status: {status}");
    }

    fn assert_restricted_child_security_invariants() {
        use windows_sys::Win32::{
            Security::{
                CheckTokenMembership, CreateWellKnownSid, LUID_AND_ATTRIBUTES,
                LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, SECURITY_MAX_SID_SIZE,
                TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES, TokenIntegrityLevel, TokenPrivileges,
                WinBuiltinAdministratorsSid,
            },
            System::{
                JobObjects::IsProcessInJob,
                SystemServices::{
                    PROCESS_MITIGATION_ASLR_POLICY,
                    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY,
                },
                Threading::{
                    GetProcessMitigationPolicy, ProcessASLRPolicy,
                    ProcessExtensionPointDisablePolicy,
                },
            },
        };

        let mut token: HANDLE = std::ptr::null_mut();
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) },
            0,
            "OpenProcessToken failed: {}",
            io::Error::last_os_error()
        );
        let token_guard = HandleGuard(token);

        let elev = super::super::windows_sandbox::query_token_elevation(token_guard.0, "test_elev")
            .expect("TokenElevation");
        assert_eq!(
            elev.TokenIsElevated, 0,
            "restricted child must not be elevated"
        );

        const SID_WORDS: usize =
            (SECURITY_MAX_SID_SIZE as usize).div_ceil(std::mem::size_of::<u32>());
        let mut admin_sid = [0u32; SID_WORDS];
        let mut admin_sid_len = (admin_sid.len() * std::mem::size_of::<u32>()) as u32;
        assert_ne!(
            unsafe {
                CreateWellKnownSid(
                    WinBuiltinAdministratorsSid,
                    std::ptr::null_mut(),
                    admin_sid.as_mut_ptr().cast(),
                    &mut admin_sid_len,
                )
            },
            0
        );
        let mut is_admin: i32 = 1;
        assert_ne!(
            unsafe {
                CheckTokenMembership(
                    std::ptr::null_mut(),
                    admin_sid.as_mut_ptr().cast(),
                    &mut is_admin,
                )
            },
            0
        );
        assert_eq!(is_admin, 0, "Administrators group must not be enabled");

        let (il_buf, il_len) = super::super::windows_sandbox::query_token_info(
            token_guard.0,
            TokenIntegrityLevel,
            "test_il",
        )
        .expect("TokenIntegrityLevel");
        assert!(il_len >= std::mem::size_of::<TOKEN_MANDATORY_LABEL>());
        let label =
            unsafe { std::ptr::read_unaligned(il_buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()) };
        let il_sid = label.Label.Sid;
        assert!(!il_sid.is_null() && unsafe { IsValidSid(il_sid) } != 0);
        let sub_count = unsafe { *windows_sys::Win32::Security::GetSidSubAuthorityCount(il_sid) };
        assert!(sub_count >= 1);
        let rid = unsafe {
            *windows_sys::Win32::Security::GetSidSubAuthority(il_sid, u32::from(sub_count - 1))
        };
        assert!(
            rid <= super::super::windows_sandbox::MEDIUM_INTEGRITY_RID,
            "integrity RID {rid:#x} exceeds Medium"
        );

        let mut change_notify_luid = windows_sys::Win32::Foundation::LUID {
            LowPart: 0,
            HighPart: 0,
        };
        let priv_name = wide_str("SeChangeNotifyPrivilege");
        assert_ne!(
            unsafe {
                LookupPrivilegeValueW(
                    std::ptr::null(),
                    priv_name.as_ptr(),
                    &mut change_notify_luid,
                )
            },
            0
        );
        let (priv_buf, priv_len) = super::super::windows_sandbox::query_token_info(
            token_guard.0,
            TokenPrivileges,
            "test_privs",
        )
        .expect("TokenPrivileges");
        let priv_offset = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
        assert!(priv_len >= std::mem::size_of::<u32>());
        let priv_count =
            unsafe { std::ptr::read_unaligned(priv_buf.as_ptr().cast::<u32>()) } as usize;
        assert!(priv_len >= priv_offset + priv_count * std::mem::size_of::<LUID_AND_ATTRIBUTES>());
        let base_ptr = unsafe {
            priv_buf
                .as_ptr()
                .cast::<u8>()
                .add(priv_offset)
                .cast::<LUID_AND_ATTRIBUTES>()
        };
        for i in 0..priv_count {
            let entry = unsafe { base_ptr.add(i).read_unaligned() };
            if (entry.Attributes & SE_PRIVILEGE_ENABLED) != 0 {
                assert!(
                    entry.Luid.LowPart == change_notify_luid.LowPart
                        && entry.Luid.HighPart == change_notify_luid.HighPart,
                    "unexpected enabled privilege LUID ({}, {})",
                    entry.Luid.HighPart,
                    entry.Luid.LowPart
                );
            }
        }

        let mut aslr = PROCESS_MITIGATION_ASLR_POLICY::default();
        assert_ne!(
            unsafe {
                GetProcessMitigationPolicy(
                    GetCurrentProcess(),
                    ProcessASLRPolicy,
                    (&mut aslr as *mut PROCESS_MITIGATION_ASLR_POLICY).cast(),
                    std::mem::size_of::<PROCESS_MITIGATION_ASLR_POLICY>(),
                )
            },
            0
        );
        let aslr_flags = unsafe { aslr.Anonymous.Flags };
        assert_ne!(aslr_flags & (1 << 0), 0, "BottomUp ASLR must be active");
        assert_ne!(aslr_flags & (1 << 2), 0, "HighEntropy ASLR must be active");

        let mut ext = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY::default();
        assert_ne!(
            unsafe {
                GetProcessMitigationPolicy(
                    GetCurrentProcess(),
                    ProcessExtensionPointDisablePolicy,
                    (&mut ext as *mut PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY).cast(),
                    std::mem::size_of::<PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY>(),
                )
            },
            0
        );
        let ext_flags = unsafe { ext.Anonymous.Flags };
        assert_ne!(
            ext_flags & (1 << 0),
            0,
            "ExtensionPointDisable must be active"
        );

        let mut in_job: i32 = 0;
        assert_ne!(
            unsafe { IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &mut in_job) },
            0
        );
        assert_ne!(in_job, 0, "child must already be in a Job Object");
    }

    fn assert_breakaway_denied() {
        use windows_sys::Win32::System::Threading::CREATE_BREAKAWAY_FROM_JOB;

        let cmd_exe = super::super::windows_sandbox::resolve_cmd_exe().expect("cmd.exe");
        let app_wide = wide(&cmd_exe);
        let mut cmd_line = wide_str("cmd.exe /c exit 0");
        let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si.StartupInfo.cb =
            std::mem::size_of::<windows_sys::Win32::System::Threading::STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            CreateProcessW(
                app_wide.as_ptr(),
                cmd_line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                CREATE_BREAKAWAY_FROM_JOB,
                std::ptr::null(),
                std::ptr::null(),
                (&si as *const STARTUPINFOEXW).cast(),
                &mut pi,
            )
        };
        if ok != 0 {
            let _ = unsafe { TerminateProcess(pi.hProcess, 1) };
            let _ = unsafe { CloseHandle(pi.hThread) };
            let _ = unsafe { CloseHandle(pi.hProcess) };
            panic!("CREATE_BREAKAWAY_FROM_JOB unexpectedly succeeded");
        }
        let err = io::Error::last_os_error();
        assert_eq!(
            err.raw_os_error(),
            Some(ERROR_ACCESS_DENIED as i32),
            "expected ERROR_ACCESS_DENIED on breakaway, got {err}"
        );
    }

    fn check_handle_isolation_in_child() {
        let leaked_raw: usize = std::env::var("XQUA_TEST_LEAKED_HANDLE")
            .expect("leaked handle env")
            .parse()
            .expect("leaked handle usize");
        let parent_vol: u32 = std::env::var("XQUA_TEST_LEAKED_VOL")
            .expect("leaked vol")
            .parse()
            .expect("vol u32");
        let parent_hi: u32 = std::env::var("XQUA_TEST_LEAKED_HI")
            .expect("leaked hi")
            .parse()
            .expect("hi u32");
        let parent_lo: u32 = std::env::var("XQUA_TEST_LEAKED_LO")
            .expect("leaked lo")
            .parse()
            .expect("lo u32");

        let leaked_h = leaked_raw as HANDLE;
        let mut flags: u32 = 0;
        let info_ok = unsafe { GetHandleInformation(leaked_h, &mut flags) };
        if info_ok != 0 {
            let mut file_info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            let file_ok = unsafe { GetFileInformationByHandle(leaked_h, &mut file_info) };
            if file_ok != 0 {
                assert_ne!(
                    (
                        file_info.dwVolumeSerialNumber,
                        file_info.nFileIndexHigh,
                        file_info.nFileIndexLow,
                    ),
                    (parent_vol, parent_hi, parent_lo),
                    "non-listed inheritable parent file handle leaked into child"
                );
            }
        }

        if let Ok(allowed_str) = std::env::var("XQUA_TEST_ALLOWED_HANDLE") {
            let allowed_raw: usize = allowed_str.parse().expect("allowed handle usize");
            let allowed_h = allowed_raw as HANDLE;
            let mut allowed_flags: u32 = 0;
            assert_ne!(
                unsafe { GetHandleInformation(allowed_h, &mut allowed_flags) },
                0,
                "explicitly listed inherited handle missing in child"
            );
            let mut buf = [0u8; 32];
            let mut read: u32 = 0;
            assert_ne!(
                unsafe {
                    ReadFile(
                        allowed_h,
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut read,
                        std::ptr::null_mut(),
                    )
                },
                0,
                "ReadFile on inherited handle failed: {}",
                io::Error::last_os_error()
            );
            assert_eq!(&buf[..read as usize], b"ok-inherit");
        }
    }

    #[test]
    fn win_sandbox_child_probe() {
        let Ok(mode) = std::env::var("XQUA_WIN_PROBE_MODE") else {
            return;
        };
        match mode.as_str() {
            "verify_restricted" => {
                assert_restricted_child_security_invariants();
            }
            "nested_spawn" => {
                assert_restricted_child_security_invariants();
                let exe = std::env::current_exe().expect("current_exe");
                let mut env = BTreeMap::new();
                env.insert(
                    "XQUA_WIN_PROBE_MODE".to_string(),
                    "verify_restricted".to_string(),
                );
                let policy = crate::sandbox::SandboxPolicy {
                    mode: crate::sandbox::SandboxMode::Auto,
                    ..Default::default()
                };
                let argv = vec![
                    exe.to_string_lossy().into_owned(),
                    "--exact".to_string(),
                    "sys::windows::tests::win_sandbox_child_probe".to_string(),
                    "--nocapture".to_string(),
                    "--test-threads=1".to_string(),
                ];
                let cwd = std::env::current_dir().expect("cwd");
                let mut child =
                    crate::process::ProcessTree::spawn_direct(&crate::process::DirectCommand {
                        argv: &argv,
                        tool_path: &exe,
                        invoked: "",
                        cwd: &cwd,
                        env: &env,
                        inherit: &[],
                        sandbox: Some(&policy),
                        grants: None,
                        stdio: crate::process::SupervisedStdio::PipedNullStdin,
                    })
                    .expect("nested Auto spawn_direct");
                let status = child.wait().expect("nested wait");
                assert!(
                    status.success(),
                    "nested restricted grandchild failed: {status}"
                );
            }
            "breakaway_and_spawn_grandchild" => {
                use std::io::Write;
                assert_breakaway_denied();
                let exe = std::env::current_exe().expect("current_exe");
                let mut env = BTreeMap::new();
                env.insert(
                    "XQUA_WIN_PROBE_MODE".to_string(),
                    "sleep_forever".to_string(),
                );
                let policy = crate::sandbox::SandboxPolicy {
                    mode: crate::sandbox::SandboxMode::Auto,
                    ..Default::default()
                };
                let argv = vec![
                    exe.to_string_lossy().into_owned(),
                    "--exact".to_string(),
                    "sys::windows::tests::win_sandbox_child_probe".to_string(),
                    "--nocapture".to_string(),
                    "--test-threads=1".to_string(),
                ];
                let cwd = std::env::current_dir().expect("cwd");
                let mut grandchild =
                    crate::process::ProcessTree::spawn_direct(&crate::process::DirectCommand {
                        argv: &argv,
                        tool_path: &exe,
                        invoked: "",
                        cwd: &cwd,
                        env: &env,
                        inherit: &[],
                        sandbox: Some(&policy),
                        grants: None,
                        stdio: crate::process::SupervisedStdio::PipedNullStdin,
                    })
                    .expect("spawn grandchild");
                println!("\nGRANDCHILD_PID={}", grandchild.id());
                std::io::stdout().flush().expect("flush stdout");
                let _ = grandchild.wait();
            }
            "sleep_forever" => {
                std::thread::sleep(Duration::from_secs(30));
            }
            "check_handles" => {
                check_handle_isolation_in_child();
            }
            "check_off_job_and_handles" => {
                use windows_sys::Win32::System::JobObjects::IsProcessInJob;
                let mut in_job: i32 = 0;
                assert_ne!(
                    unsafe {
                        IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &mut in_job)
                    },
                    0
                );
                assert_ne!(in_job, 0, "Off mode child must still be in a Job Object");
                assert_breakaway_denied();
                check_handle_isolation_in_child();
            }
            "check_env_clear" => {
                assert!(
                    std::env::var_os("XQUA_HOST_SECRET_CANARY").is_none(),
                    "parent canary env var leaked"
                );
                assert!(
                    std::env::var_os("PATH").is_none(),
                    "parent PATH leaked into Exact env"
                );
                assert_eq!(
                    std::env::var("XQUA_DIRECT_EXPLICIT").as_deref(),
                    Ok("present")
                );
            }
            "dump_args" => {
                let raw: Vec<String> = std::env::args().collect();
                let sep = raw.iter().position(|a| a == "--").expect("arg separator");
                println!();
                for arg in &raw[sep + 1..] {
                    println!("ARG:{arg}");
                }
            }
            other => panic!("unexpected XQUA_WIN_PROBE_MODE={other}"),
        }
    }

    fn spawn_probe_tree(
        mode: &str,
        sandbox_mode: crate::sandbox::SandboxMode,
        extra_env: BTreeMap<String, String>,
        inherit: &[&File],
    ) -> crate::process::ProcessTree {
        let exe = std::env::current_exe().expect("current_exe");
        let mut env = extra_env;
        env.insert("XQUA_WIN_PROBE_MODE".to_string(), mode.to_string());
        let policy = crate::sandbox::SandboxPolicy {
            mode: sandbox_mode,
            ..Default::default()
        };
        let argv = vec![
            exe.to_string_lossy().into_owned(),
            "--exact".to_string(),
            "sys::windows::tests::win_sandbox_child_probe".to_string(),
            "--nocapture".to_string(),
            "--test-threads=1".to_string(),
        ];
        let cwd = std::env::current_dir().expect("cwd");
        crate::process::ProcessTree::spawn_direct(&crate::process::DirectCommand {
            argv: &argv,
            tool_path: &exe,
            invoked: "",
            cwd: &cwd,
            env: &env,
            inherit,
            sandbox: Some(&policy),
            grants: None,
            stdio: crate::process::SupervisedStdio::PipedNullStdin,
        })
        .expect("spawn_direct probe")
    }

    fn drain_pipe(
        reader: Option<impl std::io::Read + Send + 'static>,
    ) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = reader {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        })
    }

    fn wait_and_collect_probe(
        tree: &mut crate::process::ProcessTree,
        limit: Duration,
    ) -> (ExitStatus, String, String) {
        let out_h = drain_pipe(tree.take_stdout());
        let err_h = drain_pipe(tree.take_stderr());
        let deadline = Instant::now() + limit;
        let status = loop {
            if let Some(status) = tree.try_wait().expect("try_wait") {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = tree.kill();
                let _ = tree.wait();
                let out = String::from_utf8_lossy(&out_h.join().unwrap_or_default()).into_owned();
                let err = String::from_utf8_lossy(&err_h.join().unwrap_or_default()).into_owned();
                panic!(
                    "probe timed out after {:?}\nstdout:\n{out}\nstderr:\n{err}",
                    limit
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let out = String::from_utf8_lossy(&out_h.join().unwrap_or_default()).into_owned();
        let err = String::from_utf8_lossy(&err_h.join().unwrap_or_default()).into_owned();
        (status, out, err)
    }

    #[test]
    fn test_windows_restricted_token_drops_elevation_admin_and_privileges() {
        let mut tree = spawn_probe_tree(
            "verify_restricted",
            crate::sandbox::SandboxMode::Auto,
            BTreeMap::new(),
            &[],
        );
        assert_eq!(
            tree.sandbox_status(),
            &crate::sandbox::SandboxStatus::Fallback {
                kind: crate::WINDOWS_FALLBACK_LABEL
            }
        );
        let (status, out, err) = wait_and_collect_probe(&mut tree, Duration::from_secs(15));
        assert!(
            status.success(),
            "restricted probe failed: {status}\nstdout:\n{out}\nstderr:\n{err}"
        );
    }

    #[test]
    fn test_windows_nested_auto_spawns_restricted_grandchild() {
        let mut tree = spawn_probe_tree(
            "nested_spawn",
            crate::sandbox::SandboxMode::Auto,
            BTreeMap::new(),
            &[],
        );
        let (status, out, err) = wait_and_collect_probe(&mut tree, Duration::from_secs(15));
        assert!(
            status.success(),
            "nested Auto -> Auto failed: {status}\nstdout:\n{out}\nstderr:\n{err}"
        );
    }

    #[test]
    fn test_windows_job_prevents_breakaway_and_kills_descendants() {
        use std::{
            io::{BufRead, BufReader},
            sync::mpsc,
        };

        use windows_sys::Win32::System::Threading::PROCESS_SYNCHRONIZE;

        for kill_explicitly in [true, false] {
            let mut tree = spawn_probe_tree(
                "breakaway_and_spawn_grandchild",
                crate::sandbox::SandboxMode::Auto,
                BTreeMap::new(),
                &[],
            );
            let err_h = drain_pipe(tree.take_stderr());
            let stdout = tree.take_stdout().expect("piped stdout");
            let (pid_tx, pid_rx) = mpsc::channel();
            let out_h = std::thread::spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut all = String::new();
                let mut line = String::new();
                let mut sent = false;
                while reader.read_line(&mut line).expect("read stdout") > 0 {
                    all.push_str(&line);
                    if !sent
                        && let Some(rest) = line.trim().strip_prefix("GRANDCHILD_PID=")
                        && let Ok(pid) = rest.parse::<u32>()
                    {
                        let _ = pid_tx.send(pid);
                        sent = true;
                    }
                    line.clear();
                }
                all
            });
            let gc_pid = match pid_rx.recv_timeout(Duration::from_secs(15)) {
                Ok(pid) => pid,
                Err(recv_err) => {
                    let _ = tree.kill();
                    let status = tree.wait();
                    let out = out_h.join().unwrap_or_default();
                    let err =
                        String::from_utf8_lossy(&err_h.join().unwrap_or_default()).into_owned();
                    panic!(
                        "child failed to report GRANDCHILD_PID ({recv_err:?}, status={status:?}, kill_explicitly={kill_explicitly})\nstdout:\n{out}\nstderr:\n{err}"
                    );
                }
            };
            let gc_handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, gc_pid) };
            let gc_guard = HandleGuard(gc_handle);

            if kill_explicitly {
                tree.kill().expect("kill_tree");
                let _ = tree.wait();
            } else {
                drop(tree);
            }

            if !gc_guard.0.is_null() && gc_guard.0 != INVALID_HANDLE_VALUE {
                let waited = unsafe { WaitForSingleObject(gc_guard.0, 2_000) };
                assert_eq!(
                    waited, WAIT_OBJECT_0,
                    "grandchild pid {gc_pid} survived (kill_explicitly={kill_explicitly})"
                );
            }
            let _ = out_h.join();
            let _ = err_h.join();
        }
    }

    #[test]
    fn test_windows_handle_list_blocks_inheritable_handle_leak() {
        use std::io::{Seek, SeekFrom, Write};

        let dir = xqua_test_support::scratch("win-handle-list");
        let leaked_path = dir.join("leaked.txt");
        let allowed_path = dir.join("allowed.txt");
        let leaked_file = File::create(&leaked_path).expect("create leaked");
        set_inheritable(&leaked_file, true).expect("mark leaked inheritable");

        let mut allowed_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&allowed_path)
            .expect("open allowed");
        allowed_file
            .write_all(b"ok-inherit")
            .expect("write allowed");
        allowed_file.seek(SeekFrom::Start(0)).expect("seek allowed");

        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        assert_ne!(
            unsafe { GetFileInformationByHandle(leaked_file.as_raw_handle() as HANDLE, &mut info) },
            0
        );

        let mut env = BTreeMap::new();
        env.insert(
            "XQUA_TEST_LEAKED_HANDLE".to_string(),
            (leaked_file.as_raw_handle() as usize).to_string(),
        );
        env.insert(
            "XQUA_TEST_LEAKED_VOL".to_string(),
            info.dwVolumeSerialNumber.to_string(),
        );
        env.insert(
            "XQUA_TEST_LEAKED_HI".to_string(),
            info.nFileIndexHigh.to_string(),
        );
        env.insert(
            "XQUA_TEST_LEAKED_LO".to_string(),
            info.nFileIndexLow.to_string(),
        );
        env.insert(
            "XQUA_TEST_ALLOWED_HANDLE".to_string(),
            (allowed_file.as_raw_handle() as usize).to_string(),
        );

        let mut tree = spawn_probe_tree(
            "check_handles",
            crate::sandbox::SandboxMode::Auto,
            env,
            &[&allowed_file],
        );
        let (status, out, err) = wait_and_collect_probe(&mut tree, Duration::from_secs(15));
        assert!(
            status.success(),
            "handle isolation check failed: {status}\nstdout:\n{out}\nstderr:\n{err}"
        );

        let mut after_flags: u32 = 0;
        assert_ne!(
            unsafe {
                GetHandleInformation(allowed_file.as_raw_handle() as HANDLE, &mut after_flags)
            },
            0
        );
        assert_eq!(
            after_flags & HANDLE_FLAG_INHERIT,
            0,
            "InheritGuard must reset HANDLE_FLAG_INHERIT after spawn"
        );
    }

    #[test]
    fn test_windows_direct_command_env_clear_isolation() {
        struct CanaryGuard;
        impl Drop for CanaryGuard {
            fn drop(&mut self) {
                unsafe {
                    std::env::remove_var("XQUA_HOST_SECRET_CANARY");
                }
            }
        }
        unsafe {
            std::env::set_var("XQUA_HOST_SECRET_CANARY", "must-not-leak");
        }
        let _canary = CanaryGuard;

        let mut env = BTreeMap::new();
        env.insert("XQUA_DIRECT_EXPLICIT".to_string(), "present".to_string());
        let mut tree = spawn_probe_tree(
            "check_env_clear",
            crate::sandbox::SandboxMode::Auto,
            env,
            &[],
        );
        let (status, out, err) = wait_and_collect_probe(&mut tree, Duration::from_secs(15));
        assert!(
            status.success(),
            "env_clear isolation failed: {status}\nstdout:\n{out}\nstderr:\n{err}"
        );
    }

    #[test]
    fn test_windows_off_mode_still_assigns_job_and_isolates_handles() {
        let dir = xqua_test_support::scratch("win-off-mode");
        let leaked_file = File::create(dir.join("leaked.txt")).expect("create leaked");
        set_inheritable(&leaked_file, true).expect("mark leaked inheritable");
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        assert_ne!(
            unsafe { GetFileInformationByHandle(leaked_file.as_raw_handle() as HANDLE, &mut info) },
            0
        );

        let mut env = BTreeMap::new();
        env.insert(
            "XQUA_TEST_LEAKED_HANDLE".to_string(),
            (leaked_file.as_raw_handle() as usize).to_string(),
        );
        env.insert(
            "XQUA_TEST_LEAKED_VOL".to_string(),
            info.dwVolumeSerialNumber.to_string(),
        );
        env.insert(
            "XQUA_TEST_LEAKED_HI".to_string(),
            info.nFileIndexHigh.to_string(),
        );
        env.insert(
            "XQUA_TEST_LEAKED_LO".to_string(),
            info.nFileIndexLow.to_string(),
        );

        let mut tree = spawn_probe_tree(
            "check_off_job_and_handles",
            crate::sandbox::SandboxMode::Off,
            env,
            &[],
        );
        assert_eq!(tree.sandbox_status(), &crate::sandbox::SandboxStatus::Off);
        let (status, out, err) = wait_and_collect_probe(&mut tree, Duration::from_secs(15));
        assert!(
            status.success(),
            "Off mode probe failed: {status}\nstdout:\n{out}\nstderr:\n{err}"
        );
    }

    #[test]
    fn test_windows_batch_script_execution_and_newline_rejection() {
        let dir = xqua_test_support::scratch("win-bat-exec");
        let script = dir.join("probe.cmd");
        let exe = std::env::current_exe().expect("current_exe");
        std::fs::write(
            &script,
            format!(
                "@echo off\r\n\"{}\" --exact sys::windows::tests::win_sandbox_child_probe --nocapture --test-threads=1 -- %*\r\n",
                exe.display()
            ),
        )
        .expect("write cmd");

        let mut env = BTreeMap::new();
        env.insert("XQUA_WIN_PROBE_MODE".to_string(), "dump_args".to_string());
        let policy = crate::sandbox::SandboxPolicy {
            mode: crate::sandbox::SandboxMode::Auto,
            ..Default::default()
        };
        let argv = vec![
            script.to_string_lossy().into_owned(),
            "\"&exit 99&\"".to_string(),
            "%USERNAME%".to_string(),
            "a\\".to_string(),
            "a&b".to_string(),
        ];
        let mut tree = crate::process::ProcessTree::spawn_direct(&crate::process::DirectCommand {
            argv: &argv,
            tool_path: &script,
            invoked: "",
            cwd: &dir,
            env: &env,
            inherit: &[],
            sandbox: Some(&policy),
            grants: None,
            stdio: crate::process::SupervisedStdio::PipedNullStdin,
        })
        .expect("spawn .cmd");
        let (status, stdout, stderr) = wait_and_collect_probe(&mut tree, Duration::from_secs(15));
        assert!(
            status.success(),
            "batch script failed: {status}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let lines: Vec<&str> = stdout
            .lines()
            .filter_map(|line| line.strip_prefix("ARG:"))
            .collect();
        assert_eq!(lines, vec!["\"&exit 99&\"", "%USERNAME%", "a\\", "a&b"]);

        let bad_argv = vec![
            script.to_string_lossy().into_owned(),
            "line1\nline2".to_string(),
        ];
        let err = crate::process::ProcessTree::spawn_direct(&crate::process::DirectCommand {
            argv: &bad_argv,
            tool_path: &script,
            invoked: "",
            cwd: &dir,
            env: &env,
            inherit: &[],
            sandbox: Some(&policy),
            grants: None,
            stdio: crate::process::SupervisedStdio::PipedNullStdin,
        })
        .err()
        .expect("newline in .cmd arg must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // EnvSpec::Exact bare-name PATH isolation: absent PATH fails NotFound without
        // falling back to parent PATH.
        let bare_argv = vec![
            "cmd.exe".to_string(),
            "/c".to_string(),
            "exit 0".to_string(),
        ];
        let err = crate::process::ProcessTree::spawn_direct(&crate::process::DirectCommand {
            argv: &bare_argv,
            tool_path: Path::new("cmd.exe"),
            invoked: "",
            cwd: &dir,
            env: &BTreeMap::new(),
            inherit: &[],
            sandbox: Some(&policy),
            grants: None,
            stdio: crate::process::SupervisedStdio::PipedNullStdin,
        })
        .err()
        .expect("bare cmd.exe without PATH in Exact env must fail NotFound");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
