#![allow(unsafe_code)]

use std::{
    fs::File,
    io,
    os::windows::io::AsRawHandle,
    path::Path,
    process::{Child, Command, ExitStatus},
};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
    },
    Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
    Storage::FileSystem::{
        CreateSymbolicLinkW, GetDriveTypeW, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
        LockFileEx, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE, SYMBOLIC_LINK_FLAG_DIRECTORY,
        UnlockFileEx,
    },
    System::{
        IO::OVERLAPPED,
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject,
        },
        Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess},
        WindowsProgramming::DRIVE_REMOTE,
    },
};

use crate::seam::FsKind;

const ERROR_LOCK_VIOLATION: i32 = 33;

fn overlapped() -> OVERLAPPED {
    unsafe { std::mem::zeroed() }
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
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let mut out: Vec<u16> = path.as_os_str().encode_wide().collect();
    out.push(0);
    out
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
    pub fn spawn(cmd: &mut Command) -> io::Result<Self> {
        let child = cmd.spawn()?;
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job == INVALID_HANDLE_VALUE || job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let size = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;
        let set = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size,
            )
        };
        if set == 0 {
            unsafe {
                CloseHandle(job);
            }
            return Err(io::Error::last_os_error());
        }
        use std::os::windows::io::AsRawHandle as _;
        let process = child.as_raw_handle().cast::<std::ffi::c_void>() as HANDLE;
        let assigned = unsafe { AssignProcessToJobObject(job, process) };
        if assigned == 0 {
            unsafe {
                CloseHandle(job);
            }
            return Err(io::Error::last_os_error());
        }
        Ok(Self { child, job })
    }

    pub fn spawn_foreground(cmd: &mut Command) -> io::Result<Self> {
        Self::spawn(cmd)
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

/// Let `cmd`'s child inherit `file`. Windows has no fork: the handle is
/// marked inheritable in the parent (`ceiling: a handle inheritable during a
/// sibling's spawn leaks into it, revisit: when the CI matrix runs Windows`).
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

/// Free space is not measured on Windows yet; callers skip the low-disk check.
pub fn free_bytes(_path: &Path) -> io::Result<Option<u64>> {
    Ok(None)
}

/// FIFOs do not exist on Windows; the engine refuses this platform first.
pub fn mkfifo(_path: &Path, _mode: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "a FIFO jobserver needs unix",
    ))
}

/// Termination signals are not mapped on Windows; the engine refuses there.
pub fn install_termination_flag() {}

/// Always false on Windows.
pub fn termination_requested() -> bool {
    false
}
