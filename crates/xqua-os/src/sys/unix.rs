#![allow(unsafe_code)]

#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read},
    os::unix::{
        io::{AsRawFd, FromRawFd, RawFd},
        process::{CommandExt, ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
};

use crate::seam::FsKind;

pub fn try_flock(file: &File, exclusive: bool) -> io::Result<bool> {
    let base = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    let rc = unsafe { libc::flock(file.as_raw_fd(), base | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => Ok(false),
        _ => Err(error),
    }
}

/// Block in the kernel until the lock is granted, retrying on `EINTR`.
pub fn flock_blocking(file: &File, exclusive: bool) -> io::Result<()> {
    let op = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINTR) {
            return Err(error);
        }
    }
}

pub fn unlock(file: &File) -> io::Result<()> {
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Hidden argv marker that re-enters this binary as an action supervisor.
pub const SUPERVISE_FLAG: &str = "--xqua-internal-supervise";

pub struct SysChild {
    child: Child,
    /// Write end of the supervision pipe. Closing it (process death) tells the
    /// supervisor to kill the action's whole process group. Held only for its
    /// drop side effect.
    _death: Option<File>,
    /// True when the child leads its own process group (`process_group(0)`).
    /// False for a foreground child sharing the caller's process group.
    own_pgrp: bool,
}

impl SysChild {
    pub fn spawn(cmd: &mut Command) -> io::Result<Self> {
        // The child leads its own process group so a group kill reaches every
        // descendant.
        cmd.process_group(0);
        Self::install_pdeathsig(cmd);
        Ok(Self {
            child: cmd.spawn()?,
            _death: None,
            own_pgrp: true,
        })
    }

    /// Spawn in the caller's foreground process group without calling
    /// `process_group(0)`. Applies `PR_SET_PDEATHSIG(SIGKILL)` on Linux.
    pub fn spawn_foreground(cmd: &mut Command) -> io::Result<Self> {
        Self::install_pdeathsig(cmd);
        Ok(Self {
            child: cmd.spawn()?,
            _death: None,
            own_pgrp: false,
        })
    }

    pub fn spawn_with_inherit(
        cmd: &mut Command,
        inherit: &[&File],
        foreground: bool,
    ) -> io::Result<Self> {
        for file in inherit {
            inherit_in_child(cmd, file);
        }
        if foreground {
            Self::spawn_foreground(cmd)
        } else {
            Self::spawn(cmd)
        }
    }

    fn install_pdeathsig(cmd: &mut Command) {
        // PDEATHSIG is Linux-only (`prctl(2)`). On other unix targets the
        // supervisor-held action lock plus `kill_group` on the supervisor exit
        // path is the fallback.
        // `ceiling: no PDEATHSIG outside Linux, revisit: when a non-Linux unix
        // target first runs the CI matrix`.
        #[cfg(target_os = "linux")]
        unsafe {
            cmd.pre_exec(|| {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        #[cfg(not(target_os = "linux"))]
        let _ = cmd;
    }

    /// Spawn the action behind an intermediate supervisor process that is the
    /// group leader. The supervisor holds the inherited action lock, runs the
    /// command as its own child in the same group, and mirrors its exit
    /// status. When this process dies, the kernel closes the write end of the
    /// supervision pipe; the supervisor then kills the whole group, so a
    /// `kill -9` of the requester never leaves an orphan holding the lock.
    ///
    /// `ceiling: a command that calls setsid escapes the group kill, revisit:
    /// cgroups`.
    pub fn spawn_supervised(
        spec: &crate::process::SupervisedCommand<'_>,
    ) -> io::Result<(Self, crate::sandbox::SandboxStatus)> {
        if spec.argv.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an action needs a non-empty argv",
            ));
        }
        let (read, write) = supervision_pipe()?;
        let fd = read.as_raw_fd();
        let mut command = Command::new(spec.supervisor);
        // The read end survives the supervisor's exec and is passed by number;
        // the inherited locks, when given, are the supervisor's to hold.
        inherit_in_child(&mut command, &read);
        for file in spec.inherit {
            inherit_in_child(&mut command, file);
        }
        command
            .arg(SUPERVISE_FLAG)
            .arg(fd.to_string())
            .arg(&spec.argv[0])
            .arg(spec.tool_path)
            .args(&spec.argv[1..])
            .current_dir(spec.cwd)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (name, value) in spec.env {
            command.env(name, value);
        }
        command.process_group(0);
        let prepared = match spec.sandbox {
            Some(policy) => {
                crate::sys::prepare_sandbox(policy, spec.tool_path, Some(spec.supervisor))?
            }
            None => crate::sys::PreparedSandbox::inactive(),
        };
        prepared.install(&mut command);
        let status = prepared.status();
        let child = command.spawn()?;
        drop(prepared);
        // This process keeps only the write end; the supervisor owns the read
        // end after the exec.
        drop(read);
        Ok((
            Self {
                child,
                _death: Some(write),
                own_pgrp: true,
            },
            status,
        ))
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
        if !self.own_pgrp {
            return self.child.kill();
        }
        let pid = self.child.id() as i32;
        let rc = unsafe { libc::kill(-pid, libc::SIGKILL) };
        if rc != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                let _ = self.child.kill();
                return Err(error);
            }
        }
        Ok(())
    }
}

/// Let `file` survive the `exec` of `cmd`'s child only: `FD_CLOEXEC` is
/// cleared after the fork, in the child's own descriptor table. Clearing it in
/// the parent instead would leak the descriptor into every process another
/// thread forks meanwhile (a sibling unit's rustc would hold this
/// unit's action lock).
pub fn inherit_in_child(cmd: &mut Command, file: &File) {
    let fd = file.as_raw_fd();
    // SAFETY: the closure runs between fork and exec and calls only fcntl,
    // which is async-signal-safe; `fd` stays open in the parent until the
    // spawn returns, so the child's copy is valid.
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Clear or set `FD_CLOEXEC` so the descriptor survives `exec` (inherited by a
/// spawned child and its descendants) or is closed on `exec`.
pub fn set_inheritable(file: &File, inheritable: bool) -> io::Result<()> {
    let fd = file.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let new_flags = if inheritable {
        flags & !libc::FD_CLOEXEC
    } else {
        flags | libc::FD_CLOEXEC
    };
    if unsafe { libc::fcntl(fd, libc::F_SETFD, new_flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Signal the whole process group led by `pid`, for a process spawned as a
/// group leader.
pub fn kill_group(pid: u32) -> io::Result<()> {
    let rc = unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
    if rc == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(error)
    }
}

/// Signal a single process by id, for a foreground child that shares the
/// caller's process group.
pub fn kill_pid(pid: u32) -> io::Result<()> {
    let Ok(pid) = i32::try_from(pid) else {
        return Ok(());
    };
    if pid <= 0 {
        return Ok(());
    }
    let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
    if rc == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(error)
    }
}

/// A close-on-exec pipe. The parent keeps the write end; a process death
/// closes it, which the supervisor observes as EOF.
fn supervision_pipe() -> io::Result<(File, File)> {
    let mut fds = [0 as libc::c_int; 2];
    #[cfg(target_os = "linux")]
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    #[cfg(not(target_os = "linux"))]
    let rc = unsafe {
        let rc = libc::pipe(fds.as_mut_ptr());
        if rc == 0 {
            for fd in fds {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        rc
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) })
}

/// Kill the whole process group this supervisor leads.
extern "C" fn kill_supervisor_group(_signal: libc::c_int) {
    unsafe {
        let pgid = libc::getpid();
        libc::kill(-pgid, libc::SIGKILL);
    }
}

/// Re-enter as the action supervisor when the hidden argv marker is present.
///
/// The supervisor is the process group leader. It watches the supervision pipe
/// (EOF means the requester died), installs termination handlers that kill the
/// group, runs the command in that same group, and mirrors its exit status:
/// an exit code is forwarded as an exit, and a signal death is re-raised so the
/// caller still sees `Signaled`.
pub fn run_supervisor_if_requested() {
    let mut args = std::env::args_os();
    let _program = args.next();
    if args.next().as_deref() != Some(OsStr::new(SUPERVISE_FLAG)) {
        return;
    }
    supervise(args.collect());
}

fn supervise(mut args: Vec<OsString>) -> ! {
    if args.len() < 3 {
        eprintln!("xqua supervisor: malformed invocation");
        std::process::exit(2);
    }
    let fd: RawFd = match args[0].to_str().and_then(|text| text.parse().ok()) {
        Some(fd) => fd,
        None => {
            eprintln!("xqua supervisor: bad pipe descriptor");
            std::process::exit(2);
        }
    };
    let invoked = args.remove(1);
    let tool = PathBuf::from(args.remove(1));
    let rest = args.split_off(1);

    let pgid = std::process::id() as libc::pid_t;
    let handler = kill_supervisor_group as *const () as libc::sighandler_t;
    unsafe {
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::signal(signal, handler);
        }
    }

    // A closed pipe means the requester is gone. Kill the group; this includes
    // the supervisor itself, so no reaping is needed and nothing survives.
    let watch = unsafe { File::from_raw_fd(fd) };
    let _ = set_inheritable(&watch, false);
    std::thread::spawn(move || {
        let mut watch = watch;
        let mut buffer = [0u8; 1];
        loop {
            match watch.read(&mut buffer) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    });

    let mut command = Command::new(&tool);
    command.arg0(&invoked);
    command.args(&rest);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            eprintln!("xqua supervisor: failed to run {tool:?}: {error}");
            std::process::exit(127);
        }
    };
    match child.wait() {
        Ok(status) => {
            if let Some(code) = status.code() {
                std::process::exit(code);
            }
            let signal = status.signal().unwrap_or(libc::SIGKILL);
            unsafe {
                libc::signal(signal, libc::SIG_DFL);
                libc::raise(signal);
            }
            std::process::exit(128 + signal);
        }
        Err(_) => std::process::exit(1),
    }
}

#[cfg(target_os = "linux")]
pub fn random_16() -> io::Result<[u8; 16]> {
    let mut out = [0u8; 16];
    let mut filled = 0usize;
    while filled < out.len() {
        let slice = &mut out[filled..];
        let rc = unsafe { libc::getrandom(slice.as_mut_ptr().cast(), slice.len(), 0) };
        if rc < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        filled += rc as usize;
    }
    Ok(out)
}

/// `getrandom(2)` is Linux-only; other unix targets read the kernel random
/// device instead.
#[cfg(all(unix, not(target_os = "linux")))]
pub fn random_16() -> io::Result<[u8; 16]> {
    use std::io::Read;
    let mut out = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut out)?;
    Ok(out)
}

#[cfg(target_os = "linux")]
pub fn fs_kind_real(path: &Path) -> io::Result<FsKind> {
    let table = std::fs::read_to_string("/proc/self/mounts")?;
    Ok(crate::fskind::classify_mounts(&table, path))
}

#[cfg(target_os = "macos")]
pub fn fs_kind_real(path: &Path) -> io::Result<FsKind> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let mut cur = path;
    loop {
        let c_path = CString::new(cur.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in path"))?;
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
        if rc == 0 {
            let fstype = unsafe { std::ffi::CStr::from_ptr(stat.f_fstypename.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            return Ok(if crate::fskind::is_network_fs(&fstype) {
                FsKind::Network
            } else {
                FsKind::Local
            });
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound
            && let Some(parent) = cur.parent()
            && !parent.as_os_str().is_empty()
            && parent != cur
        {
            cur = parent;
            continue;
        }
        return Err(err);
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn fs_kind_real(_path: &Path) -> io::Result<FsKind> {
    Ok(FsKind::Local)
}

/// `FICLONE` is a Linux ioctl; other unix targets report unsupported so the
/// caller falls back to a copy.
#[cfg(target_os = "linux")]
pub fn reflink(src: &Path, dst: &Path) -> io::Result<()> {
    const FICLONE: libc::c_ulong = 0x4004_9409;
    let source = File::open(src)?;
    let dest = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(dst)?;
    let rc = unsafe { libc::ioctl(dest.as_raw_fd(), FICLONE, source.as_raw_fd()) };
    if rc == 0 {
        Ok(())
    } else {
        let error = io::Error::last_os_error();
        // A failed ioctl leaves the destination we opened behind; never let it
        // masquerade as a clone.
        drop(dest);
        let _ = std::fs::remove_file(dst);
        Err(error)
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn reflink(_src: &Path, _dst: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "reflink is Linux-only",
    ))
}

pub fn dir_link(src: &Path, dst: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(src, dst)
}

/// Bytes available to an unprivileged writer on the filesystem holding `path`.
pub fn free_bytes(path: &Path) -> io::Result<Option<u64>> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in path"))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    Ok(Some(
        (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64),
    ))
}

/// Create a FIFO at `path` with `mode`.
pub fn mkfifo(path: &Path, mode: u32) -> io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in path"))?;
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), mode as libc::mode_t) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

static TERMINATION: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static INSTALL_TERMINATION: std::sync::Once = std::sync::Once::new();

extern "C" fn note_termination(_signal: libc::c_int) {
    TERMINATION.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Turn SIGINT, SIGTERM, and SIGHUP into a flag the caller polls, so a long
/// foreground run can cancel its children and exit 130 instead of dying with
/// locks and slots in flight. Installed once with `sa_flags = 0` (no
/// `SA_RESTART`) so blocking reads return `EINTR` immediately; the handler
/// only stores an atomic.
pub fn install_termination_flag() {
    INSTALL_TERMINATION.call_once(|| unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = note_termination as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = 0;
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            let _ = libc::sigaction(signal, &action, std::ptr::null_mut());
        }
    });
}

/// True once a termination signal arrived after [`install_termination_flag`].
pub fn termination_requested() -> bool {
    TERMINATION.load(std::sync::atomic::Ordering::SeqCst)
}

/// Symlink-safe metadata with nanosecond timestamps. Returns `Ok(None)` when
/// the path does not exist or traverses a non-directory component.
pub fn file_stat(path: &Path) -> io::Result<Option<super::FileStat>> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            Ok(Some(super::FileStat {
                dev: meta.dev(),
                ino: meta.ino(),
                size: meta.size(),
                mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
                ctime_ns: i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()),
                is_dir: ft.is_dir(),
                is_symlink: ft.is_symlink(),
                mode: meta.mode() & 0o7777,
            }))
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}
