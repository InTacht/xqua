#![allow(unsafe_code)]

#[cfg(not(target_os = "linux"))]
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    collections::BTreeMap,
    ffi::{CString, OsStr, OsString},
    fs::File,
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        io::{AsRawFd, FromRawFd, RawFd},
        process::{CommandExt, ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, AtomicI32, Ordering},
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
/// Hidden argv marker that re-enters this binary as a macOS Seatbelt supervisor.
pub const SUPERVISE_SB_FLAG: &str = "--xqua-internal-supervise-sb";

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
        _restrict_job: bool,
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
    pub fn spawn_supervised_traced(
        spec: &crate::process::SupervisedCommand<'_>,
    ) -> io::Result<(
        Self,
        crate::sandbox::SandboxStatus,
        crate::readpatch::TraceHandle,
    )> {
        use crate::readpatch::{
            ReadPatchBackend, ReadPatchMode, TraceHandle, TraceOutcome, TraceRequest,
        };

        if spec.argv.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an action needs a non-empty argv",
            ));
        }
        let trace_mode = spec.trace.map(|TraceRequest { mode, .. }| mode);
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        if trace_mode == Some(ReadPatchMode::Require) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "readpatch.unsupported: seccomp-trace-v1 is only supported on Linux x86_64/aarch64; use --read-patch auto or --read-patch off",
            ));
        }

        let foreground = spec.stdio == crate::process::SupervisedStdio::InheritForeground;
        let own_pgrp = !foreground;
        let tool_env = encode_env(spec.env)?;
        let supervisor = supervisorprogram(spec.supervisor)?;
        let prepared = match spec.sandbox {
            Some(policy) => {
                crate::sys::prepare_sandbox(policy, spec.grants, spec.tool_path, Some(&supervisor))?
            }
            None if spec.grants.is_some() => return Err(crate::sys::grants_without_sandbox()),
            None => crate::sys::PreparedSandbox::inactive(),
        };
        let status = prepared.status();

        let (read, write) = supervision_pipe()?;
        let fd = read.as_raw_fd();
        let mut command = Command::new(&supervisor);
        command.arg0(spec.supervisor);
        #[cfg(target_os = "linux")]
        if status.is_enforced() {
            close_unpassed(&mut command);
        }
        // The read end survives the supervisor's exec and is passed by number;
        // the inherited locks, when given, are the supervisor's to hold.
        inherit_in_child(&mut command, &read);
        for file in spec.inherit {
            inherit_in_child(&mut command, file);
        }
        match spec.stdio {
            crate::process::SupervisedStdio::PipedNullStdin => {
                command
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            }
            crate::process::SupervisedStdio::PipedInheritStdin => {
                command
                    .stdin(Stdio::inherit())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            }
            crate::process::SupervisedStdio::InheritForeground => {
                command
                    .stdin(Stdio::inherit())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit());
            }
        }
        // The supervisor starts before the tool is confined, and a repository can
        // declare any variable, including ones the dynamic loader acts on. So
        // the supervisor's own environment stays empty and the tool's arrives
        // as data, applied only when the tool itself is executed.
        command.current_dir(spec.cwd).env_clear();
        let (env_read, env_write) = supervision_pipe()?;
        let env_fd = env_read.as_raw_fd();
        inherit_in_child(&mut command, &env_read);
        if own_pgrp {
            command.process_group(0);
        }

        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if let Some(mode @ (ReadPatchMode::Auto | ReadPatchMode::Require)) = trace_mode {
            let (trace_r, trace_w) = supervision_pipe()?;
            let trace_fd = trace_w.as_raw_fd();
            inherit_in_child(&mut command, &trace_w);
            let ll_fd_arg = match prepared.ruleset_fd() {
                Some(ll_fd) => {
                    inherit_fd_in_child(&mut command, ll_fd);
                    ll_fd.to_string()
                }
                None => "-1".to_string(),
            };
            let fg_flag = if foreground { "1" } else { "0" };
            let sense_impurities = spec.trace.is_some_and(|req| req.sense_impurities);
            let impurity_flag = if sense_impurities { "1" } else { "0" };
            command
                .arg(super::trace::SUPERVISE_TRACE_FLAG)
                .arg(env_fd.to_string())
                .arg(fd.to_string())
                .arg(trace_fd.to_string())
                .arg(ll_fd_arg)
                .arg(mode.as_str())
                .arg(fg_flag)
                .arg(impurity_flag)
                .arg(&spec.argv[0])
                .arg(spec.tool_path)
                .args(&spec.argv[1..]);
            let mut child = command.spawn()?;
            drop(prepared);
            drop(read);
            drop(trace_w);
            drop(env_read);
            send_to_supervisor(&mut child, own_pgrp, env_write, &tool_env)?;
            return Ok((
                Self {
                    child,
                    _death: Some(write),
                    own_pgrp,
                },
                status,
                TraceHandle::pipe(trace_r),
            ));
        }

        #[cfg(target_os = "macos")]
        let child = if let Some(sbpl_text) = prepared.sbpl().map(str::to_owned) {
            let (sb_read, sb_write) = supervision_pipe()?;
            let sb_fd = sb_read.as_raw_fd();
            inherit_in_child(&mut command, &sb_read);
            let fg_flag = if foreground { "1" } else { "0" };
            let keep: Vec<String> = spec
                .inherit
                .iter()
                .map(|file| file.as_raw_fd().to_string())
                .collect();
            command
                .arg(SUPERVISE_SB_FLAG)
                .arg(env_fd.to_string())
                .arg(fd.to_string())
                .arg(sb_fd.to_string())
                .arg(keep.join(","))
                .arg(fg_flag)
                .arg(&spec.argv[0])
                .arg(spec.tool_path)
                .args(&spec.argv[1..]);
            let mut child = command.spawn()?;
            drop(read);
            drop(sb_read);
            drop(env_read);
            drop(prepared);
            send_to_supervisor(&mut child, own_pgrp, env_write, &tool_env)?;
            send_to_supervisor(&mut child, own_pgrp, sb_write, sbpl_text.as_bytes())?;
            child
        } else {
            command
                .arg(SUPERVISE_FLAG)
                .arg(env_fd.to_string())
                .arg(fd.to_string())
                .arg(&spec.argv[0])
                .arg(spec.tool_path)
                .args(&spec.argv[1..]);
            prepared.install(&mut command);
            let mut child = command.spawn()?;
            drop(prepared);
            drop(read);
            drop(env_read);
            send_to_supervisor(&mut child, own_pgrp, env_write, &tool_env)?;
            child
        };

        #[cfg(not(target_os = "macos"))]
        let child = {
            command
                .arg(SUPERVISE_FLAG)
                .arg(env_fd.to_string())
                .arg(fd.to_string())
                .arg(&spec.argv[0])
                .arg(spec.tool_path)
                .args(&spec.argv[1..]);
            prepared.install(&mut command);
            let mut child = command.spawn()?;
            drop(prepared);
            drop(read);
            drop(env_read);
            send_to_supervisor(&mut child, own_pgrp, env_write, &tool_env)?;
            child
        };

        let trace_handle = if trace_mode == Some(ReadPatchMode::Auto) {
            TraceHandle::immediate(TraceOutcome::Untraced {
                backend: ReadPatchBackend::Unsupported,
                reason: format!(
                    "seccomp-trace-v1 is only supported on Linux x86_64/aarch64 (host: {}/{})",
                    std::env::consts::OS,
                    std::env::consts::ARCH
                ),
            })
        } else {
            TraceHandle::off()
        };

        Ok((
            Self {
                child,
                _death: Some(write),
                own_pgrp,
            },
            status,
            trace_handle,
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

    /// Block until the child has exited, without reaping it.
    pub fn wait_exited(&mut self) -> io::Result<()> {
        // As `Child::wait` does, so a child reading its input can finish.
        drop(self.child.stdin.take());
        loop {
            // SAFETY: `siginfo_t` is plain data that `waitid` only writes to.
            let rc = unsafe {
                let mut info: libc::siginfo_t = std::mem::zeroed();
                let flags = libc::WEXITED | libc::WNOWAIT;
                libc::waitid(libc::P_PID, self.child.id(), &mut info, flags)
            };
            if rc == 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    pub fn kill_tree(&mut self) -> io::Result<()> {
        if self.own_pgrp {
            let pid = self.child.id() as i32;
            let rc = unsafe { libc::kill(-pid, libc::SIGKILL) };
            if rc != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    let _ = self.child.kill();
                    return Err(error);
                }
            }
            return Ok(());
        }
        if self._death.take().is_some() {
            return terminate_pid(self.child.id());
        }
        self.child.kill()
    }
}

/// Let `file` survive the `exec` of `cmd`'s child only: `FD_CLOEXEC` is
/// cleared after the fork, in the child's own descriptor table. Clearing it in
/// the parent instead would leak the descriptor into every process another
/// thread forks meanwhile (a sibling unit's rustc would hold this
/// unit's action lock).
pub fn inherit_in_child(cmd: &mut Command, file: &File) {
    inherit_fd_in_child(cmd, file.as_raw_fd());
}

fn inherit_fd_in_child(cmd: &mut Command, fd: RawFd) {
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

/// Let `cmd`'s child keep only stdin, stdout, stderr, and the descriptors that
/// a later [`inherit_in_child`] on `cmd` passes on. Whatever the caller of this
/// process left open would otherwise reach the tool past its sandbox. Every
/// kernel with Landlock has this call, so a failure stops the spawn.
#[cfg(target_os = "linux")]
pub(crate) fn close_unpassed(cmd: &mut Command) {
    // SAFETY: the closure runs between fork and exec and makes one system call
    // that only sets flags in the child's own descriptor table.
    unsafe {
        cmd.pre_exec(|| {
            let (first, last) = (3 as libc::c_uint, libc::c_uint::MAX);
            if libc::syscall(
                libc::SYS_close_range,
                first,
                last,
                libc::CLOSE_RANGE_CLOEXEC as libc::c_uint,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Close every descriptor of this process above stderr on `exec`, except `keep`.
#[cfg(any(target_os = "macos", test))]
fn close_on_exec_except(keep: &[RawFd]) -> io::Result<()> {
    for entry in std::fs::read_dir("/dev/fd")? {
        let name = entry?.file_name();
        let Some(fd) = name.to_str().and_then(|name| name.parse::<RawFd>().ok()) else {
            continue;
        };
        if fd <= 2 || keep.contains(&fd) {
            continue;
        }
        // SAFETY: only sets a flag; a number that is already closed is refused.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EBADF) {
                return Err(error);
            }
        }
    }
    Ok(())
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

fn signal_pid(pid: u32, signal: libc::c_int) -> io::Result<()> {
    let Ok(pid) = i32::try_from(pid) else {
        return Ok(());
    };
    if pid <= 0 {
        return Ok(());
    }
    let rc = unsafe { libc::kill(pid, signal) };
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
    signal_pid(pid, libc::SIGKILL)
}

/// Signal a single process by id with `SIGTERM`, ignoring `ESRCH`.
pub fn terminate_pid(pid: u32) -> io::Result<()> {
    signal_pid(pid, libc::SIGTERM)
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

/// The program to start as supervisor when the caller configured `configured`.
/// Only a process that is not `xqua` itself (a library test) uses the path.
fn supervisorprogram(configured: &Path) -> io::Result<PathBuf> {
    match crate::self_exe::captured() {
        Some(running) => running.program(),
        None => Ok(configured.to_path_buf()),
    }
}

/// The tool environment as the supervisor reads it: a byte length, then one
/// NUL-terminated `NAME=value` per variable.
fn encode_env(env: &BTreeMap<String, String>) -> io::Result<Vec<u8>> {
    let mut out = vec![0u8; 8];
    for (name, value) in env {
        if name.contains('\0') || value.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("nul byte in environment variable {name:?}"),
            ));
        }
        out.extend_from_slice(name.as_bytes());
        out.push(b'=');
        out.extend_from_slice(value.as_bytes());
        out.push(0);
    }
    let len = (out.len() - 8) as u64;
    out[..8].copy_from_slice(&len.to_le_bytes());
    Ok(out)
}

fn read_env(mut pipe: impl Read) -> io::Result<Vec<CString>> {
    let mut len = [0u8; 8];
    pipe.read_exact(&mut len)?;
    let len = u64::from_le_bytes(len);
    let mut bytes = Vec::new();
    pipe.take(len).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len || bytes.last().is_some_and(|last| *last != 0) {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(bytes
        .split_inclusive(|byte| *byte == 0)
        .filter_map(|entry| CString::from_vec_with_nul(entry.to_vec()).ok())
        .collect())
}

/// Write `bytes` to a supervisor that reads them before running its tool. A
/// supervisor that cannot be configured is stopped.
fn send_to_supervisor(
    child: &mut Child,
    own_pgrp: bool,
    mut pipe: File,
    bytes: &[u8],
) -> io::Result<()> {
    pipe.write_all(bytes).map_err(|err| {
        let _ = if own_pgrp {
            kill_group(child.id())
        } else {
            terminate_pid(child.id())
        };
        let _ = child.wait();
        io::Error::new(err.kind(), format!("sandbox.setup_failed: {err}"))
    })
}

/// Foreground supervised child state:
/// `0` = pre-spawn, `-1` = spawning, `pid > 0` = running child, `-2` = done.
static FG_STATE: AtomicI32 = AtomicI32::new(0);
static FG_CANCELLED: AtomicBool = AtomicBool::new(false);

/// Kill the whole process group this supervisor leads.
extern "C" fn kill_supervisor_group(_signal: libc::c_int) {
    unsafe {
        let pgid = libc::getpid();
        libc::kill(-pgid, libc::SIGKILL);
    }
}

/// Cancel a supervised foreground child without touching the caller's process
/// group.
extern "C" fn fg_signal_handler(_signal: libc::c_int) {
    FG_CANCELLED.store(true, Ordering::SeqCst);
    let state = FG_STATE.load(Ordering::SeqCst);
    if state > 0 {
        unsafe {
            libc::kill(state, libc::SIGKILL);
        }
    }
}

/// Re-enter as the action supervisor when the hidden argv marker is present.
///
/// In process-group mode, the supervisor is the process group leader. It watches
/// the supervision pipe (EOF means the requester died), installs termination
/// handlers that kill the group, runs the command in that same group, and
/// mirrors its exit status. In foreground mode (`InheritForeground`), it tracks
/// the direct child PID in `FG_STATE` so cancellation kills only that child.
pub fn run_supervisor_if_requested() {
    crate::self_exe::self_exe();
    let mut args = std::env::args_os();
    let _program = args.next();
    // Started through /proc/self/exe the kernel would list this process as `exe`.
    #[cfg(target_os = "linux")]
    if let Some(name) = _program
        .as_ref()
        .and_then(|program| Path::new(program).file_name())
        .and_then(|name| CString::new(name.as_bytes()).ok())
    {
        // SAFETY: `name` is NUL-terminated and the kernel copies at most 16 bytes.
        unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr()) };
    }
    let Some(flag) = args.next() else {
        return;
    };
    let trace = flag == OsStr::new(super::trace::SUPERVISE_TRACE_FLAG);
    let seatbelt = flag == OsStr::new(SUPERVISE_SB_FLAG);
    if !trace && !seatbelt && flag != OsStr::new(SUPERVISE_FLAG) {
        return;
    }
    let env_fd = args
        .next()
        .and_then(|text| text.to_str().and_then(|text| text.parse::<RawFd>().ok()));
    let Some(env_fd) = env_fd else {
        eprintln!("xqua supervisor: bad environment descriptor");
        std::process::exit(2);
    };
    // SAFETY: the requester passed this descriptor for the supervisor to own.
    let env = match read_env(unsafe { File::from_raw_fd(env_fd) }) {
        Ok(env) => env,
        Err(err) => {
            eprintln!("xqua supervisor: failed to read the tool environment: {err}");
            std::process::exit(2);
        }
    };
    let args = args.collect();
    if trace {
        super::trace::supervise_trace(args, env);
    }
    if seatbelt {
        #[cfg(target_os = "macos")]
        supervise_sb(args, env);
        #[cfg(not(target_os = "macos"))]
        {
            eprintln!("xqua supervisor: seatbelt supervision is macOS-only");
            std::process::exit(2);
        }
    }
    supervise(args, env);
}

fn install_supervisor_signals_and_watcher(watch: File, foreground: bool) {
    if foreground {
        let handler = fg_signal_handler as *const () as libc::sighandler_t;
        unsafe {
            for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                libc::signal(signal, handler);
            }
        }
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
            FG_CANCELLED.store(true, Ordering::SeqCst);
            while FG_STATE.load(Ordering::SeqCst) == -1 {
                std::thread::yield_now();
            }
            let state = FG_STATE.load(Ordering::SeqCst);
            if state > 0 {
                unsafe {
                    libc::kill(state, libc::SIGKILL);
                }
            } else if state == 0 {
                unsafe {
                    libc::_exit(130);
                }
            }
        });
    } else {
        let pgid = std::process::id() as libc::pid_t;
        let handler = kill_supervisor_group as *const () as libc::sighandler_t;
        unsafe {
            for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                libc::signal(signal, handler);
            }
        }
        // A closed pipe means the requester is gone. Kill the group; this
        // includes the supervisor itself, so nothing survives.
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
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) fn install_traced_supervisor_signals(foreground: bool, child: libc::pid_t) {
    if foreground {
        FG_STATE.store(child, Ordering::SeqCst);
        let handler = fg_signal_handler as *const () as libc::sighandler_t;
        unsafe {
            for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                libc::signal(signal, handler);
            }
        }
        if FG_CANCELLED.load(Ordering::SeqCst) {
            unsafe {
                libc::kill(child, libc::SIGKILL);
            }
        }
    } else {
        let handler = kill_supervisor_group as *const () as libc::sighandler_t;
        unsafe {
            for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                libc::signal(signal, handler);
            }
        }
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) fn install_supervisor_signals_and_watcher_for_child(
    watch: File,
    foreground: bool,
    child: libc::pid_t,
) {
    if foreground {
        FG_STATE.store(child, Ordering::SeqCst);
    }
    install_supervisor_signals_and_watcher(watch, foreground);
    if foreground && FG_CANCELLED.load(Ordering::SeqCst) {
        unsafe {
            libc::kill(child, libc::SIGKILL);
        }
    }
}

pub(super) fn exit_with_child_status(status: ExitStatus) -> ! {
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

fn spawn_and_wait_supervised_child(
    foreground: bool,
    invoked: OsString,
    tool: PathBuf,
    rest: Vec<OsString>,
    env: Vec<CString>,
) -> ! {
    let mut command = Command::new(&tool);
    command.arg0(&invoked);
    command.args(&rest);
    command.env_clear().envs(env.iter().filter_map(|entry| {
        let entry = entry.to_bytes();
        let split = entry.iter().position(|byte| *byte == b'=')?;
        Some((
            OsStr::from_bytes(&entry[..split]),
            OsStr::from_bytes(&entry[split + 1..]),
        ))
    }));

    if foreground {
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        let mut old_set: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGTERM);
            libc::sigaddset(&mut set, libc::SIGINT);
            libc::sigaddset(&mut set, libc::SIGHUP);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old_set);
        }
        FG_STATE.store(-1, Ordering::SeqCst);
        if FG_CANCELLED.load(Ordering::SeqCst) {
            FG_STATE.store(-2, Ordering::SeqCst);
            unsafe {
                libc::_exit(130);
            }
        }
        unsafe {
            command.pre_exec(move || {
                for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                    libc::signal(signal, libc::SIG_DFL);
                }
                let rc = libc::pthread_sigmask(libc::SIG_SETMASK, &old_set, std::ptr::null_mut());
                if rc != 0 {
                    return Err(io::Error::from_raw_os_error(rc));
                }
                Ok(())
            });
        }
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                FG_STATE.store(-2, Ordering::SeqCst);
                unsafe {
                    libc::pthread_sigmask(libc::SIG_SETMASK, &old_set, std::ptr::null_mut());
                }
                eprintln!("xqua supervisor: failed to run {tool:?}: {error}");
                std::process::exit(127);
            }
        };
        let pid = child.id() as libc::pid_t;
        FG_STATE.store(pid, Ordering::SeqCst);
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &old_set, std::ptr::null_mut());
        }
        if FG_CANCELLED.load(Ordering::SeqCst) {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        let status = match child.wait() {
            Ok(status) => status,
            Err(_) => {
                unsafe {
                    libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
                }
                FG_STATE.store(-2, Ordering::SeqCst);
                unsafe {
                    libc::pthread_sigmask(libc::SIG_SETMASK, &old_set, std::ptr::null_mut());
                }
                std::process::exit(1);
            }
        };
        unsafe {
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        }
        FG_STATE.store(-2, Ordering::SeqCst);
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &old_set, std::ptr::null_mut());
        }
        exit_with_child_status(status);
    }

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            eprintln!("xqua supervisor: failed to run {tool:?}: {error}");
            std::process::exit(127);
        }
    };
    match child.wait() {
        Ok(status) => exit_with_child_status(status),
        Err(_) => std::process::exit(1),
    }
}

fn supervise(mut args: Vec<OsString>, env: Vec<CString>) -> ! {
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

    let foreground = unsafe { libc::getpgrp() != libc::getpid() };
    let watch = unsafe { File::from_raw_fd(fd) };
    let _ = set_inheritable(&watch, false);
    install_supervisor_signals_and_watcher(watch, foreground);

    spawn_and_wait_supervised_child(foreground, invoked, tool, rest, env);
}

#[cfg(target_os = "macos")]
fn supervise_sb(mut args: Vec<OsString>, env: Vec<CString>) -> ! {
    use super::seatbelt::MAX_SBPL_BYTES;

    if args.len() < 6 {
        eprintln!("xqua supervisor: malformed seatbelt invocation");
        std::process::exit(2);
    }
    let death_fd: RawFd = match args[0].to_str().and_then(|text| text.parse().ok()) {
        Some(fd) => fd,
        None => {
            eprintln!("xqua supervisor: bad death pipe descriptor");
            std::process::exit(2);
        }
    };
    let sb_fd: RawFd = match args[1].to_str().and_then(|text| text.parse().ok()) {
        Some(fd) => fd,
        None => {
            eprintln!("xqua supervisor: bad seatbelt pipe descriptor");
            std::process::exit(2);
        }
    };
    let keep: Option<Vec<RawFd>> = args[2].to_str().and_then(|text| {
        text.split(',')
            .filter(|fd| !fd.is_empty())
            .map(|fd| fd.parse().ok())
            .collect()
    });
    let Some(keep) = keep else {
        eprintln!("xqua supervisor: bad list of passed descriptors");
        std::process::exit(2);
    };
    let foreground = match args[3].to_str() {
        Some("0") => false,
        Some("1") => true,
        _ => {
            eprintln!("xqua supervisor: bad foreground flag");
            std::process::exit(2);
        }
    };
    let invoked = args.remove(4);
    let tool = PathBuf::from(args.remove(4));
    let rest = args.split_off(4);

    // Seatbelt checks a file when it is opened, not one that is open already.
    if let Err(err) = close_on_exec_except(&keep) {
        eprintln!("xqua supervisor: failed to close inherited descriptors: {err}");
        std::process::exit(126);
    }

    let watch = unsafe { File::from_raw_fd(death_fd) };
    let _ = set_inheritable(&watch, false);
    let sb_file = unsafe { File::from_raw_fd(sb_fd) };
    let _ = set_inheritable(&sb_file, false);

    let mut sbpl_bytes = Vec::new();
    if let Err(err) = sb_file
        .take((MAX_SBPL_BYTES + 1) as u64)
        .read_to_end(&mut sbpl_bytes)
    {
        eprintln!("xqua supervisor: failed to read seatbelt profile: {err}");
        std::process::exit(2);
    }
    if sbpl_bytes.is_empty() || sbpl_bytes.len() > MAX_SBPL_BYTES {
        eprintln!("xqua supervisor: invalid seatbelt profile size");
        std::process::exit(2);
    }
    let c_sbpl = match std::ffi::CString::new(sbpl_bytes) {
        Ok(c) => c,
        Err(_) => {
            eprintln!("xqua supervisor: nul byte in seatbelt profile");
            std::process::exit(2);
        }
    };

    if let Err(err) = super::seatbelt::apply_seatbelt(&c_sbpl) {
        eprintln!("xqua supervisor: sandbox_init failed: {err}");
        std::process::exit(126);
    }

    install_supervisor_signals_and_watcher(watch, foreground);

    spawn_and_wait_supervised_child(foreground, invoked, tool, rest, env);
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

/// The UUID that the kernel makes for each boot.
#[cfg(target_os = "macos")]
pub(crate) fn boot_session_uuid() -> Option<String> {
    let mut out = [0u8; 64];
    let mut len = out.len();
    // SAFETY: the name ends with NUL, `out` has room for `len` bytes, and no
    // new value is set.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            out.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let text = std::ffi::CStr::from_bytes_until_nul(&out).ok()?;
    text.to_str().ok().map(str::to_string)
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

/// Copy-on-write file clone (`FICLONE` on Linux, `clonefile(2)` on macOS).
/// Other unix targets report unsupported so the caller falls back to a copy.
#[cfg(target_os = "linux")]
const FICLONE: libc::c_ulong = 0x4004_9409;

#[cfg(target_os = "linux")]
fn ficlone_or_cleanup(source: &File, dest: File, dst: &Path) -> io::Result<()> {
    let rc = unsafe { libc::ioctl(dest.as_raw_fd(), FICLONE, source.as_raw_fd()) };
    if rc == 0 {
        Ok(())
    } else {
        let error = io::Error::last_os_error();
        // Close the destination descriptor before removing so no partial file
        // masquerades as a clone.
        drop(dest);
        let _ = std::fs::remove_file(dst);
        Err(error)
    }
}

#[cfg(target_os = "linux")]
pub fn reflink(src: &Path, dst: &Path) -> io::Result<()> {
    let source = File::open(src)?;
    let dest = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(dst)?;
    ficlone_or_cleanup(&source, dest, dst)
}

/// Exclusive copy-on-write clone that never truncates existing files or follows
/// symlinks at `dst`.
#[cfg(target_os = "linux")]
pub fn reflink_new(src: &Path, dst: &Path) -> io::Result<()> {
    let source = File::open(src)?;
    let dest = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst)?;
    ficlone_or_cleanup(&source, dest, dst)
}

#[cfg(target_os = "macos")]
pub fn reflink(src: &Path, dst: &Path) -> io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    unsafe extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32)
        -> libc::c_int;
    }
    if std::fs::metadata(src)?.is_dir() {
        return Err(io::Error::from_raw_os_error(libc::EISDIR));
    }
    let c_src = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in path"))?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in path"))?;
    let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Exclusive copy-on-write clone; `clonefile(2)` natively fails with `EEXIST`
/// on existing files or symlinks without modifying them.
#[cfg(target_os = "macos")]
pub fn reflink_new(src: &Path, dst: &Path) -> io::Result<()> {
    reflink(src, dst)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub fn reflink(_src: &Path, _dst: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "reflink is only supported on Linux and macOS",
    ))
}

/// Exclusive copy-on-write clone fallback for unsupported Unix targets.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub fn reflink_new(_src: &Path, _dst: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "reflink is only supported on Linux and macOS",
    ))
}

pub fn dir_link(src: &Path, dst: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(src, dst)
}

/// Bytes available to an unprivileged writer on the filesystem holding `path`.
#[allow(clippy::unnecessary_cast)]
pub fn free_bytes(path: &Path) -> io::Result<Option<u64>> {
    let stat = statvfs(path)?;
    Ok(Some(
        (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64),
    ))
}

/// Total size of the filesystem holding `path`.
#[allow(clippy::unnecessary_cast)]
pub fn total_bytes(path: &Path) -> io::Result<u64> {
    let stat = statvfs(path)?;
    Ok((stat.f_blocks as u64).saturating_mul(stat.f_frsize as u64))
}

/// Bytes of physical memory. A system call and not `/proc/meminfo`, whose reads
/// keep the result of a test from being stored.
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
pub(crate) fn physical_memory() -> Option<u64> {
    let mut info: libc::sysinfo = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::sysinfo(&mut info) };
    (rc == 0).then(|| (info.totalram as u64).saturating_mul(u64::from(info.mem_unit)))
}

#[cfg(target_os = "macos")]
pub(crate) fn physical_memory() -> Option<u64> {
    let mut bytes: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let rc = unsafe {
        libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            (&raw mut bytes).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len == std::mem::size_of::<u64>()).then_some(bytes)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn physical_memory() -> Option<u64> {
    None
}

fn statvfs(path: &Path) -> io::Result<libc::statvfs> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in path"))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stat)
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

/// True if signals only set the flag, so that waiting code has to poll it.
pub fn termination_flag_installed() -> bool {
    INSTALL_TERMINATION.is_completed()
}

/// True once a termination signal arrived after [`install_termination_flag`].
pub fn termination_requested() -> bool {
    TERMINATION.load(std::sync::atomic::Ordering::SeqCst)
}

pub(crate) fn stat_of(meta: &std::fs::Metadata) -> super::FileStat {
    use std::os::unix::fs::MetadataExt;
    let ft = meta.file_type();
    super::FileStat {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.size(),
        mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
        ctime_ns: i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()),
        is_dir: ft.is_dir(),
        is_symlink: ft.is_symlink(),
        mode: meta.mode() & 0o7777,
    }
}

/// Symlink-safe metadata with nanosecond timestamps. Returns `Ok(None)` when
/// the path does not exist or traverses a non-directory component.
pub fn file_stat(path: &Path) -> io::Result<Option<super::FileStat>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(stat_of(&meta))),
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

/// Whether an open file or folder is on ext4. The kernel gives ext2 and ext3 the
/// same number, and its ext4 driver serves them too.
#[cfg(target_os = "linux")]
pub(crate) fn on_ext4(file: &File) -> io::Result<bool> {
    // SAFETY: `statfs` is plain data, and the descriptor is open.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(i128::from(stat.f_type) == i128::from(libc::EXT4_SUPER_MAGIC))
}

/// Whether nobody has the file, which is open for reading only, open for writing or
/// mapped writable. The kernel grants a read lease only then. It is given back at
/// once, and not by a close: a process forked meanwhile has a copy of the
/// descriptor, which would keep it. A program that opens the file for writing in
/// between makes the kernel signal this process, by default with one that ends it.
/// `SIGURG` is ignored.
#[cfg(target_os = "linux")]
pub(crate) fn has_no_writer(file: &File) -> bool {
    /// From `asm-generic/fcntl.h`. `libc` has it for some targets only.
    const F_SETSIG: libc::c_int = 10;
    let fd = file.as_raw_fd();
    // SAFETY: `fcntl` on an open descriptor, with integer arguments.
    unsafe {
        libc::fcntl(fd, F_SETSIG, libc::SIGURG) == 0
            && libc::fcntl(fd, libc::F_SETLEASE, libc::F_RDLCK) == 0
            && libc::fcntl(fd, libc::F_SETLEASE, libc::F_UNLCK) == 0
    }
}

/// A shared writable mapping of the start of a file.
#[cfg(all(test, target_os = "linux"))]
pub(crate) struct SharedMapping {
    start: *mut libc::c_void,
    len: usize,
}

#[cfg(all(test, target_os = "linux"))]
impl SharedMapping {
    pub(crate) fn new(file: &File, len: usize) -> io::Result<Self> {
        let access = libc::PROT_READ | libc::PROT_WRITE;
        let fd = file.as_raw_fd();
        // SAFETY: a new mapping at an address the kernel chooses.
        let start =
            unsafe { libc::mmap(std::ptr::null_mut(), len, access, libc::MAP_SHARED, fd, 0) };
        if start == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { start, len })
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for SharedMapping {
    fn drop(&mut self) {
        // SAFETY: the mapping made in `new`, which nothing else uses.
        unsafe { libc::munmap(self.start, self.len) };
    }
}

/// Open `name` in `dir`, or `name` itself, only as a place in the file system. A
/// link is opened itself and not followed.
#[cfg(target_os = "linux")]
pub(crate) fn open_component(dir: Option<&File>, name: &OsStr) -> io::Result<File> {
    let name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in path"))?;
    let dir = dir.map_or(libc::AT_FDCWD, |dir| dir.as_raw_fd());
    let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `name` is a valid C string and `dir` is open during the call.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `fd` is open and owned by nobody else.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn c_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in path"))
}

/// `openat` that never follows a link at `name`. A new file gets `mode` less the
/// umask.
pub(crate) fn open_at(
    dir: &File,
    name: &OsStr,
    flags: libc::c_int,
    mode: libc::c_uint,
) -> io::Result<File> {
    let name = c_name(name)?;
    let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `name` is a valid C string and `dir` is open during the call.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `fd` is open and owned by nobody else.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Rename an entry of `dir` over another one.
pub(crate) fn rename_at(dir: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let (from, to, dir) = (c_name(from)?, c_name(to)?, dir.as_raw_fd());
    // SAFETY: both names are valid C strings and `dir` is open during the call.
    check(unsafe { libc::renameat(dir, from.as_ptr(), dir, to.as_ptr()) })
}

/// Remove an entry of `dir` that is not a directory.
pub(crate) fn unlink_at(dir: &File, name: &OsStr) -> io::Result<()> {
    let name = c_name(name)?;
    // SAFETY: `name` is a valid C string and `dir` is open during the call.
    check(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) })
}

/// What [`stat_at`] says about an entry.
pub(crate) struct EntryStat {
    pub(crate) kind: libc::mode_t,
    /// Permission bits, with setuid and the like.
    pub(crate) mode: u32,
    pub(crate) owner: u32,
    pub(crate) links: u64,
    pub(crate) size: u64,
    pub(crate) dev: libc::dev_t,
    #[cfg(target_os = "macos")]
    ino: u64,
}

impl EntryStat {
    pub(crate) fn is(&self, kind: libc::mode_t) -> bool {
        self.kind == kind
    }
}

/// The entry `name` of `dir` itself, without following a link. `None` if it is missing.
#[allow(clippy::unnecessary_cast)]
pub(crate) fn stat_at(dir: &File, name: &OsStr) -> io::Result<Option<EntryStat>> {
    let name = c_name(name)?;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let flags = libc::AT_SYMLINK_NOFOLLOW;
    // SAFETY: `name` is a valid C string, `stat` is writable and `dir` is open.
    let rc = unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut stat, flags) };
    match check(rc) {
        Ok(()) => Ok(Some(EntryStat {
            kind: stat.st_mode & libc::S_IFMT,
            mode: stat.st_mode as u32 & 0o7777,
            owner: stat.st_uid,
            links: stat.st_nlink as u64,
            size: stat.st_size as u64,
            dev: stat.st_dev,
            #[cfg(target_os = "macos")]
            ino: stat.st_ino,
        })),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn clear_errno() {
    // SAFETY: the call returns the address of the error number of this thread.
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = 0;
    }
    // SAFETY: as above.
    #[cfg(target_os = "macos")]
    unsafe {
        *libc::__error() = 0;
    }
}

/// Up to `limit` names in `dir`, without `.` and `..`.
pub(crate) fn names_at(dir: &File, limit: usize) -> io::Result<Vec<OsString>> {
    use std::os::{fd::IntoRawFd, unix::ffi::OsStringExt};
    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            // SAFETY: the stream is open and not used after this.
            unsafe { libc::closedir(self.0) };
        }
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY;
    let fd = open_at(dir, OsStr::new("."), flags, 0)?.into_raw_fd();
    // SAFETY: `fd` is an open directory that nobody else owns.
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        // SAFETY: after the failure `fd` still belongs to this function.
        drop(unsafe { File::from_raw_fd(fd) });
        return Err(error);
    }
    let stream = Stream(stream);
    let mut names = Vec::new();
    while names.len() < limit {
        clear_errno();
        // SAFETY: the stream is open, and only this thread uses it.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error().is_some_and(|code| code != 0) {
                return Err(error);
            }
            break;
        }
        // SAFETY: `entry` is valid until the next call, and its name ends with NUL.
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        if !matches!(name.to_bytes(), b"." | b"..") {
            names.push(OsString::from_vec(name.to_bytes().to_vec()));
        }
    }
    Ok(names)
}

/// Remove the empty directory `name` of `dir`.
pub(crate) fn rmdir_at(dir: &File, name: &OsStr) -> io::Result<()> {
    let name = c_name(name)?;
    // SAFETY: `name` is a valid C string and `dir` is open during the call.
    check(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) })
}

/// Create the directory `name` in `dir` with `mode` less the umask.
pub(crate) fn mkdir_at(dir: &File, name: &OsStr, mode: libc::mode_t) -> io::Result<()> {
    let name = c_name(name)?;
    // SAFETY: `name` is a valid C string and `dir` is open during the call.
    check(unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), mode) })
}

/// Move the entry `name` of `from` into `to` as `new`.
pub(crate) fn move_at(from: &File, name: &OsStr, to: &File, new: &OsStr) -> io::Result<()> {
    let (name, new) = (c_name(name)?, c_name(new)?);
    let (from, to) = (from.as_raw_fd(), to.as_raw_fd());
    // SAFETY: both names are valid C strings and both directories are open.
    check(unsafe { libc::renameat(from, name.as_ptr(), to, new.as_ptr()) })
}

/// Change the owner of the entry `name` of `dir` itself, also of a link.
pub(crate) fn chown_at(dir: &File, name: &OsStr, user: u32, group: u32) -> io::Result<()> {
    let name = c_name(name)?;
    let flags = libc::AT_SYMLINK_NOFOLLOW;
    // SAFETY: `name` is a valid C string and `dir` is open during the call.
    check(unsafe { libc::fchownat(dir.as_raw_fd(), name.as_ptr(), user, group, flags) })
}

/// The target of the link `name` in `dir`.
pub(crate) fn read_link_at(dir: &File, name: &OsStr) -> io::Result<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let name = c_name(name)?;
    let mut buffer = vec![0u8; libc::PATH_MAX as usize + 1];
    // SAFETY: `name` is a valid C string and `buffer` is writable up to its length.
    let length = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
        )
    };
    let length = usize::try_from(length).map_err(|_| io::Error::last_os_error())?;
    buffer.truncate(length);
    Ok(PathBuf::from(OsString::from_vec(buffer)))
}

/// Make the link `name` in `dir`, which leads to `target`.
pub(crate) fn symlink_at(target: &Path, dir: &File, name: &OsStr) -> io::Result<()> {
    let (target, name) = (c_name(target.as_os_str())?, c_name(name)?);
    // SAFETY: both are valid C strings and `dir` is open during the call.
    check(unsafe { libc::symlinkat(target.as_ptr(), dir.as_raw_fd(), name.as_ptr()) })
}

/// Copy the open file `from` into the new file `name` of `dir`, copy-on-write where the
/// file system can. It gets `mode` and belongs to the caller.
pub(crate) fn copy_at(from: &File, dir: &File, name: &OsStr, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    #[cfg(target_os = "macos")]
    {
        /// The clone belongs to the caller and not to the owner of `from`.
        const CLONE_NOOWNERCOPY: u32 = 2;
        let new = c_name(name)?;
        let (from, to) = (from.as_raw_fd(), dir.as_raw_fd());
        // SAFETY: `new` is a valid C string and both descriptors are open.
        match check(unsafe { libc::fclonefileat(from, to, new.as_ptr(), CLONE_NOOWNERCOPY) }) {
            Ok(()) => {
                let new = open_at(dir, name, libc::O_RDONLY, 0)?;
                return new.set_permissions(std::fs::Permissions::from_mode(mode));
            }
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EXDEV | libc::ENOTSUP | libc::EOPNOTSUPP)
                ) => {}
            Err(error) => return Err(error),
        }
    }
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
    let mut new = open_at(dir, name, flags, 0o600)?;
    #[cfg(target_os = "linux")]
    // SAFETY: both descriptors are open during the call.
    let cloned = unsafe { libc::ioctl(new.as_raw_fd(), FICLONE, from.as_raw_fd()) } == 0;
    #[cfg(not(target_os = "linux"))]
    let cloned = false;
    if !cloned {
        io::copy(&mut &*from, &mut new)?;
    }
    new.set_permissions(std::fs::Permissions::from_mode(mode))
}

/// Take the flags away that keep the entry `name` of `dir` from being removed, if it
/// belongs to `owner` and has no second name, which can be in a place that is not to be
/// changed. The entry is opened first, so that it stays the same one. A link is not
/// followed.
#[cfg(target_os = "macos")]
pub(crate) fn clear_flags_at(dir: &File, name: &OsStr, owner: u32) -> io::Result<()> {
    let ours = |user, is_dir, links| {
        if user == owner && (is_dir || links == 1) {
            return Ok(());
        }
        let message = "it is locked, and it belongs to somebody else or has a second name; \
                       unlock it";
        Err(io::Error::new(io::ErrorKind::PermissionDenied, message))
    };
    let stat = stat_at(dir, name)?.ok_or(io::ErrorKind::NotFound)?;
    if stat.is(libc::S_IFSOCK) {
        // macOS opens no socket. This path names the file by its number, so it stays the
        // same one too: what is locked cannot be deleted or get another name.
        ours(stat.owner, false, stat.links)?;
        let path = format!("/.vol/{}/{}", stat.dev, stat.ino);
        let path = c_name(OsStr::new(&path))?;
        // SAFETY: `path` is a valid C string.
        return check(unsafe { libc::chflags(path.as_ptr(), 0) });
    }
    let name = c_name(name)?;
    // Not with `O_NOFOLLOW`, which refuses a link. `O_SYMLINK` opens the link itself.
    let mode = libc::O_EVTONLY | libc::O_SYMLINK | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `name` is a valid C string and `dir` is open during the call.
    let file = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), mode) };
    if file < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `file` is open and owned by nobody else.
    let file = unsafe { File::from_raw_fd(file) };
    let meta = file.metadata()?;
    ours(meta.uid(), meta.is_dir(), meta.nlink())?;
    // SAFETY: `file` is open during the call.
    check(unsafe { libc::fchflags(file.as_raw_fd(), 0) })
}

/// Open the directory `name` in `dir`, which must not be a link. Create it if it is
/// missing.
fn child_dir(dir: &File, name: &OsStr) -> io::Result<File> {
    match open_at(dir, name, HELD, 0) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        found => return found,
    }
    let c_name = c_name(name)?;
    // SAFETY: `c_name` is a valid C string and `dir` is open during the call.
    match check(unsafe { libc::mkdirat(dir.as_raw_fd(), c_name.as_ptr(), 0o777) }) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
        _ => open_at(dir, name, HELD, 0),
    }
}

/// How a directory is held. `O_PATH` needs no read access to it.
#[cfg(target_os = "linux")]
const HELD: libc::c_int = libc::O_PATH | libc::O_DIRECTORY;
#[cfg(not(target_os = "linux"))]
const HELD: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY;

/// Open the directory at the absolute `path` and create what is missing. No
/// component may be a link.
#[cfg(target_os = "linux")]
pub(crate) fn hold_dir(path: &Path) -> io::Result<File> {
    let root = Path::new("/");
    let rest = path
        .strip_prefix(root)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    hold_dir_below(root, rest)
}

/// Open the directory at the absolute `path` and create what is missing. No
/// component may be a link. The kernel checks the whole path in one call, so the
/// parents need not be readable.
#[cfg(not(target_os = "linux"))]
pub(crate) fn hold_dir(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(HELD | libc::O_NOFOLLOW_ANY)
        .open(path);
    match (opened, path.parent(), path.file_name()) {
        (Err(error), Some(parent), Some(name)) if error.kind() == io::ErrorKind::NotFound => {
            child_dir(&hold_dir(parent)?, name)
        }
        (opened, ..) => opened,
    }
}

/// Open the directory at the absolute `path`, which must exist. No component may be
/// a link.
pub(crate) fn hold_existing_dir(path: &Path) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        let rest = path
            .strip_prefix("/")
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        hold_existing_dir_below(Path::new("/"), rest)
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(HELD | libc::O_NOFOLLOW_ANY)
            .open(path)
    }
}

/// Open the directory `rest` in `root` and create what is missing. No component of
/// `rest` may be a link.
pub(crate) fn hold_dir_below(root: &Path, rest: &Path) -> io::Result<File> {
    walk_dir(root, rest, child_dir)
}

/// Like [`hold_dir_below`] for a directory that must exist.
pub(crate) fn hold_existing_dir_below(root: &Path, rest: &Path) -> io::Result<File> {
    walk_dir(root, rest, |dir, name| open_at(dir, name, HELD, 0))
}

fn walk_dir(
    root: &Path,
    rest: &Path,
    next: impl Fn(&File, &OsStr) -> io::Result<File>,
) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(HELD)
        .open(root)?;
    for part in rest.components() {
        match part {
            std::path::Component::Normal(name) => dir = next(&dir, name)?,
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        }
    }
    Ok(dir)
}

/// Whether `path` itself belongs to this user.
pub(crate) fn owned_by_user(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: `geteuid` has no preconditions.
    let user = unsafe { libc::geteuid() };
    Ok(std::fs::symlink_metadata(path)?.uid() == user)
}

/// The home directory of this user in the user database.
pub(crate) fn passwd_home() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut buffer = vec![0; 16 * 1024];
    // SAFETY: an all-zero `passwd` is a valid value for the call to fill.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    // SAFETY: every pointer is valid during the call and `buffer.len()` is the size
    // of the buffer.
    let rc = unsafe {
        libc::getpwuid_r(
            libc::geteuid(),
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut found,
        )
    };
    if rc != 0 || found.is_null() || entry.pw_dir.is_null() {
        return None;
    }
    // SAFETY: on success `pw_dir` points to a C string in `buffer`.
    let dir = unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) };
    let dir = PathBuf::from(OsString::from_vec(dir.to_bytes().to_vec()));
    dir.is_absolute().then_some(dir)
}

/// Open `path` for reading without waiting: a FIFO without a writer opens at
/// once instead of blocking. A regular file reads as usual.
pub fn open_read_nonblocking(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

/// Return the hard-link count of `path` without following symlinks, or
/// `Ok(None)` when `path` does not exist.
pub fn file_nlink(path: &Path) -> io::Result<Option<u64>> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta.nlink())),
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

/// Configure `command` to run in its own session (`setsid`).
pub fn configure_detached(command: &mut Command) {
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(target_os = "linux")]
fn peer_euid(stream: &std::os::unix::net::UnixStream) -> io::Result<u32> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "daemon.peer_mismatch: truncated SO_PEERCRED",
        ));
    }
    Ok(cred.uid)
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn peer_euid(stream: &std::os::unix::net::UnixStream) -> io::Result<u32> {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(euid)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
fn peer_euid(_stream: &std::os::unix::net::UnixStream) -> io::Result<u32> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "peer euid verification unsupported on this Unix target",
    ))
}

/// Fail unless the process at the other end belongs to the user `expected`.
fn verify_peer_euid(stream: &std::os::unix::net::UnixStream, expected: u32) -> io::Result<()> {
    let euid = peer_euid(stream)?;
    if euid == expected {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("daemon.peer_mismatch: peer uid {euid} != expected {expected}"),
    ))
}

/// Make `command` run as `user` with `group` as its only group, for good. It does not
/// start unless the system confirms all of this.
///
/// This is not left to the standard library: it empties the list of groups last, and on
/// macOS the first entry of that list is the effective group, which is then 0.
pub(crate) fn become_user(command: &mut Command, user: libc::uid_t, group: libc::gid_t) {
    let change = move || {
        // SAFETY: these calls take integers, and `groups` has room for the numbers named.
        unsafe {
            check(libc::setgroups(1, &group))?;
            check(libc::setgid(group))?;
            check(libc::setuid(user))?;
            let mut groups = [0; 2];
            let count = libc::getgroups(2, groups.as_mut_ptr());
            let same = own_ids()? == ([user; 3], [group; 3]) && count == 1 && groups[0] == group;
            let back = libc::setuid(0) == 0
                || libc::seteuid(0) == 0
                || libc::setgid(0) == 0
                || libc::setegid(0) == 0;
            if same && !back {
                return Ok(());
            }
        }
        Err(io::ErrorKind::PermissionDenied.into())
    };
    // SAFETY: between `fork` and `exec` it only makes system calls and allocates nothing.
    unsafe { command.pre_exec(change) };
}

/// The real, effective, and saved ids of the user and of the group of this process.
#[cfg(target_os = "macos")]
fn own_ids() -> io::Result<([libc::uid_t; 3], [libc::gid_t; 3])> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as libc::c_int;
    // SAFETY: `info` has `size` writable bytes.
    let read = unsafe {
        let flavor = libc::PROC_PIDTBSDINFO;
        libc::proc_pidinfo(libc::getpid(), flavor, 0, (&raw mut info).cast(), size)
    };
    if read != size {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let user = [info.pbi_ruid, info.pbi_uid, info.pbi_svuid];
    Ok((user, [info.pbi_rgid, info.pbi_gid, info.pbi_svgid]))
}

/// The real, effective, and saved ids of the user and of the group of this process.
#[cfg(target_os = "linux")]
fn own_ids() -> io::Result<([libc::uid_t; 3], [libc::gid_t; 3])> {
    let ([mut a, mut b, mut c], [mut d, mut e, mut f]) = ([0; 3], [0; 3]);
    // SAFETY: all pointers are valid during the calls.
    unsafe {
        check(libc::getresuid(&mut a, &mut b, &mut c))?;
        check(libc::getresgid(&mut d, &mut e, &mut f))?;
    }
    Ok(([a, b, c], [d, e, f]))
}

/// Eject the disk at `path`, for example `/dev/disk4`, if this very user attached it. For
/// a disk image that also detaches it. A volume of it must not be mounted any more.
///
/// It is the disk that was opened, also if the number gets another meaning meanwhile. The
/// group of a device can include other users, so only its owner counts.
#[cfg(target_os = "macos")]
pub fn eject(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
    /// `DKIOCEJECT` of `sys/disk.h`.
    const EJECT: libc::c_ulong = 0x2000_6415;
    let mut options = File::options();
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    let disk = options.read(true).open(path)?;
    let meta = disk.metadata()?;
    if !meta.file_type().is_block_device() || meta.uid() != own_euid() || own_euid() == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // SAFETY: `disk` is open during the call, which takes no argument.
    check(unsafe { libc::ioctl(disk.as_raw_fd(), EJECT) })
}

/// A mounted file system.
#[cfg(target_os = "macos")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    /// Where it comes from, for example `/dev/disk4s1`.
    pub from: String,
    pub path: PathBuf,
    /// The id of the user who mounted it.
    pub owner: u32,
}

/// All mounted file systems.
#[cfg(target_os = "macos")]
pub fn mounts() -> io::Result<Vec<Mount>> {
    let mut room = 64;
    loop {
        // SAFETY: `statfs` is plain data, and the size is the one of `list`.
        let mut list: Vec<libc::statfs> = vec![unsafe { std::mem::zeroed() }; room];
        let size = std::mem::size_of_val(list.as_slice()) as libc::c_int;
        let count = unsafe { libc::getfsstat(list.as_mut_ptr(), size, libc::MNT_NOWAIT) };
        let Ok(count) = usize::try_from(count) else {
            return Err(io::Error::last_os_error());
        };
        // A full list may lack some.
        if count == room {
            room *= 2;
            continue;
        }
        // SAFETY: the system ends both names with a zero.
        let text =
            |name: &[libc::c_char]| unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_bytes();
        let list = list[..count].iter().map(|mount| Mount {
            from: String::from_utf8_lossy(text(&mount.f_mntfromname)).into_owned(),
            path: OsStr::from_bytes(text(&mount.f_mntonname)).into(),
            owner: mount.f_owner,
        });
        return Ok(list.collect());
    }
}

pub(crate) fn own_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions.
    unsafe { libc::geteuid() }
}

#[derive(Debug)]
pub struct UnixIpcListener {
    listener: std::os::unix::net::UnixListener,
    path: PathBuf,
    /// The only user whose processes may connect.
    peer: u32,
    /// Limit of each read and write of an accepted stream.
    limit: Option<std::time::Duration>,
}

fn check_socket_path(path: &Path) -> io::Result<()> {
    let bytes = path.as_os_str().as_bytes();
    if !bytes.is_empty() && !bytes.contains(&0) && bytes.len() <= crate::ipc::MAX_UNIX_SOCKET_PATH {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "unix socket path length {} exceeds {} bytes: {}",
            bytes.len(),
            crate::ipc::MAX_UNIX_SOCKET_PATH,
            path.display()
        ),
    ))
}

impl UnixIpcListener {
    pub fn bind(endpoint: &crate::ipc::IpcEndpoint) -> io::Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if let crate::ipc::IpcEndpoint::UnixSocket(path) = endpoint
            && let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            check_socket_path(path)?;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        Self::bind_socket(endpoint)
    }

    /// See [`crate::LocalIpcListener::bind_for_user`].
    pub fn bind_for_user(endpoint: &crate::ipc::IpcEndpoint, user: u32) -> io::Result<Self> {
        let mut listener = Self::bind_socket(endpoint)?;
        std::os::unix::fs::chown(&listener.path, Some(user), None)?;
        listener.peer = user;
        listener.limit = Some(crate::ipc::OTHER_USER_TIMEOUT);
        Ok(listener)
    }

    fn bind_socket(endpoint: &crate::ipc::IpcEndpoint) -> io::Result<Self> {
        use std::os::unix::{fs::PermissionsExt, net::UnixListener};

        let path = match endpoint {
            crate::ipc::IpcEndpoint::UnixSocket(path) => path,
            crate::ipc::IpcEndpoint::NamedPipe(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "named pipes are only supported on Windows",
                ));
            }
        };
        check_socket_path(path)?;
        let listener = UnixListener::bind(path)?;
        let guard = Self {
            listener,
            path: path.to_path_buf(),
            peer: own_euid(),
            limit: None,
        };
        std::fs::set_permissions(&guard.path, std::fs::Permissions::from_mode(0o600))?;
        guard.listener.set_nonblocking(true)?;
        Ok(guard)
    }

    pub fn accept_timeout(
        &mut self,
        timeout: std::time::Duration,
    ) -> io::Result<Option<UnixIpcStream>> {
        let timeout_ms = if timeout.is_zero() {
            0
        } else {
            timeout.as_millis().clamp(1, i32::MAX as u128) as libc::c_int
        };
        let mut pfd = libc::pollfd {
            fd: self.listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let error = io::Error::last_os_error();
            // By a signal, for example the one that asks this process to end.
            let nobody = error.kind() == io::ErrorKind::Interrupted;
            return if nobody { Ok(None) } else { Err(error) };
        }
        if rc == 0 {
            return Ok(None);
        }
        match self.listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                verify_peer_euid(&stream, self.peer)?;
                stream.set_read_timeout(self.limit)?;
                stream.set_write_timeout(self.limit)?;
                Ok(Some(UnixIpcStream { stream }))
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                ) =>
            {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }
}

impl Drop for UnixIpcListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Debug)]
pub struct UnixIpcStream {
    stream: std::os::unix::net::UnixStream,
}

impl UnixIpcStream {
    pub fn connect(endpoint: &crate::ipc::IpcEndpoint) -> io::Result<Self> {
        Self::connect_to_user(endpoint, own_euid())
    }

    /// See [`crate::LocalIpcStream::connect_to_user`].
    pub fn connect_to_user(endpoint: &crate::ipc::IpcEndpoint, user: u32) -> io::Result<Self> {
        let path = match endpoint {
            crate::ipc::IpcEndpoint::UnixSocket(path) => path,
            crate::ipc::IpcEndpoint::NamedPipe(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "named pipes are only supported on Windows",
                ));
            }
        };
        let stream = std::os::unix::net::UnixStream::connect(path)?;
        verify_peer_euid(&stream, user)?;
        Ok(Self { stream })
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            stream: self.stream.try_clone()?,
        })
    }

    pub fn set_read_timeout(&mut self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    pub fn pair() -> io::Result<(Self, Self)> {
        let (a, b) = std::os::unix::net::UnixStream::pair()?;
        Ok((Self { stream: a }, Self { stream: b }))
    }
}

impl io::Read for UnixIpcStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

impl io::Write for UnixIpcStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

pub type LocalIpcListener = UnixIpcListener;
pub type LocalIpcStream = UnixIpcStream;

/// For tests that change or check which descriptors of the whole process an `exec`
/// closes: tests are threads of one process.
#[cfg(test)]
pub(crate) static DESCRIPTOR_FLAGS: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    /// The macOS supervisor uses this; the call itself works on any Unix.
    #[test]
    fn only_kept_descriptors_survive_an_exec() {
        let _alone = DESCRIPTOR_FLAGS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = xqua_test_support::scratch("fd-keep");
        let open = |name: &str| {
            let file = File::create(dir.join(name)).expect("file");
            set_inheritable(&file, true).expect("inheritable");
            file
        };
        let (kept, other) = (open("kept"), open("other"));
        close_on_exec_except(&[kept.as_raw_fd()]).expect("close");
        let closes = |file: &File| {
            let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0, "the descriptor stays open in this process");
            flags & libc::FD_CLOEXEC != 0
        };
        assert!(!closes(&kept));
        assert!(closes(&other));
    }

    #[test]
    fn caller_with_other_user_id_is_refused() {
        use std::{io::Read, time::Duration};
        let dir = xqua_test_support::scratch("peer");
        let endpoint = crate::IpcEndpoint::UnixSocket(dir.join("s"));
        let wait = Duration::from_secs(5);
        let mut listener = UnixIpcListener::bind_for_user(&endpoint, own_euid()).expect("bind");
        let mode = std::fs::metadata(dir.join("s")).expect("socket");
        assert_eq!(stat_of(&mode).mode & 0o777, 0o600);
        let _own = UnixIpcStream::connect(&endpoint).expect("connect");
        assert!(listener.accept_timeout(wait).expect("own user").is_some());

        listener.peer = own_euid() + 1;
        let mut other = UnixIpcStream::connect(&endpoint).expect("connect");
        let error = listener.accept_timeout(wait).expect_err("other user");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let mut answer = Vec::new();
        assert_eq!(other.read_to_end(&mut answer).unwrap_or(0), 0);
        let error = UnixIpcStream::connect_to_user(&endpoint, own_euid() + 1)
            .expect_err("a server of another user");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn reflink_missing_source_fails_and_leaves_no_dst() {
        let dir = xqua_test_support::scratch("unix-reflink");
        let missing = dir.join("missing");
        let dst = dir.join("dst");
        assert!(reflink(&missing, &dst).is_err());
        assert!(!dst.exists());

        #[cfg(target_os = "macos")]
        {
            let src = dir.join("src");
            std::fs::write(&src, b"hello").unwrap();
            let sub = dir.join("subdir");
            std::fs::create_dir_all(&sub).unwrap();
            assert_eq!(
                reflink(&sub, &dst).unwrap_err().raw_os_error(),
                Some(libc::EISDIR)
            );
            assert_eq!(
                reflink(Path::new("/tmp/a\0b"), &dst).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            if reflink(&src, &dst).is_ok() {
                assert_eq!(std::fs::read(&dst).unwrap(), b"hello");
                let _ = std::fs::remove_file(&dst);
            }
        }
    }
}
