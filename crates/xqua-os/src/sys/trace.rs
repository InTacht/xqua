//! Linux `seccomp-trace-v1` supervisor and non-Linux/non-target stubs.

#![allow(unsafe_code)]

/// Hidden argv marker that re-enters this binary as a ReadPatch trace supervisor.
#[cfg(unix)]
pub const SUPERVISE_TRACE_FLAG: &str = "--xqua-internal-supervise-trace";

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
mod imp {
    use crate::readpatch::{ReadPatchBackend, ReadPatchProbe};

    pub fn probe_read_patch() -> ReadPatchProbe {
        ReadPatchProbe {
            backend: ReadPatchBackend::Unsupported,
            detail: format!(
                "seccomp-trace-v1 is only supported on Linux x86_64/aarch64 (host: {}/{})",
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
        }
    }

    #[cfg(unix)]
    pub fn supervise_trace(_args: Vec<std::ffi::OsString>) -> ! {
        eprintln!("xqua supervisor: seccomp-trace-v1 is only supported on Linux x86_64/aarch64");
        std::process::exit(2);
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod imp {
    use std::{
        collections::{HashMap, HashSet},
        ffi::{CString, OsStr, OsString},
        fs::File,
        io::{self, Read, Write},
        os::unix::{
            ffi::{OsStrExt, OsStringExt},
            io::{FromRawFd, RawFd},
            process::ExitStatusExt,
        },
        path::{Path, PathBuf},
        process::ExitStatus,
        time::{Duration, SystemTime},
    };

    use crate::readpatch::{
        FOOTER_OK, FOOTER_SETUP_ERROR, FOOTER_TRUNCATED, FOOTER_UNTRACED, MAX_TRACE_EVENTS_RAW,
        MAX_TRACE_PATH_BYTES, MAX_TRACE_PIPE_BYTES, RawTraceKind, ReadPatchBackend, ReadPatchMode,
        ReadPatchProbe, TAG_DIR, TAG_NET_ATTEMPT, TAG_NONDET_PROBE, TAG_PATH, TAG_VANISHED,
        TAG_WRITE_CREATE, TAG_WRITE_MUTATION, TRACE_MAGIC, TraceSetupErrorKind,
    };

    const TRACE_DATA_FOREIGN_ARCH: u32 = 0xFFFF;
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JSET_K: u16 = 0x45;
    const BPF_RET_K: u16 = 0x06;
    #[cfg(target_arch = "x86_64")]
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;

    #[cfg(target_arch = "x86_64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xc000_00b7;

    const NR_OPENAT2: u32 = 437;
    const NR_FACCESSAT2: u32 = 439;
    const NR_IO_URING_SETUP: u32 = 425;
    const NR_IO_URING_ENTER: u32 = 426;

    #[cfg(target_arch = "x86_64")]
    const INTERCEPTED_SYSCALLS: &[u32] = &[
        libc::SYS_open as u32,
        libc::SYS_openat as u32,
        NR_OPENAT2,
        libc::SYS_stat as u32,
        libc::SYS_lstat as u32,
        libc::SYS_newfstatat as u32,
        libc::SYS_statx as u32,
        libc::SYS_access as u32,
        libc::SYS_faccessat as u32,
        NR_FACCESSAT2,
        libc::SYS_readlink as u32,
        libc::SYS_readlinkat as u32,
        libc::SYS_execve as u32,
        libc::SYS_execveat as u32,
        libc::SYS_getdents as u32,
        libc::SYS_getdents64 as u32,
        libc::SYS_chdir as u32,
    ];

    #[cfg(target_arch = "x86_64")]
    const IMPURITY_INTERCEPTED_SYSCALLS: &[u32] = &[
        libc::SYS_creat as u32,
        libc::SYS_unlink as u32,
        libc::SYS_unlinkat as u32,
        libc::SYS_mkdir as u32,
        libc::SYS_mkdirat as u32,
        libc::SYS_rmdir as u32,
        libc::SYS_rename as u32,
        libc::SYS_renameat as u32,
        libc::SYS_renameat2 as u32,
        libc::SYS_link as u32,
        libc::SYS_linkat as u32,
        libc::SYS_symlink as u32,
        libc::SYS_symlinkat as u32,
        libc::SYS_truncate as u32,
        libc::SYS_ftruncate as u32,
        libc::SYS_utimensat as u32,
        libc::SYS_chmod as u32,
        libc::SYS_fchmodat as u32,
        libc::SYS_chown as u32,
        libc::SYS_fchownat as u32,
        libc::SYS_lchown as u32,
        libc::SYS_setxattr as u32,
        libc::SYS_lsetxattr as u32,
        libc::SYS_removexattr as u32,
        libc::SYS_lremovexattr as u32,
        libc::SYS_mknod as u32,
        libc::SYS_mknodat as u32,
        NR_IO_URING_SETUP,
        NR_IO_URING_ENTER,
        libc::SYS_socket as u32,
        libc::SYS_connect as u32,
        libc::SYS_bind as u32,
        libc::SYS_sendto as u32,
        libc::SYS_sendmsg as u32,
    ];

    #[cfg(target_arch = "aarch64")]
    const INTERCEPTED_SYSCALLS: &[u32] = &[
        libc::SYS_openat as u32,
        NR_OPENAT2,
        libc::SYS_newfstatat as u32,
        libc::SYS_statx as u32,
        libc::SYS_faccessat as u32,
        NR_FACCESSAT2,
        libc::SYS_readlinkat as u32,
        libc::SYS_execve as u32,
        libc::SYS_execveat as u32,
        libc::SYS_getdents64 as u32,
        libc::SYS_chdir as u32,
    ];

    #[cfg(target_arch = "aarch64")]
    const IMPURITY_INTERCEPTED_SYSCALLS: &[u32] = &[
        libc::SYS_unlinkat as u32,
        libc::SYS_mkdirat as u32,
        libc::SYS_renameat as u32,
        libc::SYS_renameat2 as u32,
        libc::SYS_linkat as u32,
        libc::SYS_symlinkat as u32,
        libc::SYS_truncate as u32,
        libc::SYS_ftruncate as u32,
        libc::SYS_utimensat as u32,
        libc::SYS_fchmodat as u32,
        libc::SYS_fchownat as u32,
        libc::SYS_setxattr as u32,
        libc::SYS_lsetxattr as u32,
        libc::SYS_removexattr as u32,
        libc::SYS_lremovexattr as u32,
        libc::SYS_mknodat as u32,
        NR_IO_URING_SETUP,
        NR_IO_URING_ENTER,
        libc::SYS_socket as u32,
        libc::SYS_connect as u32,
        libc::SYS_bind as u32,
        libc::SYS_sendto as u32,
        libc::SYS_sendmsg as u32,
    ];

    fn bpf(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }

    pub(crate) fn build_seccomp_filter(sense_impurities: bool) -> Vec<libc::sock_filter> {
        let extra = if sense_impurities {
            IMPURITY_INTERCEPTED_SYSCALLS
        } else {
            &[]
        };
        let total_syscalls = INTERCEPTED_SYSCALLS.len() + extra.len();
        debug_assert!(total_syscalls <= usize::from(u8::MAX));
        let mut insns = Vec::with_capacity(total_syscalls + 8);
        // [0] Load seccomp_data.arch (offset 4)
        insns.push(bpf(BPF_LD_W_ABS, 0, 0, 4));
        // [1] If arch matches, skip foreign-arch return
        insns.push(bpf(BPF_JMP_JEQ_K, 1, 0, EXPECTED_AUDIT_ARCH));
        // [2] Foreign arch -> trap to tracer with TRACE_DATA_FOREIGN_ARCH
        insns.push(bpf(
            BPF_RET_K,
            0,
            0,
            libc::SECCOMP_RET_TRACE | TRACE_DATA_FOREIGN_ARCH,
        ));
        // [3] Load seccomp_data.nr (offset 0)
        insns.push(bpf(BPF_LD_W_ABS, 0, 0, 0));

        #[cfg(target_arch = "x86_64")]
        {
            // [4] Reject x32 syscalls (__X32_SYSCALL_BIT) to TRACE_DATA_FOREIGN_ARCH
            insns.push(bpf(BPF_JMP_JSET_K, 0, 1, X32_SYSCALL_BIT));
            // [5]
            insns.push(bpf(
                BPF_RET_K,
                0,
                0,
                libc::SECCOMP_RET_TRACE | TRACE_DATA_FOREIGN_ARCH,
            ));
        }

        let base = insns.len();
        let allow_idx = base + total_syscalls;
        let trace_idx = allow_idx + 1;
        for (offset, &nr) in INTERCEPTED_SYSCALLS.iter().chain(extra.iter()).enumerate() {
            let idx = base + offset;
            let jt = (trace_idx - (idx + 1)) as u8;
            insns.push(bpf(BPF_JMP_JEQ_K, jt, 0, nr));
        }
        insns.push(bpf(BPF_RET_K, 0, 0, libc::SECCOMP_RET_ALLOW));
        insns.push(bpf(BPF_RET_K, 0, 0, libc::SECCOMP_RET_TRACE));
        insns
    }

    fn last_errno() -> i32 {
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    fn waitpid_eintr(
        pid: libc::pid_t,
        status: &mut libc::c_int,
        options: libc::c_int,
    ) -> libc::pid_t {
        loop {
            let rc = unsafe { libc::waitpid(pid, status as *mut libc::c_int, options) };
            if rc < 0 && last_errno() == libc::EINTR {
                continue;
            }
            return rc;
        }
    }

    pub fn probe_read_patch() -> ReadPatchProbe {
        let mut action: u32 = libc::SECCOMP_RET_TRACE;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_GET_ACTION_AVAIL,
                0usize,
                &mut action as *mut u32,
            )
        };
        if rc != 0 {
            let err = last_errno();
            return ReadPatchProbe {
                backend: ReadPatchBackend::Unsupported,
                detail: format!("seccomp SECCOMP_RET_TRACE unavailable (errno={err})"),
            };
        }

        let mut allow_insn = [bpf(BPF_RET_K, 0, 0, libc::SECCOMP_RET_ALLOW)];
        let prog = libc::sock_fprog {
            len: allow_insn.len() as libc::c_ushort,
            filter: allow_insn.as_mut_ptr(),
        };

        // Fork a raw-syscall child so probing is async-signal-safe inside
        // multi-threaded libtest processes without re-execing `current_exe()`.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return ReadPatchProbe {
                backend: ReadPatchBackend::Unsupported,
                detail: format!("seccomp probe fork failed (errno={})", last_errno()),
            };
        }
        if pid == 0 {
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(10);
                }
                if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0 {
                    libc::_exit(11);
                }
                libc::raise(libc::SIGSTOP);
                if libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_SET_MODE_FILTER,
                    0usize,
                    &prog as *const libc::sock_fprog,
                ) != 0
                {
                    libc::_exit(12);
                }
                libc::_exit(0);
            }
        }

        let mut status: libc::c_int = 0;
        loop {
            let waited = waitpid_eintr(pid, &mut status, 0);
            if waited <= 0 {
                return ReadPatchProbe {
                    backend: ReadPatchBackend::Unsupported,
                    detail: format!("seccomp probe waitpid failed (errno={})", last_errno()),
                };
            }
            if libc::WIFEXITED(status) {
                let code = libc::WEXITSTATUS(status);
                return ReadPatchProbe {
                    backend: ReadPatchBackend::Unsupported,
                    detail: format!("seccomp probe failed pre-attach (code={code})"),
                };
            }
            if libc::WIFSIGNALED(status) {
                let sig = libc::WTERMSIG(status);
                return ReadPatchProbe {
                    backend: ReadPatchBackend::Unsupported,
                    detail: format!("seccomp probe killed by signal {sig}"),
                };
            }
            if libc::WIFSTOPPED(status) {
                let sig = libc::WSTOPSIG(status);
                if sig == libc::SIGSTOP {
                    break;
                }
                unsafe {
                    libc::ptrace(libc::PTRACE_CONT, pid, 0, sig);
                }
            }
        }

        let opts = (libc::PTRACE_O_TRACESECCOMP | libc::PTRACE_O_EXITKILL) as libc::c_long;
        if unsafe { libc::ptrace(libc::PTRACE_SETOPTIONS, pid, 0, opts) } != 0 {
            let err = last_errno();
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
            let _ = waitpid_eintr(pid, &mut status, 0);
            return ReadPatchProbe {
                backend: ReadPatchBackend::Unsupported,
                detail: format!("ptrace PTRACE_SETOPTIONS failed (errno={err})"),
            };
        }
        if unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0, 0) } != 0 {
            let err = last_errno();
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
            let _ = waitpid_eintr(pid, &mut status, 0);
            return ReadPatchProbe {
                backend: ReadPatchBackend::Unsupported,
                detail: format!("ptrace PTRACE_CONT failed (errno={err})"),
            };
        }

        loop {
            let waited = waitpid_eintr(pid, &mut status, 0);
            if waited <= 0 {
                return ReadPatchProbe {
                    backend: ReadPatchBackend::Unsupported,
                    detail: format!(
                        "seccomp probe final waitpid failed (errno={})",
                        last_errno()
                    ),
                };
            }
            if libc::WIFEXITED(status) {
                let code = libc::WEXITSTATUS(status);
                if code == 0 {
                    return ReadPatchProbe {
                        backend: ReadPatchBackend::SeccompTraceV1,
                        detail: "seccomp-trace-v1 available".to_string(),
                    };
                }
                return ReadPatchProbe {
                    backend: ReadPatchBackend::Unsupported,
                    detail: format!("seccomp filter setup failed in probe (code={code})"),
                };
            }
            if libc::WIFSIGNALED(status) {
                return ReadPatchProbe {
                    backend: ReadPatchBackend::Unsupported,
                    detail: format!("seccomp probe signaled ({})", libc::WTERMSIG(status)),
                };
            }
            if libc::WIFSTOPPED(status) {
                let sig = libc::WSTOPSIG(status);
                let forward = if sig == libc::SIGTRAP || sig == libc::SIGSTOP {
                    0
                } else {
                    sig
                };
                unsafe {
                    libc::ptrace(libc::PTRACE_CONT, pid, 0, forward);
                }
            }
        }
    }

    fn set_cloexec_raw(fd: RawFd) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn raw_pipe_cloexec() -> io::Result<(RawFd, RawFd)> {
        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((fds[0], fds[1]))
    }

    fn write_all_fd(fd: RawFd, mut buf: &[u8]) -> Result<(), i32> {
        while !buf.is_empty() {
            let rc = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
            if rc < 0 {
                let err = last_errno();
                if err == libc::EINTR {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Err(libc::EPIPE);
            }
            buf = &buf[rc as usize..];
        }
        Ok(())
    }

    fn read_exact_fd(fd: RawFd, mut buf: &mut [u8]) -> Result<bool, i32> {
        let total = buf.len();
        while !buf.is_empty() {
            let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if rc < 0 {
                let err = last_errno();
                if err == libc::EINTR {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return if buf.len() == total {
                    Ok(false)
                } else {
                    Err(libc::EPIPE)
                };
            }
            buf = &mut buf[rc as usize..];
        }
        Ok(true)
    }

    fn send_hs(fd: RawFd, tag: u8, subkind: u8, errno_val: i32) {
        let mut msg = [0u8; 6];
        msg[0] = tag;
        msg[1] = subkind;
        msg[2..6].copy_from_slice(&errno_val.to_le_bytes());
        let _ = write_all_fd(fd, &msg);
    }

    fn execve_or_exit(
        tool: &CString,
        argv_ptrs: &[*const libc::c_char],
        envp_ptrs: &[*const libc::c_char],
    ) -> ! {
        unsafe {
            libc::execve(tool.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
        }
        let msg = b"xqua supervisor: failed to exec target\n";
        let _ = write_all_fd(libc::STDERR_FILENO, msg);
        unsafe { libc::_exit(127) }
    }

    /// State of a path just before the first system call that named it.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FirstSeen {
        /// Absent, or created after the run started.
        NotAnInput,
        /// Resolves to an existing file or directory.
        Exists,
        /// A symlink whose target does not exist.
        DanglingLink,
    }

    /// Clock that stamps new inodes, so a birth time compares with it exactly.
    fn inode_clock_now() -> SystemTime {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe { libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut ts) };
        SystemTime::UNIX_EPOCH + Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
    }

    struct TraceStream {
        file: File,
        bytes_written: usize,
        seen: HashSet<(u8, Vec<u8>)>,
        /// Every path named so far, and how it existed at that moment.
        first_seen: HashMap<Vec<u8>, FirstSeen>,
        started: SystemTime,
        truncated_reason: Option<String>,
        untraced_reason: Option<(i32, String)>,
    }

    impl TraceStream {
        fn new(file: File) -> Self {
            Self {
                file,
                bytes_written: 0,
                seen: HashSet::new(),
                first_seen: HashMap::new(),
                started: inode_clock_now(),
                truncated_reason: None,
                untraced_reason: None,
            }
        }

        fn write_magic(&mut self) -> io::Result<()> {
            self.file.write_all(TRACE_MAGIC)?;
            self.bytes_written += TRACE_MAGIC.len();
            Ok(())
        }

        fn mark_truncated(&mut self, reason: &str) {
            if self.truncated_reason.is_none() {
                self.truncated_reason = Some(reason.to_string());
            }
        }

        fn mark_untraced(&mut self, errno: i32, reason: &str) {
            if self.untraced_reason.is_none() {
                self.untraced_reason = Some((errno, reason.to_string()));
            }
        }

        fn active(&self) -> bool {
            self.truncated_reason.is_none() && self.untraced_reason.is_none()
        }

        fn emit(&mut self, kind: RawTraceKind, abs_path: Vec<u8>) {
            if !self.active() || abs_path.is_empty() {
                return;
            }
            if abs_path.len() > MAX_TRACE_PATH_BYTES {
                self.mark_truncated("path_too_long");
                return;
            }
            let tag = match kind {
                RawTraceKind::Path => TAG_PATH,
                RawTraceKind::Dir => TAG_DIR,
                RawTraceKind::WriteCreate => TAG_WRITE_CREATE,
                RawTraceKind::WriteMutation => TAG_WRITE_MUTATION,
                RawTraceKind::NetAttempt => TAG_NET_ATTEMPT,
                RawTraceKind::NondetProbe => TAG_NONDET_PROBE,
                RawTraceKind::Vanished => TAG_VANISHED,
            };
            let key = (tag, abs_path);
            if self.seen.contains(&key) {
                return;
            }
            if self.seen.len() >= MAX_TRACE_EVENTS_RAW {
                self.mark_truncated("raw_event_cap");
                return;
            }
            let frame_len = 1 + 4 + key.1.len();
            if self.bytes_written + frame_len + 256 > MAX_TRACE_PIPE_BYTES {
                self.mark_truncated("pipe_byte_cap");
                return;
            }
            let mut header = [0u8; 5];
            header[0] = tag;
            header[1..5].copy_from_slice(&(key.1.len() as u32).to_le_bytes());
            if self.file.write_all(&header).is_err() || self.file.write_all(&key.1).is_err() {
                return;
            }
            self.bytes_written += frame_len;
            if matches!(
                kind,
                RawTraceKind::Path
                    | RawTraceKind::Dir
                    | RawTraceKind::WriteCreate
                    | RawTraceKind::WriteMutation
            ) && !self.first_seen.contains_key(&key.1)
            {
                let state = self.look_at(&key.1);
                self.first_seen.insert(key.1.clone(), state);
            }
            self.seen.insert(key);
        }

        /// The tracee is stopped at the entry of the call that names `path`,
        /// so the call itself has not changed anything yet.
        fn look_at(&self, path: &[u8]) -> FirstSeen {
            let path = Path::new(OsStr::from_bytes(path));
            match std::fs::metadata(path) {
                // Absence was the state before the run, and that is what the
                // patch records for a path that is gone at its end.
                // ceiling: a file another process creates or replaces during
                // the run, and the action then deletes, counts as the action's
                // own, revisit: when `rename` and `mkdir` are traced for every
                // action.
                Ok(meta) if meta.created().is_ok_and(|born| born > self.started) => {
                    FirstSeen::NotAnInput
                }
                Ok(_) => FirstSeen::Exists,
                Err(_) if std::fs::symlink_metadata(path).is_ok() => FirstSeen::DanglingLink,
                Err(_) => FirstSeen::NotAnInput,
            }
        }

        /// Report every path that existed when first named and is gone now.
        fn emit_vanished(&mut self) {
            for (path, state) in std::mem::take(&mut self.first_seen) {
                let on_disk = Path::new(OsStr::from_bytes(&path));
                let now = match state {
                    FirstSeen::NotAnInput => continue,
                    FirstSeen::Exists => std::fs::metadata(on_disk),
                    FirstSeen::DanglingLink => std::fs::symlink_metadata(on_disk),
                };
                if now.is_err() {
                    self.emit(RawTraceKind::Vanished, path);
                }
            }
        }

        fn write_footer_ok(&mut self) {
            let _ = self.file.write_all(&[FOOTER_OK]);
        }

        fn write_footer_truncated(&mut self, reason: &str) {
            let bytes = reason.as_bytes();
            let len = bytes.len().min(u16::MAX as usize);
            let mut hdr = [0u8; 3];
            hdr[0] = FOOTER_TRUNCATED;
            hdr[1..3].copy_from_slice(&(len as u16).to_le_bytes());
            let _ = self.file.write_all(&hdr);
            let _ = self.file.write_all(&bytes[..len]);
        }

        fn write_footer_untraced(&mut self, errno: i32, reason: &str) {
            let bytes = reason.as_bytes();
            let len = bytes.len().min(u16::MAX as usize);
            let mut hdr = [0u8; 7];
            hdr[0] = FOOTER_UNTRACED;
            hdr[1..5].copy_from_slice(&errno.to_le_bytes());
            hdr[5..7].copy_from_slice(&(len as u16).to_le_bytes());
            let _ = self.file.write_all(&hdr);
            let _ = self.file.write_all(&bytes[..len]);
        }

        fn write_footer_setup_error(
            &mut self,
            kind: TraceSetupErrorKind,
            errno: i32,
            reason: &str,
        ) {
            let bytes = reason.as_bytes();
            let len = bytes.len().min(u16::MAX as usize);
            let mut hdr = [0u8; 8];
            hdr[0] = FOOTER_SETUP_ERROR;
            hdr[1] = kind.to_wire();
            hdr[2..6].copy_from_slice(&errno.to_le_bytes());
            hdr[6..8].copy_from_slice(&(len as u16).to_le_bytes());
            let _ = self.file.write_all(&hdr);
            let _ = self.file.write_all(&bytes[..len]);
        }

        fn finish(mut self, root_status: Option<libc::c_int>) {
            self.emit_vanished();
            if let Some((errno, reason)) = self.untraced_reason.take() {
                self.write_footer_untraced(errno, &reason);
            } else if let Some(reason) = self.truncated_reason.take() {
                self.write_footer_truncated(&reason);
            } else if root_status.is_none() {
                self.write_footer_setup_error(
                    TraceSetupErrorKind::SetupFailed,
                    0,
                    "traced supervisor ended without root process status",
                );
            } else {
                self.write_footer_ok();
            }
        }
    }

    fn exit_from_raw_wait_status(raw: libc::c_int) -> ! {
        if libc::WIFEXITED(raw) {
            std::process::exit(libc::WEXITSTATUS(raw));
        }
        if libc::WIFSIGNALED(raw) {
            let sig = libc::WTERMSIG(raw);
            unsafe {
                libc::signal(sig, libc::SIG_DFL);
                libc::raise(sig);
            }
            std::process::exit(128 + sig);
        }
        let status = ExitStatus::from_raw(raw);
        crate::sys::unix::exit_with_child_status(status)
    }

    fn wait_and_forward_untraced(
        child: libc::pid_t,
        watch: File,
        foreground: bool,
        mut stream: TraceStream,
        errno: i32,
        reason: &str,
    ) -> ! {
        stream.write_footer_untraced(errno, reason);
        drop(stream);
        crate::sys::unix::install_supervisor_signals_and_watcher_for_child(
            watch, foreground, child,
        );
        let mut status: libc::c_int = 0;
        let waited = waitpid_eintr(child, &mut status, 0);
        if waited < 0 {
            std::process::exit(1);
        }
        exit_from_raw_wait_status(status);
    }

    fn abort_before_exec(
        child: libc::pid_t,
        mut stream: TraceStream,
        kind: TraceSetupErrorKind,
        errno: i32,
        reason: &str,
    ) -> ! {
        unsafe {
            libc::kill(child, libc::SIGKILL);
        }
        let mut status: libc::c_int = 0;
        let _ = waitpid_eintr(child, &mut status, 0);
        stream.write_footer_setup_error(kind, errno, reason);
        drop(stream);
        std::process::exit(125);
    }

    fn spawn_traced_death_watcher(watch: File) {
        std::thread::spawn(move || {
            let mut watch = watch;
            let mut buf = [0u8; 1];
            loop {
                match watch.read(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            // PTRACE_O_EXITKILL is armed on all tracked tracees; exiting here
            // makes the kernel SIGKILL the entire traced tree atomically.
            unsafe {
                libc::_exit(130);
            }
        });
    }

    pub fn supervise_trace(mut args: Vec<OsString>) -> ! {
        if args.len() < 8 {
            eprintln!("xqua supervisor: malformed trace invocation");
            std::process::exit(2);
        }
        let death_fd: RawFd = match args[0].to_str().and_then(|s| s.parse().ok()) {
            Some(fd) => fd,
            None => {
                eprintln!("xqua supervisor: bad death descriptor");
                std::process::exit(2);
            }
        };
        let trace_fd: RawFd = match args[1].to_str().and_then(|s| s.parse().ok()) {
            Some(fd) => fd,
            None => {
                eprintln!("xqua supervisor: bad trace descriptor");
                std::process::exit(2);
            }
        };
        let ll_fd: RawFd = match args[2].to_str().and_then(|s| s.parse().ok()) {
            Some(fd) => fd,
            None => {
                eprintln!("xqua supervisor: bad landlock descriptor");
                std::process::exit(2);
            }
        };
        let mode = match args[3].to_str().and_then(ReadPatchMode::parse) {
            Some(mode @ (ReadPatchMode::Auto | ReadPatchMode::Require)) => mode,
            _ => {
                eprintln!("xqua supervisor: bad trace mode");
                std::process::exit(2);
            }
        };
        let foreground = match args[4].to_str() {
            Some("0") => false,
            Some("1") => true,
            _ => {
                eprintln!("xqua supervisor: bad foreground flag");
                std::process::exit(2);
            }
        };
        let sense_impurities = match args[5].to_str() {
            Some("0") => false,
            Some("1") => true,
            _ => {
                eprintln!("xqua supervisor: bad impurity flag");
                std::process::exit(2);
            }
        };
        let invoked = args.remove(6);
        let tool = PathBuf::from(args.remove(6));
        let rest = args.split_off(6);

        let _ = set_cloexec_raw(death_fd);
        let _ = set_cloexec_raw(trace_fd);
        if ll_fd >= 0 {
            let _ = set_cloexec_raw(ll_fd);
        }

        let watch = unsafe { File::from_raw_fd(death_fd) };
        let trace_file = unsafe { File::from_raw_fd(trace_fd) };
        let mut stream = TraceStream::new(trace_file);
        if let Err(err) = stream.write_magic() {
            eprintln!("xqua supervisor: failed to write trace header: {err}");
            std::process::exit(125);
        }

        // Pre-build CString buffers and seccomp filter before fork() so the
        // child never allocates between fork() and execve().
        let c_tool = match CString::new(tool.as_os_str().as_bytes()) {
            Ok(c) => c,
            Err(_) => {
                stream.write_footer_setup_error(
                    TraceSetupErrorKind::SetupFailed,
                    libc::EINVAL,
                    "nul byte in tool path",
                );
                std::process::exit(125);
            }
        };
        let mut c_argv = Vec::with_capacity(1 + rest.len());
        // Rust toolchain drivers probe `./<argv[0]>` in CWD when given a bare
        // name, polluting workspace-rooted ReadPatch traces with `Absent("rustc")`.
        let use_tool_as_arg0 = matches!(
            invoked.to_str(),
            Some("rustc" | "clippy-driver" | "rustdoc")
        ) && tool.file_name() == Some(invoked.as_os_str());
        if use_tool_as_arg0 {
            c_argv.push(c_tool.clone());
        } else {
            match CString::new(invoked.into_vec()) {
                Ok(c) => c_argv.push(c),
                Err(_) => {
                    stream.write_footer_setup_error(
                        TraceSetupErrorKind::SetupFailed,
                        libc::EINVAL,
                        "nul byte in arg0",
                    );
                    std::process::exit(125);
                }
            }
        }
        for arg in rest {
            match CString::new(arg.into_vec()) {
                Ok(c) => c_argv.push(c),
                Err(_) => {
                    stream.write_footer_setup_error(
                        TraceSetupErrorKind::SetupFailed,
                        libc::EINVAL,
                        "nul byte in argv",
                    );
                    std::process::exit(125);
                }
            }
        }
        let mut argv_ptrs: Vec<*const libc::c_char> = c_argv.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let mut c_envp = Vec::new();
        for (k, v) in std::env::vars_os() {
            let mut kv = k.into_vec();
            kv.push(b'=');
            kv.extend_from_slice(&v.into_vec());
            if let Ok(c) = CString::new(kv) {
                c_envp.push(c);
            }
        }
        let mut envp_ptrs: Vec<*const libc::c_char> = c_envp.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(std::ptr::null());

        let mut bpf_insns = build_seccomp_filter(sense_impurities);
        let bpf_prog = libc::sock_fprog {
            len: bpf_insns.len() as libc::c_ushort,
            filter: bpf_insns.as_mut_ptr(),
        };

        let (hs_r, hs_w) = match raw_pipe_cloexec() {
            Ok(pair) => pair,
            Err(err) => {
                stream.write_footer_setup_error(
                    TraceSetupErrorKind::SetupFailed,
                    err.raw_os_error().unwrap_or(0),
                    &format!("handshake pipe2 failed: {err}"),
                );
                std::process::exit(125);
            }
        };
        let (sync_r, sync_w) = match raw_pipe_cloexec() {
            Ok(pair) => pair,
            Err(err) => {
                unsafe {
                    libc::close(hs_r);
                    libc::close(hs_w);
                }
                stream.write_footer_setup_error(
                    TraceSetupErrorKind::SetupFailed,
                    err.raw_os_error().unwrap_or(0),
                    &format!("sync pipe2 failed: {err}"),
                );
                std::process::exit(125);
            }
        };

        // Fork while strictly single-threaded (watcher thread spawns after handshake).
        let child = unsafe { libc::fork() };
        if child < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(hs_r);
                libc::close(hs_w);
                libc::close(sync_r);
                libc::close(sync_w);
            }
            stream.write_footer_setup_error(
                TraceSetupErrorKind::SetupFailed,
                err.raw_os_error().unwrap_or(0),
                &format!("fork failed: {err}"),
            );
            std::process::exit(125);
        }

        if child == 0 {
            unsafe {
                libc::close(death_fd);
                libc::close(trace_fd);
                libc::close(hs_r);
                libc::close(sync_w);

                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    let e = last_errno();
                    send_hs(hs_w, b'E', TraceSetupErrorKind::SetupFailed.to_wire(), e);
                    libc::_exit(125);
                }
                if ll_fd >= 0 {
                    if libc::syscall(libc::SYS_landlock_restrict_self, ll_fd, 0) != 0 {
                        let e = last_errno();
                        send_hs(hs_w, b'E', TraceSetupErrorKind::SandboxFailed.to_wire(), e);
                        libc::_exit(126);
                    }
                    libc::close(ll_fd);
                }
                if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0 {
                    let e = last_errno();
                    if mode == ReadPatchMode::Require {
                        send_hs(hs_w, b'E', TraceSetupErrorKind::Unsupported.to_wire(), e);
                        libc::_exit(125);
                    }
                    send_hs(hs_w, b'U', 0, e);
                    libc::close(hs_w);
                    libc::close(sync_r);
                    execve_or_exit(&c_tool, &argv_ptrs, &envp_ptrs);
                }

                send_hs(hs_w, b'S', 0, 0);
                libc::raise(libc::SIGSTOP);

                let mut cmd = [0u8; 1];
                match read_exact_fd(sync_r, &mut cmd) {
                    Ok(true) if cmd[0] == 1 => {
                        if libc::syscall(
                            libc::SYS_seccomp,
                            libc::SECCOMP_SET_MODE_FILTER,
                            0usize,
                            &bpf_prog as *const libc::sock_fprog,
                        ) != 0
                        {
                            let e = last_errno();
                            if mode == ReadPatchMode::Require {
                                send_hs(hs_w, b'E', TraceSetupErrorKind::Unsupported.to_wire(), e);
                                libc::_exit(125);
                            }
                            send_hs(hs_w, b'U', 0, e);
                            // Stop so supervisor can PTRACE_DETACH before execve.
                            libc::raise(libc::SIGSTOP);
                            libc::close(hs_w);
                            libc::close(sync_r);
                            execve_or_exit(&c_tool, &argv_ptrs, &envp_ptrs);
                        }
                        send_hs(hs_w, b'T', 0, 0);
                        libc::close(hs_w);
                        libc::close(sync_r);
                        execve_or_exit(&c_tool, &argv_ptrs, &envp_ptrs);
                    }
                    Ok(true) if cmd[0] == 0 => {
                        libc::close(hs_w);
                        libc::close(sync_r);
                        execve_or_exit(&c_tool, &argv_ptrs, &envp_ptrs);
                    }
                    _ => libc::_exit(125),
                }
            }
        }

        // Supervisor parent
        unsafe {
            libc::close(hs_w);
            libc::close(sync_r);
            if ll_fd >= 0 {
                libc::close(ll_fd);
            }
        }

        let mut hs_msg = [0u8; 6];
        match read_exact_fd(hs_r, &mut hs_msg) {
            Ok(true) => {}
            _ => {
                unsafe {
                    libc::close(hs_r);
                    libc::close(sync_w);
                }
                abort_before_exec(
                    child,
                    stream,
                    TraceSetupErrorKind::SetupFailed,
                    0,
                    "trace handshake failed before attach",
                );
            }
        }

        let msg_errno = i32::from_le_bytes([hs_msg[2], hs_msg[3], hs_msg[4], hs_msg[5]]);
        match hs_msg[0] {
            b'E' => {
                unsafe {
                    libc::close(hs_r);
                    libc::close(sync_w);
                }
                let kind = TraceSetupErrorKind::from_wire(hs_msg[1])
                    .unwrap_or(TraceSetupErrorKind::SetupFailed);
                let reason = match kind {
                    TraceSetupErrorKind::SandboxFailed => {
                        format!("landlock_restrict_self failed (errno={msg_errno})")
                    }
                    TraceSetupErrorKind::Unsupported => {
                        format!("ptrace PTRACE_TRACEME blocked (errno={msg_errno})")
                    }
                    TraceSetupErrorKind::SetupFailed => {
                        format!("trace child setup failed (errno={msg_errno})")
                    }
                };
                abort_before_exec(child, stream, kind, msg_errno, &reason);
            }
            b'U' => {
                unsafe {
                    libc::close(hs_r);
                    libc::close(sync_w);
                }
                wait_and_forward_untraced(
                    child,
                    watch,
                    foreground,
                    stream,
                    msg_errno,
                    &format!("ptrace PTRACE_TRACEME unavailable (errno={msg_errno})"),
                );
            }
            b'S' => {}
            other => {
                unsafe {
                    libc::close(hs_r);
                    libc::close(sync_w);
                }
                abort_before_exec(
                    child,
                    stream,
                    TraceSetupErrorKind::SetupFailed,
                    0,
                    &format!("unexpected handshake tag 0x{other:02x}"),
                );
            }
        }

        let mut st: libc::c_int = 0;
        loop {
            let waited = waitpid_eintr(child, &mut st, 0);
            if waited <= 0 || libc::WIFEXITED(st) || libc::WIFSIGNALED(st) {
                unsafe {
                    libc::close(hs_r);
                    libc::close(sync_w);
                }
                abort_before_exec(
                    child,
                    stream,
                    TraceSetupErrorKind::SetupFailed,
                    0,
                    "traced child terminated during SIGSTOP handshake",
                );
            }
            if libc::WIFSTOPPED(st) {
                let sig = libc::WSTOPSIG(st);
                if sig == libc::SIGSTOP {
                    break;
                }
                unsafe {
                    libc::ptrace(libc::PTRACE_CONT, child, 0, sig);
                }
            }
        }

        let ptrace_opts = (libc::PTRACE_O_TRACESECCOMP
            | libc::PTRACE_O_TRACEFORK
            | libc::PTRACE_O_TRACEVFORK
            | libc::PTRACE_O_TRACECLONE
            | libc::PTRACE_O_TRACEEXEC
            | libc::PTRACE_O_EXITKILL) as libc::c_long;
        if unsafe { libc::ptrace(libc::PTRACE_SETOPTIONS, child, 0, ptrace_opts) } != 0 {
            let err = last_errno();
            if mode == ReadPatchMode::Require {
                unsafe {
                    libc::close(hs_r);
                    libc::close(sync_w);
                }
                abort_before_exec(
                    child,
                    stream,
                    TraceSetupErrorKind::Unsupported,
                    err,
                    &format!("ptrace PTRACE_SETOPTIONS failed (errno={err})"),
                );
            }
            let _ = write_all_fd(sync_w, &[0u8]);
            unsafe {
                libc::close(hs_r);
                libc::close(sync_w);
                libc::ptrace(libc::PTRACE_DETACH, child, 0, 0);
            }
            wait_and_forward_untraced(
                child,
                watch,
                foreground,
                stream,
                err,
                &format!("ptrace PTRACE_SETOPTIONS unavailable (errno={err})"),
            );
        }

        if write_all_fd(sync_w, &[1u8]).is_err() {
            unsafe {
                libc::close(hs_r);
                libc::close(sync_w);
            }
            abort_before_exec(
                child,
                stream,
                TraceSetupErrorKind::SetupFailed,
                last_errno(),
                "failed to send INSTALL_SECCOMP command",
            );
        }
        unsafe {
            libc::close(sync_w);
            libc::ptrace(libc::PTRACE_CONT, child, 0, 0);
        }

        let mut hs2 = [0u8; 6];
        match read_exact_fd(hs_r, &mut hs2) {
            Ok(true) => {}
            _ => {
                unsafe {
                    libc::close(hs_r);
                }
                abort_before_exec(
                    child,
                    stream,
                    TraceSetupErrorKind::SetupFailed,
                    0,
                    "trace handshake failed after seccomp install",
                );
            }
        }
        unsafe {
            libc::close(hs_r);
        }
        let hs2_errno = i32::from_le_bytes([hs2[2], hs2[3], hs2[4], hs2[5]]);
        match hs2[0] {
            b'T' => {}
            b'U' => {
                loop {
                    let waited = waitpid_eintr(child, &mut st, 0);
                    if waited <= 0 || libc::WIFEXITED(st) || libc::WIFSIGNALED(st) {
                        abort_before_exec(
                            child,
                            stream,
                            TraceSetupErrorKind::SetupFailed,
                            hs2_errno,
                            "traced child exited before PTRACE_DETACH",
                        );
                    }
                    if libc::WIFSTOPPED(st) {
                        let sig = libc::WSTOPSIG(st);
                        if sig == libc::SIGSTOP {
                            break;
                        }
                        unsafe {
                            libc::ptrace(libc::PTRACE_CONT, child, 0, sig);
                        }
                    }
                }
                unsafe {
                    libc::ptrace(libc::PTRACE_DETACH, child, 0, 0);
                }
                wait_and_forward_untraced(
                    child,
                    watch,
                    foreground,
                    stream,
                    hs2_errno,
                    &format!("seccomp SECCOMP_SET_MODE_FILTER unavailable (errno={hs2_errno})"),
                );
            }
            b'E' => {
                let kind = TraceSetupErrorKind::from_wire(hs2[1])
                    .unwrap_or(TraceSetupErrorKind::Unsupported);
                abort_before_exec(
                    child,
                    stream,
                    kind,
                    hs2_errno,
                    &format!("seccomp SECCOMP_SET_MODE_FILTER failed (errno={hs2_errno})"),
                );
            }
            other => {
                abort_before_exec(
                    child,
                    stream,
                    TraceSetupErrorKind::SetupFailed,
                    0,
                    &format!("unexpected post-seccomp handshake tag 0x{other:02x}"),
                );
            }
        }

        // Handshake complete: install signal handlers and spawn the death-pipe
        // watcher thread strictly after fork() + handshake.
        crate::sys::unix::install_traced_supervisor_signals(foreground, child);
        spawn_traced_death_watcher(watch);

        let root_status = run_ptrace_loop(child, &mut stream, sense_impurities);
        stream.finish(root_status);
        if let Some(raw) = root_status {
            exit_from_raw_wait_status(raw);
        }
        std::process::exit(1);
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum TidState {
        PendingAttach,
        AwaitingInitialStop,
        Running,
    }

    fn run_ptrace_loop(
        root_pid: libc::pid_t,
        stream: &mut TraceStream,
        sense_impurities: bool,
    ) -> Option<libc::c_int> {
        let mut tracked_tids: HashMap<libc::pid_t, TidState> = HashMap::new();
        tracked_tids.insert(root_pid, TidState::Running);
        let mut root_status: Option<libc::c_int> = None;

        loop {
            let mut status: libc::c_int = 0;
            let pid = waitpid_eintr(-1, &mut status, libc::__WALL);
            if pid < 0 {
                break;
            }
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                tracked_tids.remove(&pid);
                if pid == root_pid {
                    root_status = Some(status);
                    break;
                }
                continue;
            }
            if !libc::WIFSTOPPED(status) {
                continue;
            }

            let sig = libc::WSTOPSIG(status);
            let event = (status >> 16) as libc::c_int;

            if event == libc::PTRACE_EVENT_FORK
                || event == libc::PTRACE_EVENT_VFORK
                || event == libc::PTRACE_EVENT_CLONE
            {
                let mut msg: libc::c_ulong = 0;
                if unsafe {
                    libc::ptrace(
                        libc::PTRACE_GETEVENTMSG,
                        pid,
                        0,
                        &mut msg as *mut libc::c_ulong,
                    )
                } == 0
                    && msg > 0
                {
                    let new_tid = msg as libc::pid_t;
                    match tracked_tids.get(&new_tid).copied() {
                        Some(TidState::PendingAttach) => {
                            tracked_tids.insert(new_tid, TidState::Running);
                            unsafe {
                                libc::ptrace(libc::PTRACE_CONT, new_tid, 0, 0);
                            }
                        }
                        _ => {
                            tracked_tids.insert(new_tid, TidState::AwaitingInitialStop);
                        }
                    }
                }
                unsafe {
                    libc::ptrace(libc::PTRACE_CONT, pid, 0, 0);
                }
                continue;
            }

            if event == libc::PTRACE_EVENT_EXEC {
                let mut old_tid: libc::c_ulong = 0;
                if unsafe {
                    libc::ptrace(
                        libc::PTRACE_GETEVENTMSG,
                        pid,
                        0,
                        &mut old_tid as *mut libc::c_ulong,
                    )
                } == 0
                {
                    let former = old_tid as libc::pid_t;
                    if former > 0 && former != pid {
                        tracked_tids.remove(&former);
                    }
                }
                tracked_tids.insert(pid, TidState::Running);
                unsafe {
                    libc::ptrace(libc::PTRACE_CONT, pid, 0, 0);
                }
                continue;
            }

            if event == libc::PTRACE_EVENT_SECCOMP {
                tracked_tids.insert(pid, TidState::Running);
                let mut msg: libc::c_ulong = 0;
                let msg_ok = unsafe {
                    libc::ptrace(
                        libc::PTRACE_GETEVENTMSG,
                        pid,
                        0,
                        &mut msg as *mut libc::c_ulong,
                    )
                } == 0;
                if msg_ok && (msg as u32) == TRACE_DATA_FOREIGN_ARCH {
                    stream.mark_untraced(0, "foreign_syscall_abi");
                } else if stream.active() {
                    observe_seccomp_stop(pid, stream, sense_impurities);
                }
                unsafe {
                    libc::ptrace(libc::PTRACE_CONT, pid, 0, 0);
                }
                continue;
            }

            match tracked_tids.get(&pid).copied() {
                None => {
                    if sig == libc::SIGSTOP {
                        tracked_tids.insert(pid, TidState::PendingAttach);
                    } else {
                        tracked_tids.insert(pid, TidState::Running);
                        unsafe {
                            libc::ptrace(libc::PTRACE_CONT, pid, 0, sig);
                        }
                    }
                }
                Some(TidState::PendingAttach) => {
                    // Wait for parent's PTRACE_EVENT_FORK/VFORK/CLONE before continuing.
                }
                Some(TidState::AwaitingInitialStop) => {
                    if sig == libc::SIGSTOP {
                        tracked_tids.insert(pid, TidState::Running);
                        unsafe {
                            libc::ptrace(libc::PTRACE_CONT, pid, 0, 0);
                        }
                    } else {
                        let mut siginfo: libc::siginfo_t = unsafe { std::mem::zeroed() };
                        let ok = unsafe {
                            libc::ptrace(
                                libc::PTRACE_GETSIGINFO,
                                pid,
                                0,
                                &mut siginfo as *mut libc::siginfo_t,
                            )
                        } == 0;
                        let forward = if ok { sig } else { 0 };
                        unsafe {
                            libc::ptrace(libc::PTRACE_CONT, pid, 0, forward);
                        }
                    }
                }
                Some(TidState::Running) => {
                    let mut siginfo: libc::siginfo_t = unsafe { std::mem::zeroed() };
                    let rc = unsafe {
                        libc::ptrace(
                            libc::PTRACE_GETSIGINFO,
                            pid,
                            0,
                            &mut siginfo as *mut libc::siginfo_t,
                        )
                    };
                    if rc == 0 {
                        unsafe {
                            libc::ptrace(libc::PTRACE_CONT, pid, 0, sig);
                        }
                    } else if last_errno() == libc::EINVAL {
                        // Group-stop: resume without re-injecting the signal.
                        unsafe {
                            libc::ptrace(libc::PTRACE_CONT, pid, 0, 0);
                        }
                    } else {
                        tracked_tids.remove(&pid);
                    }
                }
            }
        }

        root_status
    }

    struct SyscallArgs {
        nr: u64,
        a: [u64; 6],
    }

    fn read_syscall_args(tid: libc::pid_t) -> Option<SyscallArgs> {
        let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: (&mut regs as *mut libc::user_regs_struct).cast(),
            iov_len: std::mem::size_of::<libc::user_regs_struct>(),
        };
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGSET,
                tid,
                libc::NT_PRSTATUS as libc::c_long,
                &mut iov as *mut libc::iovec,
            )
        };
        if rc != 0 {
            return None;
        }
        #[cfg(target_arch = "x86_64")]
        {
            Some(SyscallArgs {
                nr: regs.orig_rax,
                a: [regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9],
            })
        }
        #[cfg(target_arch = "aarch64")]
        {
            Some(SyscallArgs {
                nr: regs.regs[8],
                a: [
                    regs.regs[0],
                    regs.regs[1],
                    regs.regs[2],
                    regs.regs[3],
                    regs.regs[4],
                    regs.regs[5],
                ],
            })
        }
    }

    enum CstrError {
        PathTooLong,
    }

    fn peek_tracee_bytes(tid: libc::pid_t, addr: u64, out: &mut [u8]) -> usize {
        let word_size = std::mem::size_of::<libc::c_long>();
        let mut copied = 0usize;
        while copied < out.len() {
            let cur = addr + copied as u64;
            let align = (cur as usize) & (word_size - 1);
            let aligned = cur - align as u64;
            unsafe {
                *libc::__errno_location() = 0;
            }
            let word = unsafe { libc::ptrace(libc::PTRACE_PEEKDATA, tid, aligned as usize, 0) };
            let err = last_errno();
            if word == -1 && err != 0 {
                break;
            }
            let bytes = word.to_ne_bytes();
            let take = (word_size - align).min(out.len() - copied);
            out[copied..copied + take].copy_from_slice(&bytes[align..align + take]);
            copied += take;
        }
        copied
    }

    fn read_tracee_bytes(tid: libc::pid_t, addr: u64, out: &mut [u8]) -> bool {
        if addr == 0 {
            return false;
        }
        let local = libc::iovec {
            iov_base: out.as_mut_ptr().cast(),
            iov_len: out.len(),
        };
        let remote = libc::iovec {
            iov_base: addr as usize as *mut libc::c_void,
            iov_len: out.len(),
        };
        let n = unsafe { libc::process_vm_readv(tid, &local, 1, &remote, 1, 0) };
        if n >= 0 {
            return n as usize == out.len();
        }
        let err = last_errno();
        if err == libc::ENOSYS || err == libc::EPERM {
            return peek_tracee_bytes(tid, addr, out) == out.len();
        }
        false
    }

    fn read_tracee_cstr(tid: libc::pid_t, addr: u64) -> Result<Option<Vec<u8>>, CstrError> {
        if addr == 0 {
            return Ok(None);
        }
        let mut out = Vec::with_capacity(256);
        let mut cur = addr;
        let mut use_peek = false;
        while out.len() <= MAX_TRACE_PATH_BYTES {
            let remaining = (MAX_TRACE_PATH_BYTES + 1) - out.len();
            let page_rem = 4096usize - ((cur as usize) & 4095);
            let chunk_len = remaining.min(page_rem);
            let mut buf = vec![0u8; chunk_len];
            let got = if !use_peek {
                let local = libc::iovec {
                    iov_base: buf.as_mut_ptr().cast(),
                    iov_len: chunk_len,
                };
                let remote = libc::iovec {
                    iov_base: cur as usize as *mut libc::c_void,
                    iov_len: chunk_len,
                };
                let n = unsafe { libc::process_vm_readv(tid, &local, 1, &remote, 1, 0) };
                if n < 0 {
                    let err = last_errno();
                    if err == libc::ENOSYS || err == libc::EPERM {
                        use_peek = true;
                        peek_tracee_bytes(tid, cur, &mut buf)
                    } else {
                        return Ok(None);
                    }
                } else {
                    n as usize
                }
            } else {
                peek_tracee_bytes(tid, cur, &mut buf)
            };
            if got == 0 {
                return Ok(None);
            }
            if let Some(nul) = buf[..got].iter().position(|&b| b == 0) {
                out.extend_from_slice(&buf[..nul]);
                if out.len() > MAX_TRACE_PATH_BYTES {
                    return Err(CstrError::PathTooLong);
                }
                return Ok(Some(out));
            }
            out.extend_from_slice(&buf[..got]);
            cur = cur.saturating_add(got as u64);
        }
        Err(CstrError::PathTooLong)
    }

    enum ProcReadError {
        PathTooLong,
        AccessDenied(i32),
    }

    pub(crate) fn strip_deleted_suffix(bytes: &[u8]) -> &[u8] {
        bytes.strip_suffix(b" (deleted)").unwrap_or(bytes)
    }

    fn readlink_proc_path(proc_path: &str) -> Result<Option<Vec<u8>>, ProcReadError> {
        let Ok(c_path) = CString::new(proc_path) else {
            return Ok(None);
        };
        let mut buf = [0u8; MAX_TRACE_PATH_BYTES + 64];
        let n = unsafe { libc::readlink(c_path.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = last_errno();
            if err == libc::EACCES || err == libc::EPERM {
                return Err(ProcReadError::AccessDenied(err));
            }
            return Ok(None);
        }
        let n = n as usize;
        if n >= buf.len() {
            return Err(ProcReadError::PathTooLong);
        }
        let stripped = strip_deleted_suffix(&buf[..n]);
        if stripped.is_empty() || !stripped.starts_with(b"/") {
            return Ok(None);
        }
        if stripped.len() > MAX_TRACE_PATH_BYTES {
            return Err(ProcReadError::PathTooLong);
        }
        Ok(Some(stripped.to_vec()))
    }

    fn resolve_proc_fd(
        tid: libc::pid_t,
        fd: libc::c_int,
    ) -> Result<Option<Vec<u8>>, ProcReadError> {
        if fd == libc::AT_FDCWD {
            readlink_proc_path(&format!("/proc/{tid}/cwd"))
        } else if fd >= 0 {
            readlink_proc_path(&format!("/proc/{tid}/fd/{fd}"))
        } else {
            Ok(None)
        }
    }

    fn resolve_at(
        tid: libc::pid_t,
        dirfd: libc::c_int,
        path_addr: u64,
        allow_empty_path: bool,
    ) -> Result<Option<Vec<u8>>, ProcReadError> {
        let path = match read_tracee_cstr(tid, path_addr) {
            Ok(Some(p)) => p,
            Ok(None) => return Ok(None),
            Err(CstrError::PathTooLong) => return Err(ProcReadError::PathTooLong),
        };
        if path.is_empty() {
            if allow_empty_path {
                return resolve_proc_fd(tid, dirfd);
            }
            return Ok(None);
        }
        if path.starts_with(b"/") {
            return Ok(Some(path));
        }
        let Some(mut base) = resolve_proc_fd(tid, dirfd)? else {
            return Ok(None);
        };
        if base.last() != Some(&b'/') {
            base.push(b'/');
        }
        base.extend_from_slice(&path);
        if base.len() > MAX_TRACE_PATH_BYTES {
            return Err(ProcReadError::PathTooLong);
        }
        Ok(Some(base))
    }

    pub(crate) fn is_write_only_create_trunc(flags: u64) -> bool {
        let acc = flags & (libc::O_ACCMODE as u64);
        let forbidden = (libc::O_EXCL | libc::O_APPEND | libc::O_PATH | libc::O_NOFOLLOW) as u64;
        acc == (libc::O_WRONLY as u64)
            && (flags & (libc::O_CREAT as u64)) != 0
            && (flags & (libc::O_TRUNC as u64)) != 0
            && (flags & forbidden) == 0
    }

    pub(crate) fn is_write_mutation_open(flags: u64) -> bool {
        if (flags & (libc::O_PATH as u64)) != 0 {
            return false;
        }
        let acc = flags & (libc::O_ACCMODE as u64);
        let write_flags = (libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND) as u64;
        acc != (libc::O_RDONLY as u64) || (flags & write_flags) != 0
    }

    fn record_open(
        tid: libc::pid_t,
        dirfd: libc::c_int,
        path_addr: u64,
        flags: Option<u64>,
        sense_impurities: bool,
        stream: &mut TraceStream,
    ) {
        match resolve_at(tid, dirfd, path_addr, false) {
            Ok(Some(abs)) => {
                if sense_impurities {
                    if flags.is_some_and(is_write_mutation_open) {
                        stream.emit(RawTraceKind::WriteMutation, abs);
                    } else {
                        stream.emit(RawTraceKind::Path, abs);
                    }
                } else if flags.is_some_and(is_write_only_create_trunc) {
                    stream.emit(RawTraceKind::WriteCreate, abs);
                } else {
                    stream.emit(RawTraceKind::Path, abs);
                }
            }
            Ok(None) => {}
            Err(ProcReadError::PathTooLong) => stream.mark_truncated("path_too_long"),
            Err(ProcReadError::AccessDenied(err)) => {
                stream.mark_untraced(err, "procfs_access_denied");
            }
        }
    }

    fn record_mutation(
        tid: libc::pid_t,
        dirfd: libc::c_int,
        path_addr: u64,
        allow_empty: bool,
        stream: &mut TraceStream,
    ) {
        match resolve_at(tid, dirfd, path_addr, allow_empty) {
            Ok(Some(abs)) => stream.emit(RawTraceKind::WriteMutation, abs),
            Ok(None) => {}
            Err(ProcReadError::PathTooLong) => stream.mark_truncated("path_too_long"),
            Err(ProcReadError::AccessDenied(err)) => {
                stream.mark_untraced(err, "procfs_access_denied");
            }
        }
    }

    fn record_utimensat(
        tid: libc::pid_t,
        dirfd: libc::c_int,
        path_addr: u64,
        stream: &mut TraceStream,
    ) {
        if path_addr == 0 {
            match resolve_proc_fd(tid, dirfd) {
                Ok(Some(abs)) => stream.emit(RawTraceKind::WriteMutation, abs),
                Ok(None) if dirfd >= 0 => {
                    stream.emit(
                        RawTraceKind::WriteMutation,
                        format!("fd:{dirfd}").into_bytes(),
                    );
                }
                Ok(None) => {}
                Err(ProcReadError::PathTooLong) => stream.mark_truncated("path_too_long"),
                Err(ProcReadError::AccessDenied(err)) => {
                    stream.mark_untraced(err, "procfs_access_denied");
                }
            }
        } else {
            record_mutation(tid, dirfd, path_addr, false, stream);
        }
    }

    fn emit_af_tag(domain: libc::c_int, stream: &mut TraceStream) {
        match domain {
            libc::AF_INET => stream.emit(RawTraceKind::NetAttempt, b"socket:af_inet".to_vec()),
            libc::AF_INET6 => stream.emit(RawTraceKind::NetAttempt, b"socket:af_inet6".to_vec()),
            libc::AF_NETLINK => {
                stream.emit(RawTraceKind::NetAttempt, b"socket:af_netlink".to_vec())
            }
            libc::AF_PACKET => stream.emit(RawTraceKind::NetAttempt, b"socket:af_packet".to_vec()),
            libc::AF_VSOCK => stream.emit(RawTraceKind::NetAttempt, b"socket:af_vsock".to_vec()),
            _ => {}
        }
    }

    fn resolve_unix_sun_path(tid: libc::pid_t, raw_sun: &[u8]) -> Result<Vec<u8>, ProcReadError> {
        if raw_sun.starts_with(b"/") {
            if raw_sun.len() > MAX_TRACE_PATH_BYTES {
                return Err(ProcReadError::PathTooLong);
            }
            return Ok(raw_sun.to_vec());
        }
        let Some(mut base) = resolve_proc_fd(tid, libc::AT_FDCWD)? else {
            return Ok(raw_sun.to_vec());
        };
        if base.last() != Some(&b'/') {
            base.push(b'/');
        }
        base.extend_from_slice(raw_sun);
        if base.len() > MAX_TRACE_PATH_BYTES {
            return Err(ProcReadError::PathTooLong);
        }
        Ok(base)
    }

    fn record_sockaddr(tid: libc::pid_t, addr: u64, addrlen: u64, stream: &mut TraceStream) {
        if addr == 0 || addrlen < 2 {
            return;
        }
        let cap = std::mem::size_of::<libc::sockaddr_un>();
        let read_len = (addrlen as usize).min(cap);
        let mut buf = [0u8; std::mem::size_of::<libc::sockaddr_un>()];
        if !read_tracee_bytes(tid, addr, &mut buf[..read_len]) {
            return;
        }
        let family = u16::from_ne_bytes([buf[0], buf[1]]) as libc::c_int;
        if family != libc::AF_UNIX {
            emit_af_tag(family, stream);
            return;
        }
        if read_len <= 2 {
            return;
        }
        if buf[2] == 0 {
            stream.emit(RawTraceKind::NetAttempt, b"unix:abstract".to_vec());
            return;
        }
        let raw_sun = &buf[2..read_len];
        let sun_len = raw_sun
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_sun.len());
        if sun_len == 0 {
            return;
        }
        match resolve_unix_sun_path(tid, &raw_sun[..sun_len]) {
            Ok(resolved) => {
                let mut payload = Vec::with_capacity(b"unix-path:".len() + resolved.len());
                payload.extend_from_slice(b"unix-path:");
                payload.extend_from_slice(&resolved);
                stream.emit(RawTraceKind::NetAttempt, payload);
            }
            Err(ProcReadError::PathTooLong) => stream.mark_truncated("path_too_long"),
            Err(ProcReadError::AccessDenied(err)) => {
                stream.mark_untraced(err, "procfs_access_denied");
            }
        }
    }

    fn record_sendmsg(tid: libc::pid_t, msg_ptr: u64, stream: &mut TraceStream) {
        if msg_ptr == 0 {
            return;
        }
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let msg_bytes = unsafe {
            std::slice::from_raw_parts_mut(
                (&mut msg as *mut libc::msghdr).cast::<u8>(),
                std::mem::size_of::<libc::msghdr>(),
            )
        };
        if !read_tracee_bytes(tid, msg_ptr, msg_bytes) {
            return;
        }
        if !msg.msg_name.is_null() && msg.msg_namelen > 0 {
            record_sockaddr(
                tid,
                msg.msg_name as usize as u64,
                u64::from(msg.msg_namelen),
                stream,
            );
        }
    }

    fn observe_common_impurity_syscall(
        tid: libc::pid_t,
        args: &SyscallArgs,
        stream: &mut TraceStream,
    ) {
        match args.nr as i64 {
            libc::SYS_unlinkat | libc::SYS_mkdirat | libc::SYS_fchmodat | libc::SYS_mknodat => {
                record_mutation(tid, args.a[0] as libc::c_int, args.a[1], false, stream);
            }
            libc::SYS_renameat | libc::SYS_renameat2 => {
                record_mutation(tid, args.a[0] as libc::c_int, args.a[1], false, stream);
                record_mutation(tid, args.a[2] as libc::c_int, args.a[3], false, stream);
            }
            libc::SYS_linkat => {
                let empty_old = (args.a[4] as libc::c_int & libc::AT_EMPTY_PATH) != 0;
                record_mutation(tid, args.a[0] as libc::c_int, args.a[1], empty_old, stream);
                record_mutation(tid, args.a[2] as libc::c_int, args.a[3], false, stream);
            }
            libc::SYS_symlinkat => {
                record_mutation(tid, args.a[1] as libc::c_int, args.a[2], false, stream);
            }
            libc::SYS_truncate
            | libc::SYS_setxattr
            | libc::SYS_lsetxattr
            | libc::SYS_removexattr
            | libc::SYS_lremovexattr => {
                record_mutation(tid, libc::AT_FDCWD, args.a[0], false, stream);
            }
            libc::SYS_ftruncate => {
                record_fd(
                    tid,
                    args.a[0] as libc::c_int,
                    RawTraceKind::WriteMutation,
                    stream,
                );
            }
            libc::SYS_utimensat => {
                record_utimensat(tid, args.a[0] as libc::c_int, args.a[1], stream);
            }
            libc::SYS_fchownat => {
                let empty = (args.a[4] as libc::c_int & libc::AT_EMPTY_PATH) != 0;
                record_mutation(tid, args.a[0] as libc::c_int, args.a[1], empty, stream);
            }
            n if n == i64::from(NR_IO_URING_SETUP) || n == i64::from(NR_IO_URING_ENTER) => {
                stream.emit(RawTraceKind::NondetProbe, b"io_uring".to_vec());
            }
            libc::SYS_socket => {
                emit_af_tag(args.a[0] as libc::c_int, stream);
            }
            libc::SYS_connect | libc::SYS_bind => {
                record_sockaddr(tid, args.a[1], args.a[2], stream);
            }
            libc::SYS_sendto => {
                record_sockaddr(tid, args.a[4], args.a[5], stream);
            }
            libc::SYS_sendmsg => {
                record_sendmsg(tid, args.a[1], stream);
            }
            _ => {}
        }
    }

    fn record_path(
        tid: libc::pid_t,
        dirfd: libc::c_int,
        path_addr: u64,
        allow_empty: bool,
        stream: &mut TraceStream,
    ) {
        match resolve_at(tid, dirfd, path_addr, allow_empty) {
            Ok(Some(abs)) => stream.emit(RawTraceKind::Path, abs),
            Ok(None) => {}
            Err(ProcReadError::PathTooLong) => stream.mark_truncated("path_too_long"),
            Err(ProcReadError::AccessDenied(err)) => {
                stream.mark_untraced(err, "procfs_access_denied");
            }
        }
    }

    fn record_fd(tid: libc::pid_t, fd: libc::c_int, kind: RawTraceKind, stream: &mut TraceStream) {
        if fd < 0 {
            return;
        }
        match resolve_proc_fd(tid, fd) {
            Ok(Some(abs)) => stream.emit(kind, abs),
            Ok(None) => {}
            Err(ProcReadError::PathTooLong) => stream.mark_truncated("path_too_long"),
            Err(ProcReadError::AccessDenied(err)) => {
                stream.mark_untraced(err, "procfs_access_denied");
            }
        }
    }

    // `ceiling: multi-threaded seccomp-ptrace reads user-space path/sockaddr buffers at syscall entry, which is vulnerable to an intentional in-process pointer-overwrite race across threads; revisit: seccomp_unotify + process_vm_readv or Landlock strict RO`.
    fn observe_seccomp_stop(tid: libc::pid_t, stream: &mut TraceStream, sense_impurities: bool) {
        let Some(args) = read_syscall_args(tid) else {
            return;
        };
        #[cfg(target_arch = "x86_64")]
        if (args.nr & u64::from(X32_SYSCALL_BIT)) != 0 {
            stream.mark_untraced(0, "foreign_syscall_abi");
            return;
        }

        #[cfg(target_arch = "x86_64")]
        match args.nr as i64 {
            libc::SYS_open => {
                record_open(
                    tid,
                    libc::AT_FDCWD,
                    args.a[0],
                    Some(args.a[1]),
                    sense_impurities,
                    stream,
                );
            }
            libc::SYS_openat => {
                record_open(
                    tid,
                    args.a[0] as libc::c_int,
                    args.a[1],
                    Some(args.a[2]),
                    sense_impurities,
                    stream,
                );
            }
            n if n == i64::from(NR_OPENAT2) => {
                let flags = read_openat2_flags(tid, args.a[2], args.a[3]);
                record_open(
                    tid,
                    args.a[0] as libc::c_int,
                    args.a[1],
                    flags,
                    sense_impurities,
                    stream,
                );
            }
            libc::SYS_stat
            | libc::SYS_lstat
            | libc::SYS_access
            | libc::SYS_readlink
            | libc::SYS_execve
            | libc::SYS_chdir => {
                record_path(tid, libc::AT_FDCWD, args.a[0], false, stream);
            }
            libc::SYS_newfstatat => {
                let empty = (args.a[3] as libc::c_int & libc::AT_EMPTY_PATH) != 0;
                record_path(tid, args.a[0] as libc::c_int, args.a[1], empty, stream);
            }
            libc::SYS_statx => {
                let empty = (args.a[2] as libc::c_int & libc::AT_EMPTY_PATH) != 0;
                record_path(tid, args.a[0] as libc::c_int, args.a[1], empty, stream);
            }
            libc::SYS_faccessat | libc::SYS_readlinkat => {
                record_path(tid, args.a[0] as libc::c_int, args.a[1], false, stream);
            }
            n if n == i64::from(NR_FACCESSAT2) => {
                record_path(tid, args.a[0] as libc::c_int, args.a[1], false, stream);
            }
            libc::SYS_execveat => {
                let empty = (args.a[4] as libc::c_int & libc::AT_EMPTY_PATH) != 0;
                record_path(tid, args.a[0] as libc::c_int, args.a[1], empty, stream);
            }
            libc::SYS_getdents | libc::SYS_getdents64 => {
                record_fd(tid, args.a[0] as libc::c_int, RawTraceKind::Dir, stream);
            }
            libc::SYS_creat
            | libc::SYS_unlink
            | libc::SYS_mkdir
            | libc::SYS_rmdir
            | libc::SYS_chmod
            | libc::SYS_chown
            | libc::SYS_lchown
            | libc::SYS_mknod
                if sense_impurities =>
            {
                record_mutation(tid, libc::AT_FDCWD, args.a[0], false, stream);
            }
            libc::SYS_rename | libc::SYS_link if sense_impurities => {
                record_mutation(tid, libc::AT_FDCWD, args.a[0], false, stream);
                record_mutation(tid, libc::AT_FDCWD, args.a[1], false, stream);
            }
            libc::SYS_symlink if sense_impurities => {
                record_mutation(tid, libc::AT_FDCWD, args.a[1], false, stream);
            }
            _ if sense_impurities => {
                observe_common_impurity_syscall(tid, &args, stream);
            }
            _ => {}
        }

        #[cfg(target_arch = "aarch64")]
        match args.nr as i64 {
            libc::SYS_openat => {
                record_open(
                    tid,
                    args.a[0] as libc::c_int,
                    args.a[1],
                    Some(args.a[2]),
                    sense_impurities,
                    stream,
                );
            }
            n if n == i64::from(NR_OPENAT2) => {
                let flags = read_openat2_flags(tid, args.a[2], args.a[3]);
                record_open(
                    tid,
                    args.a[0] as libc::c_int,
                    args.a[1],
                    flags,
                    sense_impurities,
                    stream,
                );
            }
            libc::SYS_execve | libc::SYS_chdir => {
                record_path(tid, libc::AT_FDCWD, args.a[0], false, stream);
            }
            libc::SYS_newfstatat => {
                let empty = (args.a[3] as libc::c_int & libc::AT_EMPTY_PATH) != 0;
                record_path(tid, args.a[0] as libc::c_int, args.a[1], empty, stream);
            }
            libc::SYS_statx => {
                let empty = (args.a[2] as libc::c_int & libc::AT_EMPTY_PATH) != 0;
                record_path(tid, args.a[0] as libc::c_int, args.a[1], empty, stream);
            }
            libc::SYS_faccessat | libc::SYS_readlinkat => {
                record_path(tid, args.a[0] as libc::c_int, args.a[1], false, stream);
            }
            n if n == i64::from(NR_FACCESSAT2) => {
                record_path(tid, args.a[0] as libc::c_int, args.a[1], false, stream);
            }
            libc::SYS_execveat => {
                let empty = (args.a[4] as libc::c_int & libc::AT_EMPTY_PATH) != 0;
                record_path(tid, args.a[0] as libc::c_int, args.a[1], empty, stream);
            }
            libc::SYS_getdents64 => {
                record_fd(tid, args.a[0] as libc::c_int, RawTraceKind::Dir, stream);
            }
            _ if sense_impurities => {
                observe_common_impurity_syscall(tid, &args, stream);
            }
            _ => {}
        }
    }

    fn read_openat2_flags(tid: libc::pid_t, how_addr: u64, size: u64) -> Option<u64> {
        if how_addr == 0 || size < 8 {
            return None;
        }
        let mut buf = [0u8; 8];
        if read_tracee_bytes(tid, how_addr, &mut buf) {
            Some(u64::from_le_bytes(buf))
        } else {
            None
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn bpf_filter_builds_and_has_x32_and_arch_guards() {
            let base_insns = build_seccomp_filter(false);
            let imp_insns = build_seccomp_filter(true);
            assert!(imp_insns.len() > base_insns.len());
            assert_eq!(base_insns[0].code, BPF_LD_W_ABS);
            assert_eq!(base_insns[0].k, 4);
            assert_eq!(base_insns[1].k, EXPECTED_AUDIT_ARCH);
            assert_eq!(
                base_insns[2].k,
                libc::SECCOMP_RET_TRACE | TRACE_DATA_FOREIGN_ARCH
            );
            #[cfg(target_arch = "x86_64")]
            {
                assert_eq!(base_insns[4].code, BPF_JMP_JSET_K);
                assert_eq!(base_insns[4].k, X32_SYSCALL_BIT);
                assert_eq!(
                    base_insns[5].k,
                    libc::SECCOMP_RET_TRACE | TRACE_DATA_FOREIGN_ARCH
                );
            }
            assert!(!base_insns.iter().any(|i| i.k == libc::SYS_socket as u32));
            assert!(imp_insns.iter().any(|i| i.k == libc::SYS_socket as u32));
            assert!(imp_insns.iter().any(|i| i.k == NR_IO_URING_SETUP));
            assert!(imp_insns.iter().any(|i| i.k == NR_IO_URING_ENTER));
        }

        #[test]
        fn write_only_filter_matches_spec_rules() {
            let wct = (libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC) as u64;
            assert!(is_write_only_create_trunc(wct));
            assert!(!is_write_only_create_trunc(wct | (libc::O_EXCL as u64)));
            assert!(!is_write_only_create_trunc(wct | (libc::O_APPEND as u64)));
            assert!(!is_write_only_create_trunc(wct | (libc::O_PATH as u64)));
            assert!(!is_write_only_create_trunc(wct | (libc::O_NOFOLLOW as u64)));
            assert!(!is_write_only_create_trunc(
                (libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) as u64
            ));
            assert!(!is_write_only_create_trunc(
                (libc::O_WRONLY | libc::O_CREAT) as u64
            ));
            assert!(!is_write_only_create_trunc(
                (libc::O_WRONLY | libc::O_TRUNC) as u64
            ));
            assert!(!is_write_only_create_trunc(libc::O_RDONLY as u64));
        }

        #[test]
        fn write_mutation_open_filter_matches_spec_rules() {
            assert!(!is_write_mutation_open(libc::O_RDONLY as u64));
            assert!(!is_write_mutation_open(
                (libc::O_PATH | libc::O_WRONLY | libc::O_CREAT) as u64
            ));
            assert!(is_write_mutation_open(libc::O_WRONLY as u64));
            assert!(is_write_mutation_open(libc::O_RDWR as u64));
            assert!(is_write_mutation_open(
                (libc::O_RDONLY | libc::O_CREAT) as u64
            ));
            assert!(is_write_mutation_open(
                (libc::O_RDONLY | libc::O_TRUNC) as u64
            ));
            assert!(is_write_mutation_open(
                (libc::O_RDONLY | libc::O_APPEND) as u64
            ));
        }

        #[test]
        #[ignore]
        fn supervise_trace_test_helper() {
            let Ok(raw) = std::env::var("XQUA_OS_TEST_TRACE_ARGS") else {
                return;
            };
            let args: Vec<OsString> = raw.split('\n').map(OsString::from).collect();
            supervise_trace(args);
        }

        #[test]
        fn deleted_suffix_stripped_cleanly() {
            assert_eq!(strip_deleted_suffix(b"/work/dir (deleted)"), b"/work/dir");
            assert_eq!(strip_deleted_suffix(b"/work/dir"), b"/work/dir");
        }

        #[test]
        fn live_seccomp_probe_in_libtest() {
            let probe = probe_read_patch();
            assert!(!probe.detail.is_empty());
        }

        #[test]
        fn live_seccomp_impurity_sensing_roundtrip() {
            if probe_read_patch().backend != ReadPatchBackend::SeccompTraceV1 {
                return;
            }
            use std::os::unix::{io::AsRawFd, process::CommandExt};

            let dir = xqua_test_support::scratch("trace-impurity-live");
            let write_target = dir.join("mutated.txt");
            let link_src = dir.join("src.txt");
            let link_dst = dir.join("hardlink.txt");
            let sym_dst = dir.join("symlink.txt");
            let renamed_dst = dir.join("renamed.txt");
            let trunc_file = dir.join("trunc.txt");
            let sock_path = dir.join("local.sock");
            std::fs::write(&link_src, b"hello").expect("write src");
            std::fs::write(&trunc_file, b"0123456789").expect("write trunc");

            let (death_r_fd, death_w_fd) = raw_pipe_cloexec().expect("death pipe");
            let (trace_r_fd, trace_w_fd) = raw_pipe_cloexec().expect("trace pipe");
            let death_r = unsafe { File::from_raw_fd(death_r_fd) };
            let death_w = unsafe { File::from_raw_fd(death_w_fd) };
            let trace_r = unsafe { File::from_raw_fd(trace_r_fd) };
            let trace_w = unsafe { File::from_raw_fd(trace_w_fd) };

            let script = format!(
                concat!(
                    "printf hi > '{wt}'; ",
                    "ln '{ls}' '{ld}'; ",
                    "ln -s '{ls}' '{sd}'; ",
                    "mv '{ld}' '{rd}'; ",
                    "rm -f '{sd}' '{rd}'; ",
                    "truncate -s 2 '{tf}'; ",
                    "python3 -c \"import socket; ",
                    "s=socket.socket(socket.AF_INET,socket.SOCK_STREAM); s.close(); ",
                    "u=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); ",
                    "u.bind(b'\\\\0xqua-abs'); u.close(); ",
                    "u2=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); ",
                    "u2.bind('{sp}'); u2.close()\" >/dev/null 2>&1 || true"
                ),
                wt = write_target.display(),
                ls = link_src.display(),
                ld = link_dst.display(),
                sd = sym_dst.display(),
                rd = renamed_dst.display(),
                tf = trunc_file.display(),
                sp = sock_path.display(),
            );
            let trace_args = [
                death_r.as_raw_fd().to_string(),
                trace_w.as_raw_fd().to_string(),
                "-1".to_string(),
                "require".to_string(),
                "0".to_string(),
                "1".to_string(),
                "sh".to_string(),
                "/bin/sh".to_string(),
                "-c".to_string(),
                script,
            ]
            .join("\n");

            let exe = std::env::current_exe().expect("current_exe");
            let mut cmd = std::process::Command::new(exe);
            cmd.args([
                "--ignored",
                "--exact",
                "sys::trace::imp::tests::supervise_trace_test_helper",
                "--test-threads=1",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .env("XQUA_OS_TEST_TRACE_ARGS", trace_args);
            let d_fd = death_r.as_raw_fd();
            let t_fd = trace_w.as_raw_fd();
            unsafe {
                cmd.pre_exec(move || {
                    for fd in [d_fd, t_fd] {
                        let flags = libc::fcntl(fd, libc::F_GETFD);
                        if flags < 0
                            || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                        {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
            let mut child = cmd.spawn().expect("spawn trace helper");
            drop(death_r);
            drop(trace_w);

            let outcome = crate::readpatch::decode_trace_reader(trace_r);
            let status = child.wait().expect("wait helper");
            drop(death_w);
            assert!(status.success(), "helper exit status: {status}");

            let crate::readpatch::TraceOutcome::Captured { events, .. } = outcome else {
                panic!("expected Captured outcome, got {outcome:?}");
            };
            let has = |kind: RawTraceKind, needle: &str| {
                events.iter().any(|ev| {
                    ev.kind == kind && String::from_utf8_lossy(&ev.abs_path).contains(needle)
                })
            };
            assert!(
                has(RawTraceKind::WriteMutation, "mutated.txt"),
                "missing open write mutation: {events:?}"
            );
            assert!(
                has(RawTraceKind::WriteMutation, "src.txt"),
                "missing link source mutation: {events:?}"
            );
            assert!(
                has(RawTraceKind::WriteMutation, "hardlink.txt"),
                "missing link dest / rename src mutation: {events:?}"
            );
            assert!(
                has(RawTraceKind::WriteMutation, "symlink.txt"),
                "missing symlink dest mutation: {events:?}"
            );
            assert!(
                has(RawTraceKind::WriteMutation, "renamed.txt"),
                "missing rename dest / unlink mutation: {events:?}"
            );
            assert!(
                has(RawTraceKind::WriteMutation, "trunc.txt"),
                "missing truncate/ftruncate mutation: {events:?}"
            );
            // Only assert network events if python3 was present on the host.
            if std::path::Path::new("/usr/bin/python3").exists() {
                assert!(
                    has(RawTraceKind::NetAttempt, "socket:af_inet"),
                    "missing AF_INET socket attempt: {events:?}"
                );
                assert!(
                    has(RawTraceKind::NetAttempt, "unix:abstract"),
                    "missing abstract AF_UNIX attempt: {events:?}"
                );
                assert!(
                    has(RawTraceKind::NetAttempt, "unix-path:")
                        && has(RawTraceKind::NetAttempt, "local.sock"),
                    "missing filesystem AF_UNIX attempt: {events:?}"
                );
            }
        }
    }
}

pub use imp::probe_read_patch;
#[cfg(unix)]
pub use imp::supervise_trace;
