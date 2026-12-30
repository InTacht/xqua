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
    pub fn supervise_trace(_args: Vec<std::ffi::OsString>, _env: Vec<std::ffi::CString>) -> ! {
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
        io::{self, BufWriter, Read, Write},
        os::unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{FileExt, MetadataExt},
            io::{FromRawFd, RawFd},
            process::ExitStatusExt,
        },
        path::{Path, PathBuf},
        process::ExitStatus,
        sync::{
            Arc, Mutex, OnceLock,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, SystemTime},
    };

    use crate::readpatch::{
        FOOTER_OK, FOOTER_SETUP_ERROR, FOOTER_TRUNCATED, FOOTER_UNTRACED, MAX_TRACE_EVENTS_RAW,
        MAX_TRACE_PATH_BYTES, MAX_TRACE_PIPE_BYTES, RawTraceKind, ReadPatchBackend, ReadPatchMode,
        ReadPatchProbe, TAG_CONTENT, TAG_DIR, TAG_NET_ATTEMPT, TAG_NONDET_PROBE, TAG_OPAQUE,
        TAG_PATH, TAG_VANISHED, TAG_WRITE_CREATE, TAG_WRITE_MUTATION, TRACE_MAGIC,
        TraceSetupErrorKind,
    };

    const PTRACE_GET_SYSCALL_INFO: libc::c_uint = 0x420e;
    const PTRACE_SYSCALL_INFO_SECCOMP: u8 = 3;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PtraceSyscallInfoSeccomp {
        nr: u64,
        args: [u64; 6],
        ret_data: u32,
        _pad: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PtraceSyscallInfo {
        op: u8,
        reserved: [u8; 3],
        arch: u32,
        instruction_pointer: u64,
        stack_pointer: u64,
        seccomp: PtraceSyscallInfoSeccomp,
    }

    const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
    const SECCOMP_FILTER_FLAG_NEW_LISTENER: usize = 1 << 3;
    const SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: usize = 1 << 5;
    #[cfg(target_arch = "x86_64")]
    const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1 << 0;
    #[cfg(target_arch = "x86_64")]
    const SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP: u32 = 1 << 0;
    #[cfg(target_arch = "x86_64")]
    const SECCOMP_IOCTL_NOTIF_RECV: libc::c_ulong = 0xc050_2100;
    #[cfg(target_arch = "x86_64")]
    const SECCOMP_IOCTL_NOTIF_SEND: libc::c_ulong = 0xc018_2101;
    #[cfg(target_arch = "x86_64")]
    const SECCOMP_IOCTL_NOTIF_ID_VALID: libc::c_ulong = 0x4008_2102;
    #[cfg(target_arch = "x86_64")]
    const SECCOMP_IOCTL_NOTIF_SET_FLAGS: libc::c_ulong = 0x4008_2104;
    #[cfg(target_arch = "x86_64")]
    const ERESTARTSYS: u64 = (-512i64) as u64;
    #[cfg(target_arch = "x86_64")]
    const ERESTARTNOINTR: u64 = (-513i64) as u64;

    #[cfg(target_arch = "x86_64")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SeccompData {
        nr: i32,
        arch: u32,
        instruction_pointer: u64,
        args: [u64; 6],
    }

    #[cfg(target_arch = "x86_64")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SeccompNotif {
        id: u64,
        pid: u32,
        flags: u32,
        data: SeccompData,
    }

    #[cfg(target_arch = "x86_64")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SeccompNotifResp {
        id: u64,
        val: i64,
        error: i32,
        flags: u32,
    }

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
    const IORING_SETUP_SQPOLL: u32 = 1 << 1;
    const IORING_SETUP_NO_MMAP: u32 = 1 << 14;
    /// File offset at which a ring maps its submission entries.
    const IORING_OFF_SQES: u64 = 0x1000_0000;
    /// Submission opcodes that name a path: openat, statx, openat2, renameat,
    /// symlinkat, linkat.
    const IORING_PATH_OPS: [u8; 6] = [18, 21, 28, 35, 38, 39];

    /// Calls after which a path no longer means what it meant before, or that
    /// hand out a file without naming it. The run is not replayed.
    const OPAQUE_SYSCALLS: &[(libc::c_long, &str)] = &[
        (libc::SYS_mount, "mount"),
        (libc::SYS_pivot_root, "pivot_root"),
        (libc::SYS_chroot, "chroot"),
        (libc::SYS_setns, "setns"),
        (libc::SYS_open_by_handle_at, "open_by_handle_at"),
        (428, "open_tree"),
        (429, "move_mount"),
        (432, "fsmount"),
        (438, "pidfd_getfd"),
        (467, "open_tree_attr"),
    ];

    /// Calls that give existing content another name, traced for every action.
    #[cfg(target_arch = "x86_64")]
    const NAMING_SYSCALLS: &[libc::c_long] = &[
        libc::SYS_rename,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_link,
        libc::SYS_linkat,
        libc::SYS_symlink,
        libc::SYS_symlinkat,
    ];
    #[cfg(target_arch = "aarch64")]
    const NAMING_SYSCALLS: &[libc::c_long] = &[
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_linkat,
        libc::SYS_symlinkat,
    ];

    /// Other calls that report whether a path exists, as `(call, directory
    /// argument, path argument)`. `None` is the working directory.
    const EXISTENCE_SYSCALLS: &[(libc::c_long, Option<usize>, usize)] = &[
        (libc::SYS_getxattr, None, 0),
        (libc::SYS_lgetxattr, None, 0),
        (libc::SYS_listxattr, None, 0),
        (libc::SYS_llistxattr, None, 0),
        (libc::SYS_setxattr, None, 0),
        (libc::SYS_lsetxattr, None, 0),
        (libc::SYS_removexattr, None, 0),
        (libc::SYS_lremovexattr, None, 0),
        (libc::SYS_statfs, None, 0),
        (libc::SYS_truncate, None, 0),
        (libc::SYS_inotify_add_watch, None, 1),
        (libc::SYS_fchmodat, Some(0), 1),
        (libc::SYS_fchownat, Some(0), 1),
        (libc::SYS_utimensat, Some(0), 1),
        (libc::SYS_name_to_handle_at, Some(0), 1),
        // fchmodat2, setxattrat, getxattrat, listxattrat, removexattrat
        (452, Some(0), 1),
        (463, Some(0), 1),
        (464, Some(0), 1),
        (465, Some(0), 1),
        (466, Some(0), 1),
        #[cfg(target_arch = "x86_64")]
        (libc::SYS_chmod, None, 0),
        #[cfg(target_arch = "x86_64")]
        (libc::SYS_chown, None, 0),
        #[cfg(target_arch = "x86_64")]
        (libc::SYS_lchown, None, 0),
        #[cfg(target_arch = "x86_64")]
        (libc::SYS_utime, None, 0),
        #[cfg(target_arch = "x86_64")]
        (libc::SYS_utimes, None, 0),
        #[cfg(target_arch = "x86_64")]
        (libc::SYS_futimesat, Some(0), 1),
    ];

    #[cfg(target_arch = "x86_64")]
    const INTERCEPTED_SYSCALLS: &[u32] = &[
        libc::SYS_open as u32,
        libc::SYS_creat as u32,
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
        libc::SYS_fchdir as u32,
    ];

    #[cfg(target_arch = "x86_64")]
    const IMPURITY_INTERCEPTED_SYSCALLS: &[u32] = &[
        libc::SYS_unlink as u32,
        libc::SYS_unlinkat as u32,
        libc::SYS_mkdir as u32,
        libc::SYS_mkdirat as u32,
        libc::SYS_rmdir as u32,
        libc::SYS_ftruncate as u32,
        libc::SYS_mknod as u32,
        libc::SYS_mknodat as u32,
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
        libc::SYS_fchdir as u32,
    ];

    #[cfg(target_arch = "aarch64")]
    const IMPURITY_INTERCEPTED_SYSCALLS: &[u32] = &[
        libc::SYS_unlinkat as u32,
        libc::SYS_mkdirat as u32,
        libc::SYS_ftruncate as u32,
        libc::SYS_mknodat as u32,
        libc::SYS_socket as u32,
        libc::SYS_connect as u32,
        libc::SYS_bind as u32,
        libc::SYS_sendto as u32,
        libc::SYS_sendmsg as u32,
    ];

    #[cfg(target_arch = "x86_64")]
    const USER_NOTIF_SYSCALLS: &[u32] = &[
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
        libc::SYS_getdents as u32,
        libc::SYS_getdents64 as u32,
    ];

    fn bpf(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }

    #[cfg(test)]
    pub(crate) fn build_seccomp_filter(sense_impurities: bool) -> Vec<libc::sock_filter> {
        build_seccomp_filter_mode(sense_impurities, false)
    }

    fn build_seccomp_filter_mode(
        sense_impurities: bool,
        use_notify: bool,
    ) -> Vec<libc::sock_filter> {
        let extra = if sense_impurities {
            IMPURITY_INTERCEPTED_SYSCALLS
        } else {
            &[]
        };
        #[cfg(target_arch = "x86_64")]
        let notif_syscalls: &[u32] = if use_notify { USER_NOTIF_SYSCALLS } else { &[] };
        #[cfg(not(target_arch = "x86_64"))]
        let notif_syscalls: &[u32] = &[];

        let traced: Vec<u32> = INTERCEPTED_SYSCALLS
            .iter()
            .filter(|nr| !notif_syscalls.contains(nr))
            .chain(extra)
            .copied()
            .chain([
                NR_IO_URING_SETUP,
                NR_IO_URING_ENTER,
                libc::SYS_seccomp as u32,
            ])
            .chain(NAMING_SYSCALLS.iter().map(|nr| *nr as u32))
            .chain(OPAQUE_SYSCALLS.iter().map(|(nr, _)| *nr as u32))
            .chain(EXISTENCE_SYSCALLS.iter().map(|(nr, _, _)| *nr as u32))
            .collect();
        let total_syscalls = notif_syscalls.len() + traced.len();
        debug_assert!(total_syscalls <= usize::from(u8::MAX));
        let mut insns = Vec::with_capacity(total_syscalls + 10);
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
        let notify_idx = trace_idx + 1;
        for (offset, &nr) in notif_syscalls.iter().enumerate() {
            let idx = base + offset;
            let jt = (notify_idx - (idx + 1)) as u8;
            insns.push(bpf(BPF_JMP_JEQ_K, jt, 0, nr));
        }
        for (offset, &nr) in traced.iter().enumerate() {
            let idx = base + notif_syscalls.len() + offset;
            let jt = (trace_idx - (idx + 1)) as u8;
            insns.push(bpf(BPF_JMP_JEQ_K, jt, 0, nr));
        }
        insns.push(bpf(BPF_RET_K, 0, 0, libc::SECCOMP_RET_ALLOW));
        insns.push(bpf(BPF_RET_K, 0, 0, libc::SECCOMP_RET_TRACE));
        if use_notify {
            insns.push(bpf(BPF_RET_K, 0, 0, SECCOMP_RET_USER_NOTIF));
        }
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
                    let transport = if user_notif_available() {
                        "notify"
                    } else {
                        "ptrace"
                    };
                    return ReadPatchProbe {
                        backend: ReadPatchBackend::SeccompTraceV1,
                        detail: format!("seccomp-trace-v1 available (transport={transport})"),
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

    fn send_notif_fd(sock: RawFd, fd: RawFd) -> bool {
        let mut data = *b"N";
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut cmsg_buf =
            [0u8; unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.len() as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() {
                return false;
            }
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::copy_nonoverlapping(
                (&fd as *const RawFd).cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<RawFd>(),
            );
            libc::sendmsg(sock, &msg, 0) == 1
        }
    }

    fn recv_notif_fd(sock: RawFd) -> Option<RawFd> {
        let mut data = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut cmsg_buf =
            [0u8; unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.len() as _;
        let rc = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc != 1 {
            return None;
        }
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET
                    && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                    && (*cmsg).cmsg_len >= libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _
                {
                    let mut fd: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        libc::CMSG_DATA(cmsg),
                        (&mut fd as *mut RawFd).cast::<u8>(),
                        std::mem::size_of::<RawFd>(),
                    );
                    return (fd >= 0).then_some(fd);
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        None
    }

    #[cfg(not(target_arch = "x86_64"))]
    pub(crate) fn user_notif_available() -> bool {
        false
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn user_notif_available() -> bool {
        if let Ok(forced) = std::env::var("XQUA_TEST_TRACE_TRANSPORT")
            && forced == "ptrace"
        {
            return false;
        }
        static PROBE: OnceLock<bool> = OnceLock::new();
        *PROBE.get_or_init(probe_user_notif_once)
    }

    #[cfg(target_arch = "x86_64")]
    fn probe_user_notif_once() -> bool {
        let mut sv = [-1 as libc::c_int; 2];
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        } != 0
        {
            return false;
        }
        let insns = [
            bpf(BPF_LD_W_ABS, 0, 0, 0),
            bpf(BPF_JMP_JEQ_K, 1, 0, libc::SYS_getpid as u32),
            bpf(BPF_RET_K, 0, 0, libc::SECCOMP_RET_ALLOW),
            bpf(BPF_RET_K, 0, 0, SECCOMP_RET_USER_NOTIF),
        ];
        let mut insns = insns;
        let prog = libc::sock_fprog {
            len: insns.len() as libc::c_ushort,
            filter: insns.as_mut_ptr(),
        };
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            unsafe {
                libc::close(sv[0]);
                libc::close(sv[1]);
            }
            return false;
        }
        if pid == 0 {
            unsafe {
                libc::close(sv[0]);
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(10);
                }
                let flags =
                    SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
                let fd = libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_SET_MODE_FILTER,
                    flags,
                    &prog as *const libc::sock_fprog,
                ) as RawFd;
                if fd < 0 {
                    libc::_exit(11);
                }
                let sent = send_notif_fd(sv[1], fd);
                libc::close(fd);
                libc::close(sv[1]);
                if !sent {
                    libc::_exit(12);
                }
                let _ = libc::getpid();
                libc::_exit(0);
            }
        }
        unsafe { libc::close(sv[1]) };
        let Some(notif_fd) = recv_notif_fd(sv[0]) else {
            unsafe {
                libc::close(sv[0]);
                libc::kill(pid, libc::SIGKILL);
            }
            let mut st = 0;
            let _ = waitpid_eintr(pid, &mut st, 0);
            return false;
        };
        unsafe { libc::close(sv[0]) };

        let sync_flag: u64 = u64::from(SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP);
        let ok_flags = unsafe {
            libc::ioctl(
                notif_fd,
                SECCOMP_IOCTL_NOTIF_SET_FLAGS as _,
                sync_flag as usize,
            )
        } == 0;
        let mut ok = false;
        if ok_flags {
            let mut notif: SeccompNotif = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::ioctl(
                    notif_fd,
                    SECCOMP_IOCTL_NOTIF_RECV as _,
                    &mut notif as *mut SeccompNotif,
                )
            } == 0
            {
                let mut byte = [0u8; 1];
                let local = libc::iovec {
                    iov_base: byte.as_mut_ptr().cast(),
                    iov_len: 1,
                };
                let remote = libc::iovec {
                    iov_base: notif.data.instruction_pointer as usize as *mut libc::c_void,
                    iov_len: 1,
                };
                let vm_n = unsafe {
                    libc::process_vm_readv(notif.pid as libc::pid_t, &local, 1, &remote, 1, 0)
                };
                let valid = unsafe {
                    libc::ioctl(
                        notif_fd,
                        SECCOMP_IOCTL_NOTIF_ID_VALID as _,
                        &notif.id as *const u64,
                    )
                } == 0;
                let mut resp = SeccompNotifResp {
                    id: notif.id,
                    val: 0,
                    error: 0,
                    flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
                };
                if vm_n == 1
                    && valid
                    && unsafe {
                        libc::ioctl(
                            notif_fd,
                            SECCOMP_IOCTL_NOTIF_SEND as _,
                            &mut resp as *mut SeccompNotifResp,
                        )
                    } == 0
                {
                    ok = true;
                }
            }
        }
        unsafe { libc::close(notif_fd) };
        let mut st = 0;
        if waitpid_eintr(pid, &mut st, 0) <= 0 || !libc::WIFEXITED(st) || libc::WEXITSTATUS(st) != 0
        {
            return false;
        }
        ok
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

    /// A path component whose state cannot change until a link is made or
    /// something other than a regular file is renamed.
    #[derive(Clone)]
    enum KnownStep {
        Dir,
        Link { target: Vec<u8>, own: bool },
    }

    /// What a path named at one moment of the run.
    struct Resolved {
        /// Without symlinks and `/proc/<pid>/{cwd,root,exe,fd}` links.
        path: Vec<u8>,
        /// `None` when nothing exists there.
        meta: Option<std::fs::Metadata>,
        /// Crossed a symlink of this run, or a kernel file system. The host
        /// cannot follow either again after the run.
        ephemeral: bool,
    }

    enum Resolution {
        Path(Box<Resolved>),
        /// A pipe, socket, or anonymous file.
        NoFile,
        /// A `/proc` link this process may not read.
        Denied,
    }

    /// Symlinks followed for one path, as in the kernel.
    const MAX_LINKS: usize = 40;

    /// Clock that stamps new inodes, so a birth time compares with it exactly.
    fn inode_clock_now() -> SystemTime {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe { libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut ts) };
        SystemTime::UNIX_EPOCH + Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
    }

    fn kind_tag(kind: RawTraceKind) -> u8 {
        match kind {
            RawTraceKind::Path => TAG_PATH,
            RawTraceKind::Dir => TAG_DIR,
            RawTraceKind::WriteCreate => TAG_WRITE_CREATE,
            RawTraceKind::WriteMutation => TAG_WRITE_MUTATION,
            RawTraceKind::NetAttempt => TAG_NET_ATTEMPT,
            RawTraceKind::NondetProbe => TAG_NONDET_PROBE,
            RawTraceKind::Vanished => TAG_VANISHED,
            RawTraceKind::Opaque => TAG_OPAQUE,
            RawTraceKind::Content => TAG_CONTENT,
        }
    }

    /// Kernel file systems. `/dev/shm` holds ordinary files.
    fn is_kernel_path(path: &[u8]) -> bool {
        let path = Path::new(OsStr::from_bytes(path));
        ["/proc", "/sys", "/dev"]
            .iter()
            .any(|root| path.starts_with(root))
            && !path.starts_with("/dev/shm")
    }

    /// Where a lookup and a read are told apart for test suites too.
    fn is_sysfs(path: &[u8]) -> bool {
        path.starts_with(b"/sys/")
    }

    /// `/proc/<tid>/...` for a path whose last part is a link the kernel
    /// resolves per process, not by its text.
    fn proc_magic_link(tid: libc::pid_t, path: &[u8]) -> Option<Vec<u8>> {
        let mut parts = path.strip_prefix(b"/proc/")?.split(|b| *b == b'/');
        let mut owner = match parts.next()? {
            b"self" | b"thread-self" => tid.to_string().into_bytes(),
            pid if pid.iter().all(u8::is_ascii_digit) => pid.to_vec(),
            _ => return None,
        };
        let mut name = parts.next()?;
        if name == b"task" {
            owner = parts.next()?.to_vec();
            name = parts.next()?;
        }
        let entry = parts.next();
        let magic = match name {
            b"cwd" | b"root" | b"exe" => entry.is_none(),
            b"fd" | b"map_files" => entry.is_some() && parts.next().is_none(),
            _ => false,
        };
        let mut link = [b"/proc/", &owner[..], b"/", name].concat();
        if let Some(entry) = entry {
            link.push(b'/');
            link.extend_from_slice(entry);
        }
        magic.then_some(link)
    }

    /// The `#!` interpreter of a script or the `PT_INTERP` loader of an ELF file.
    pub(crate) fn interpreter_of(program: &Path) -> Option<Vec<u8>> {
        let file = File::open(program).ok()?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        // The kernel reads this much of a script.
        let mut head = [0u8; 256];
        let len = file.read_at(&mut head, 0).ok()?;
        let head = &head[..len];
        if let Some(line) = head.strip_prefix(b"#!") {
            let line = line.split(|b| *b == b'\n').next()?;
            return line
                .split(|b| matches!(b, b' ' | b'\t' | 0))
                .find(|word| !word.is_empty())
                .map(<[u8]>::to_vec);
        }
        if !head.starts_with(b"\x7fELF") || len < 64 {
            return None;
        }
        let wide = head[4] == 2;
        let int = |bytes: &[u8], at: usize, size: usize| -> u64 {
            let mut word = [0u8; 8];
            word[..size].copy_from_slice(&bytes[at..at + size]);
            u64::from_le_bytes(word)
        };
        let (table, entry, count) = match wide {
            true => (int(head, 32, 8), int(head, 54, 2), int(head, 56, 2)),
            false => (int(head, 28, 4), int(head, 42, 2), int(head, 44, 2)),
        };
        for index in 0..count {
            let mut header = [0u8; 56];
            let size = if wide { 56 } else { 32 };
            let at = table.checked_add(index * entry)?;
            file.read_exact_at(&mut header[..size], at).ok()?;
            if int(&header, 0, 4) != u64::from(libc::PT_INTERP) {
                continue;
            }
            let (offset, len) = match wide {
                true => (int(&header, 8, 8), int(&header, 32, 8)),
                false => (int(&header, 4, 4), int(&header, 16, 4)),
            };
            let mut path = vec![0u8; usize::try_from(len).ok()?.min(MAX_TRACE_PATH_BYTES)];
            file.read_exact_at(&mut path, offset).ok()?;
            path.truncate(path.iter().position(|b| *b == 0).unwrap_or(path.len()));
            return Some(path);
        }
        None
    }

    struct TraceStream {
        file: BufWriter<File>,
        bytes_written: usize,
        /// Emitted frames.
        seen: HashSet<(u8, Vec<u8>)>,
        /// The epoch in which each path was last observed.
        observed: HashMap<(u8, Vec<u8>), u32>,
        /// Paths that were absent when named.
        absent: HashSet<Vec<u8>>,
        /// `(device, inode)` of earlier files this run emptied before reading.
        emptied: HashSet<(u64, u64)>,
        /// Counts the renames and links that can change what a path resolves to.
        epoch: u32,
        known: HashMap<Vec<u8>, KnownStep>,
        /// Files, directories, and symlinks from before the run that it named.
        inputs: HashSet<Vec<u8>>,
        input_links: HashSet<Vec<u8>>,
        executables: HashSet<Vec<u8>>,
        started: SystemTime,
        /// How often the kernel stopped a traced process.
        stops: u64,
        /// Per-tid cached `AT_FDCWD` path, cleared on `chdir`/`fchdir`/namespace changes.
        cwd_cache: HashMap<libc::pid_t, Vec<u8>>,
        /// Canonical directories inside `engine_dir` skipped when symlink-free.
        skip_dirs: Vec<Vec<u8>>,
        /// Disables `skip_dir` fast-skip as soon as any `symlink`/`symlinkat` occurs.
        symlink_seen: bool,
        /// When true, memory reads must use `process_vm_readv` only (notify thread).
        no_peek: bool,
        /// Active `(notif_fd, notif_id)` checked before mutating stream state.
        notif_valid: Option<(RawFd, u64)>,
        /// Set when a `Notify` unit installs its own seccomp listener and needs `Ptrace`.
        needs_ptrace: bool,
        truncated_reason: Option<String>,
        untraced_reason: Option<(i32, String)>,
    }

    /// Lexically checks whether `path` lies strictly inside `prefix` without escaping via `..`.
    pub(crate) fn normalized_inside(path: &[u8], prefix: &[u8]) -> bool {
        if !path.starts_with(b"/") || path.starts_with(b"/proc/") || prefix.is_empty() {
            return false;
        }
        let prefix = prefix.strip_suffix(b"/").unwrap_or(prefix);
        if prefix.is_empty() {
            return false;
        }
        // Fast path: no `.` or `..` segments or double slashes.
        if !path.windows(2).any(|w| w == b"/." || w == b"//") && !path.ends_with(b"/.") {
            return path.starts_with(prefix)
                && (path.len() == prefix.len() || path[prefix.len()] == b'/');
        }
        let mut stack: Vec<&[u8]> = Vec::new();
        for comp in path.split(|b| *b == b'/') {
            match comp {
                b"" | b"." => {}
                b".." => {
                    stack.pop();
                }
                _ => stack.push(comp),
            }
        }
        let prefix_comps = prefix.split(|b| *b == b'/').filter(|c| !c.is_empty());
        for (idx, p) in prefix_comps.enumerate() {
            if stack.get(idx).copied() != Some(p) {
                return false;
            }
        }
        true
    }

    impl TraceStream {
        fn new(file: File, skip_dir: Option<Vec<u8>>) -> Self {
            let skip_dirs = skip_dir
                .map(|raw| {
                    raw.split(|b| *b == b'\x1f')
                        .filter_map(|part| {
                            let mut bytes = part.to_vec();
                            while bytes.last() == Some(&b'/') && bytes.len() > 1 {
                                bytes.pop();
                            }
                            (!bytes.is_empty()).then_some(bytes)
                        })
                        .collect()
                })
                .unwrap_or_default();
            Self {
                file: BufWriter::with_capacity(64 * 1024, file),
                bytes_written: 0,
                seen: HashSet::new(),
                observed: HashMap::new(),
                absent: HashSet::new(),
                emptied: HashSet::new(),
                epoch: 0,
                known: HashMap::new(),
                inputs: HashSet::new(),
                input_links: HashSet::new(),
                executables: HashSet::new(),
                started: inode_clock_now(),
                stops: 0,
                cwd_cache: HashMap::new(),
                skip_dirs,
                symlink_seen: false,
                no_peek: false,
                notif_valid: None,
                needs_ptrace: false,
                truncated_reason: None,
                untraced_reason: None,
            }
        }

        fn check_notif_valid(&self) -> bool {
            let Some((nfd, nid)) = self.notif_valid else {
                return true;
            };
            #[cfg(target_arch = "x86_64")]
            {
                unsafe {
                    libc::ioctl(nfd, SECCOMP_IOCTL_NOTIF_ID_VALID as _, &nid as *const u64) == 0
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                let _ = (nfd, nid);
                true
            }
        }

        fn is_skipped(&self, abs_path: &[u8]) -> bool {
            !self.symlink_seen
                && self
                    .skip_dirs
                    .iter()
                    .any(|prefix| normalized_inside(abs_path, prefix))
        }

        fn write_magic(&mut self) -> io::Result<()> {
            self.file.write_all(TRACE_MAGIC)?;
            self.file.flush()?;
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

        /// What the call names is unknown, so the record would have a gap.
        fn mark_unreadable(&mut self, err: ProcReadError) {
            match err {
                ProcReadError::PathTooLong => self.mark_truncated("path_too_long"),
                ProcReadError::Refused(errno) => self.mark_untraced(errno, "read_refused"),
            }
        }

        fn active(&self) -> bool {
            self.truncated_reason.is_none() && self.untraced_reason.is_none()
        }

        fn emit(&mut self, kind: RawTraceKind, abs_path: Vec<u8>) {
            if !self.active() || abs_path.is_empty() || !self.check_notif_valid() {
                return;
            }
            if abs_path.len() > MAX_TRACE_PATH_BYTES {
                self.mark_truncated("path_too_long");
                return;
            }
            let tag = kind_tag(kind);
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
            self.seen.insert(key);
        }

        /// Record that the stopped thread `tid` is about to use `abs_path`. The
        /// call itself has not changed anything yet.
        fn observe(&mut self, tid: libc::pid_t, kind: RawTraceKind, abs_path: Vec<u8>) {
            if matches!(
                kind,
                RawTraceKind::Path
                    | RawTraceKind::Content
                    | RawTraceKind::WriteCreate
                    | RawTraceKind::Dir
            ) && self.is_skipped(&abs_path)
            {
                return;
            }
            let key = (kind_tag(kind), abs_path);
            if !self.active() || self.observed.get(&key) == Some(&self.epoch) {
                return;
            }
            let abs_path = key.1.clone();
            if !abs_path.starts_with(b"/") {
                if !self.check_notif_valid() {
                    return;
                }
                self.observed.insert(key, self.epoch);
                return self.emit(kind, abs_path);
            }
            let now = match self.resolve(tid, &abs_path, true) {
                Resolution::Path(now) => now,
                Resolution::NoFile => {
                    if !self.check_notif_valid() {
                        return;
                    }
                    self.observed.insert(key, self.epoch);
                    return self.emit(kind, abs_path);
                }
                Resolution::Denied => {
                    if !self.check_notif_valid() {
                        return;
                    }
                    self.observed.insert(key, self.epoch);
                    self.emit(kind, abs_path);
                    return self.emit(RawTraceKind::Opaque, b"proc_link".to_vec());
                }
            };
            if !self.check_notif_valid() {
                return;
            }
            self.observed.insert(key, self.epoch);
            self.note_input(&now);
            // The names that led here may be gone after the run, so the file
            // they led to is an observation of its own.
            let reached = (now.ephemeral && now.path != abs_path && !is_kernel_path(&now.path))
                .then_some(now.path);
            let (direct, kind) = match (kind, &now.meta) {
                (RawTraceKind::Path | RawTraceKind::Content, None) => {
                    self.absent.insert(abs_path);
                    self.absent.extend(reached);
                    return;
                }
                (RawTraceKind::Content, Some(meta))
                    if !meta.is_file()
                        || self.made_by_run(meta)
                        || self.emptied.contains(&(meta.dev(), meta.ino())) =>
                {
                    (RawTraceKind::Path, RawTraceKind::Path)
                }
                // A link of this run says nothing about the state before it.
                (RawTraceKind::Content, _) if now.ephemeral && !is_sysfs(&abs_path) => {
                    (RawTraceKind::Path, kind)
                }
                _ => (kind, kind),
            };
            self.emit(direct, abs_path);
            if let Some(path) = reached {
                self.emit(kind, path);
            }
        }

        /// What `path` holds from now on comes from this run.
        fn note_emptied(&mut self, tid: libc::pid_t, path: &[u8]) {
            if let Resolution::Path(now) = self.resolve(tid, path, true)
                && let Some(meta) = now.meta
            {
                self.emptied.insert((meta.dev(), meta.ino()));
            }
        }

        fn note_input(&mut self, now: &Resolved) {
            if now
                .meta
                .as_ref()
                .is_some_and(|meta| !self.made_by_run(meta))
                && !is_kernel_path(&now.path)
                && !self.inputs.contains(&now.path)
            {
                self.inputs.insert(now.path.clone());
            }
        }

        /// The state before the run was absence, and that is what the patch
        /// records for a path that is gone at its end.
        // ceiling: a file another process creates or replaces during the run
        // counts as the action's own, revisit: when creation is traced for
        // every action. A file system without birth times has no own files, so
        // an action that deletes what it made there is not replayed.
        fn made_by_run(&self, meta: &std::fs::Metadata) -> bool {
            meta.created()
                .is_ok_and(|born| born > self.started && born <= SystemTime::now())
        }

        /// Record `source` as `kind` unless this run made it: for calls that
        /// change a file, or its name, and report whether it exists.
        fn observe_source(
            &mut self,
            tid: libc::pid_t,
            kind: RawTraceKind,
            source: Vec<u8>,
            follow: bool,
            moved: bool,
        ) {
            if !self.active() {
                return;
            }
            let now = match self.resolve(tid, &source, follow) {
                Resolution::Path(now) => now,
                Resolution::NoFile => return,
                Resolution::Denied => {
                    if !self.check_notif_valid() {
                        return;
                    }
                    return self.emit(RawTraceKind::Opaque, b"proc_link".to_vec());
                }
            };
            if !self.check_notif_valid() {
                return;
            }
            if moved && now.meta.as_ref().is_some_and(|meta| !meta.is_file()) {
                self.names_changed();
            }
            match &now.meta {
                Some(meta) if self.made_by_run(meta) => {}
                // `linkat` of an open `O_TMPFILE` file.
                None if source.starts_with(b"/proc/") => {}
                _ => {
                    self.note_input(&now);
                    let path = if now.ephemeral { now.path } else { source };
                    self.emit(kind, path);
                }
            }
        }

        fn names_changed(&mut self) {
            self.epoch = self.epoch.wrapping_add(1);
            self.known.clear();
        }

        /// Resolve `raw` as the kernel would for `tid`, without the last
        /// symlink unless `follow`.
        fn resolve(&mut self, tid: libc::pid_t, raw: &[u8], follow: bool) -> Resolution {
            let split = |path: &[u8]| -> Vec<Vec<u8>> {
                path.split(|b| *b == b'/')
                    .rev()
                    .filter(|part| !part.is_empty() && *part != b".")
                    .map(<[u8]>::to_vec)
                    .collect()
            };
            let mut cur: Vec<u8> = Vec::with_capacity(raw.len());
            let mut meta = None;
            let mut ephemeral = false;
            let mut links = 0;
            let mut rest: Vec<Vec<u8>> = Vec::new();

            // Zero-alloc fast path over `raw` until we hit `/proc/` or a symlink
            // that must be expanded onto `rest`.
            let mut pos = 0usize;
            while pos < raw.len() {
                while pos < raw.len() && raw[pos] == b'/' {
                    pos += 1;
                }
                if pos >= raw.len() {
                    break;
                }
                let start = pos;
                while pos < raw.len() && raw[pos] != b'/' {
                    pos += 1;
                }
                let part = &raw[start..pos];
                if part == b"." {
                    continue;
                }
                let is_last = raw[pos..].iter().all(|b| *b == b'/');
                if part == b".." {
                    cur.truncate(cur.iter().rposition(|b| *b == b'/').unwrap_or(0));
                    continue;
                }
                let parent = cur.len();
                cur.push(b'/');
                cur.extend_from_slice(part);
                if is_kernel_path(&cur) {
                    ephemeral = true;
                }
                if cur.starts_with(b"/proc/") {
                    let Some(link) = proc_magic_link(tid, &cur) else {
                        continue;
                    };
                    let target = match std::fs::read_link(OsStr::from_bytes(&link)) {
                        Ok(target) => target.into_os_string().into_vec(),
                        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                            return Resolution::Denied;
                        }
                        Err(_) => return Resolution::NoFile,
                    };
                    if !target.starts_with(b"/") || target.starts_with(b"/memfd:") {
                        return Resolution::NoFile;
                    }
                    rest = split(&raw[pos..]);
                    rest.extend(split(strip_deleted_suffix(&target)));
                    cur.clear();
                    break;
                }
                let step = match self.known.get(&cur) {
                    Some(KnownStep::Dir) if !is_last => continue,
                    Some(step @ KnownStep::Link { .. }) if follow || !is_last => Some(step.clone()),
                    _ => match std::fs::symlink_metadata(OsStr::from_bytes(&cur)) {
                        Ok(found) if found.is_symlink() => {
                            std::fs::read_link(OsStr::from_bytes(&cur))
                                .ok()
                                .map(|target| {
                                    let own = self.made_by_run(&found);
                                    if is_last {
                                        meta = Some(found);
                                    }
                                    KnownStep::Link {
                                        target: target.into_os_string().into_vec(),
                                        own,
                                    }
                                })
                        }
                        Ok(found) if is_last => {
                            meta = Some(found);
                            None
                        }
                        Ok(found) if found.is_dir() => Some(KnownStep::Dir),
                        _ => None,
                    },
                };
                let Some(step) = step else { continue };
                self.known.insert(cur.clone(), step.clone());
                if let KnownStep::Link { target, own } = step
                    && (follow || !is_last)
                {
                    links += 1;
                    if links > MAX_LINKS {
                        break;
                    }
                    if own {
                        ephemeral = true;
                    } else {
                        self.input_links.insert(cur.clone());
                    }
                    meta = None;
                    rest = split(&raw[pos..]);
                    rest.extend(split(&target));
                    cur.truncate(if target.starts_with(b"/") { 0 } else { parent });
                    break;
                }
            }

            while let Some(part) = rest.pop() {
                if part == b".." {
                    cur.truncate(cur.iter().rposition(|b| *b == b'/').unwrap_or(0));
                    continue;
                }
                let parent = cur.len();
                cur.push(b'/');
                cur.extend_from_slice(&part);
                if is_kernel_path(&cur) {
                    ephemeral = true;
                }
                if cur.starts_with(b"/proc/") {
                    let Some(link) = proc_magic_link(tid, &cur) else {
                        continue;
                    };
                    let target = match std::fs::read_link(OsStr::from_bytes(&link)) {
                        Ok(target) => target.into_os_string().into_vec(),
                        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                            return Resolution::Denied;
                        }
                        Err(_) => return Resolution::NoFile,
                    };
                    if !target.starts_with(b"/") || target.starts_with(b"/memfd:") {
                        return Resolution::NoFile;
                    }
                    rest.extend(split(strip_deleted_suffix(&target)));
                    cur.clear();
                    continue;
                }
                let step = match self.known.get(&cur) {
                    Some(KnownStep::Dir) if !rest.is_empty() => continue,
                    Some(step @ KnownStep::Link { .. }) if follow || !rest.is_empty() => {
                        Some(step.clone())
                    }
                    _ => match std::fs::symlink_metadata(OsStr::from_bytes(&cur)) {
                        Ok(found) if found.is_symlink() => {
                            std::fs::read_link(OsStr::from_bytes(&cur))
                                .ok()
                                .map(|target| {
                                    let own = self.made_by_run(&found);
                                    if rest.is_empty() {
                                        meta = Some(found);
                                    }
                                    KnownStep::Link {
                                        target: target.into_os_string().into_vec(),
                                        own,
                                    }
                                })
                        }
                        Ok(found) if rest.is_empty() => {
                            meta = Some(found);
                            None
                        }
                        Ok(found) if found.is_dir() => Some(KnownStep::Dir),
                        _ => None,
                    },
                };
                let Some(step) = step else { continue };
                self.known.insert(cur.clone(), step.clone());
                if let KnownStep::Link { target, own } = step
                    && (follow || !rest.is_empty())
                {
                    links += 1;
                    if links > MAX_LINKS {
                        break;
                    }
                    if own {
                        ephemeral = true;
                    } else {
                        self.input_links.insert(cur.clone());
                    }
                    meta = None;
                    rest.extend(split(&target));
                    cur.truncate(if target.starts_with(b"/") { 0 } else { parent });
                }
            }
            if cur.is_empty() {
                cur.push(b'/');
            }
            Resolution::Path(Box::new(Resolved {
                path: cur,
                meta,
                ephemeral,
            }))
        }

        /// The kernel opens the interpreters of a script and the loader of a
        /// program itself, without a system call to observe.
        fn observe_interpreters(&mut self, tid: libc::pid_t, mut program: Vec<u8>) {
            // The kernel gives up after five nested interpreters.
            for _ in 0..6 {
                let Resolution::Path(now) = self.resolve(tid, &program, true) else {
                    return;
                };
                if !self.active() || !self.executables.insert(now.path.clone()) {
                    return;
                }
                // The call fails, and `chmod` can change that without changing
                // anything a patch records.
                if now
                    .meta
                    .as_ref()
                    .is_some_and(|meta| meta.is_file() && meta.mode() & 0o111 == 0)
                {
                    return self.emit(RawTraceKind::Opaque, b"exec_denied".to_vec());
                }
                let Some(next) = interpreter_of(Path::new(OsStr::from_bytes(&now.path))) else {
                    return;
                };
                let next = match next.starts_with(b"/") {
                    true => next,
                    false => match readlink_proc_path(&format!("/proc/{tid}/cwd")) {
                        Ok(Some(cwd)) => [&cwd[..], b"/", &next].concat(),
                        Ok(None) => return,
                        Err(err) => return self.mark_unreadable(err),
                    },
                };
                self.observe(tid, RawTraceKind::Content, next.clone());
                program = next;
            }
        }

        /// Report every input that is gone now, and which paths stayed absent.
        fn emit_final_state(&mut self) {
            for path in std::mem::take(&mut self.absent) {
                let kind = match std::fs::metadata(OsStr::from_bytes(&path)) {
                    Err(_) if !is_sysfs(&path) => RawTraceKind::Content,
                    _ => RawTraceKind::Path,
                };
                self.emit(kind, path);
            }
            let gone = |path: &Vec<u8>| std::fs::symlink_metadata(OsStr::from_bytes(path)).is_err();
            for link in std::mem::take(&mut self.input_links) {
                if gone(&link) {
                    self.emit(RawTraceKind::Path, link.clone());
                    self.emit(RawTraceKind::Vanished, link);
                }
            }
            for path in std::mem::take(&mut self.inputs) {
                if gone(&path) {
                    self.emit(RawTraceKind::Vanished, path);
                }
            }
        }

        fn write_footer_ok(&mut self) {
            let _ = self.file.write_all(&[FOOTER_OK]);
            let _ = self.file.write_all(&self.stops.to_le_bytes());
            let _ = self.file.flush();
        }

        fn write_footer_truncated(&mut self, reason: &str) {
            let bytes = reason.as_bytes();
            let len = bytes.len().min(u16::MAX as usize);
            let mut hdr = [0u8; 3];
            hdr[0] = FOOTER_TRUNCATED;
            hdr[1..3].copy_from_slice(&(len as u16).to_le_bytes());
            let _ = self.file.write_all(&hdr);
            let _ = self.file.write_all(&bytes[..len]);
            let _ = self.file.flush();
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
            let _ = self.file.flush();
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
            let _ = self.file.flush();
        }

        fn finish(mut self, root_status: Option<libc::c_int>) {
            if self.needs_ptrace {
                self.write_footer_untraced(0, "needs_ptrace");
                return;
            }
            self.emit_final_state();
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

    pub fn supervise_trace(mut args: Vec<OsString>, env: Vec<CString>) -> ! {
        if args.len() < 10 {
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
        let skip_dir_arg = args.remove(6);
        let skip_dir = (!skip_dir_arg.is_empty()).then(|| skip_dir_arg.into_vec());
        let prefer_notify = match args.remove(6).to_str() {
            Some("0") => false,
            Some("1") => true,
            _ => {
                eprintln!("xqua supervisor: bad notify flag");
                std::process::exit(2);
            }
        };
        let use_notify = prefer_notify && !sense_impurities && user_notif_available();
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
        let mut stream = TraceStream::new(trace_file, skip_dir);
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

        let mut envp_ptrs: Vec<*const libc::c_char> = env.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(std::ptr::null());

        let mut bpf_insns = build_seccomp_filter_mode(sense_impurities, use_notify);
        let bpf_prog = libc::sock_fprog {
            len: bpf_insns.len() as libc::c_ushort,
            filter: bpf_insns.as_mut_ptr(),
        };

        let notif_sv = if use_notify {
            let mut sv = [-1 as libc::c_int; 2];
            if unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            } != 0
            {
                let err = io::Error::last_os_error();
                stream.write_footer_setup_error(
                    TraceSetupErrorKind::SetupFailed,
                    err.raw_os_error().unwrap_or(0),
                    &format!("notify socketpair failed: {err}"),
                );
                std::process::exit(125);
            }
            Some(sv)
        } else {
            None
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
                if let Some(sv) = notif_sv {
                    libc::close(sv[0]);
                    libc::close(sv[1]);
                }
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
                if let Some(sv) = notif_sv {
                    libc::close(sv[0]);
                }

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
                        if let Some(sv) = notif_sv {
                            let flags = SECCOMP_FILTER_FLAG_NEW_LISTENER
                                | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
                            let nfd = libc::syscall(
                                libc::SYS_seccomp,
                                libc::SECCOMP_SET_MODE_FILTER,
                                flags,
                                &bpf_prog as *const libc::sock_fprog,
                            ) as RawFd;
                            if nfd < 0 {
                                let e = last_errno();
                                libc::close(sv[1]);
                                if mode == ReadPatchMode::Require {
                                    send_hs(
                                        hs_w,
                                        b'E',
                                        TraceSetupErrorKind::Unsupported.to_wire(),
                                        e,
                                    );
                                    libc::_exit(125);
                                }
                                send_hs(hs_w, b'U', 0, e);
                                libc::raise(libc::SIGSTOP);
                                libc::close(hs_w);
                                libc::close(sync_r);
                                execve_or_exit(&c_tool, &argv_ptrs, &envp_ptrs);
                            }
                            let sent = send_notif_fd(sv[1], nfd);
                            libc::close(nfd);
                            libc::close(sv[1]);
                            if !sent {
                                send_hs(
                                    hs_w,
                                    b'E',
                                    TraceSetupErrorKind::SetupFailed.to_wire(),
                                    libc::EIO,
                                );
                                libc::_exit(125);
                            }
                        } else if libc::syscall(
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
                        if let Some(sv) = notif_sv {
                            libc::close(sv[1]);
                        }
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
            if let Some(sv) = notif_sv {
                libc::close(sv[1]);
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

        // Birth times advance in ticks of a few milliseconds. The action starts in
        // a later tick than `started`, so every file it makes counts as its own.
        while inode_clock_now() == stream.started {
            std::thread::sleep(Duration::from_micros(200));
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

        let stream_arc = Arc::new(Mutex::new(stream));
        let stop_notify = Arc::new(AtomicBool::new(false));
        let continued_open_pc: Arc<Mutex<HashMap<libc::pid_t, u64>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let mut notif_fd: Option<RawFd> = None;

        if let Some(sv) = notif_sv {
            let Some(fd) = recv_notif_fd(sv[0]) else {
                unsafe {
                    libc::close(sv[0]);
                    libc::kill(child, libc::SIGKILL);
                }
                let mut st_kill = 0;
                let _ = waitpid_eintr(child, &mut st_kill, 0);
                if let Ok(mut s) = Arc::try_unwrap(stream_arc) {
                    let s = s
                        .get_mut()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    s.write_footer_setup_error(
                        TraceSetupErrorKind::SetupFailed,
                        libc::EIO,
                        "failed to receive seccomp notify listener fd",
                    );
                }
                std::process::exit(125);
            };
            unsafe {
                libc::close(sv[0]);
            }
            #[cfg(target_arch = "x86_64")]
            {
                let sync_flag: u64 = u64::from(SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP);
                let _ = unsafe {
                    libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_SET_FLAGS as _, sync_flag as usize)
                };
            }
            notif_fd = Some(fd);
            let s_clone = Arc::clone(&stream_arc);
            let stop_clone = Arc::clone(&stop_notify);
            let open_clone = Arc::clone(&continued_open_pc);
            std::thread::spawn(move || {
                run_notify_loop(fd, s_clone, stop_clone, open_clone);
            });
        }

        let root_status = run_ptrace_loop(
            child,
            &stream_arc,
            sense_impurities,
            notif_fd.is_some(),
            &stop_notify,
            &continued_open_pc,
        );
        if let Some(fd) = notif_fd {
            let _ = unsafe { libc::close(fd) };
        }
        // Never join the notification thread (avoids Linux 6.6-6.10 hang on exit).
        let stream = match Arc::try_unwrap(stream_arc) {
            Ok(mutex) => mutex
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            Err(arc) => {
                // Notification thread is stopped and will exit; lock and finish on a clone?
                // Actually `finish` needs ownership, so if notify thread still holds an Arc,
                // wait briefly (up to 50ms) or exit cleanly after writing footer under lock.
                let mut waited = 0;
                let mut cur = arc;
                loop {
                    match Arc::try_unwrap(cur) {
                        Ok(m) => {
                            break m
                                .into_inner()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                        }
                        Err(a) if waited < 50 => {
                            std::thread::sleep(Duration::from_millis(1));
                            waited += 1;
                            cur = a;
                        }
                        Err(a) => {
                            let mut guard =
                                a.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                            if guard.needs_ptrace {
                                guard.write_footer_untraced(0, "needs_ptrace");
                            } else {
                                guard.emit_final_state();
                                if let Some((errno, reason)) = guard.untraced_reason.take() {
                                    guard.write_footer_untraced(errno, &reason);
                                } else if let Some(reason) = guard.truncated_reason.take() {
                                    guard.write_footer_truncated(&reason);
                                } else if root_status.is_none() {
                                    guard.write_footer_setup_error(
                                        TraceSetupErrorKind::SetupFailed,
                                        0,
                                        "traced supervisor ended without root process status",
                                    );
                                } else {
                                    guard.write_footer_ok();
                                }
                            }
                            if let Some(raw) = root_status {
                                exit_from_raw_wait_status(raw);
                            }
                            std::process::exit(1);
                        }
                    }
                }
            }
        };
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

    fn run_notify_loop(
        notif_fd: RawFd,
        stream_arc: Arc<Mutex<TraceStream>>,
        stop_notify: Arc<AtomicBool>,
        continued_open_pc: Arc<Mutex<HashMap<libc::pid_t, u64>>>,
    ) {
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (notif_fd, stream_arc, stop_notify, continued_open_pc);
        }
        #[cfg(target_arch = "x86_64")]
        {
            while !stop_notify.load(Ordering::Acquire) {
                let mut notif: SeccompNotif = unsafe { std::mem::zeroed() };
                let rc = unsafe {
                    libc::ioctl(
                        notif_fd,
                        SECCOMP_IOCTL_NOTIF_RECV as _,
                        &mut notif as *mut SeccompNotif,
                    )
                };
                if rc < 0 {
                    let err = last_errno();
                    if err == libc::EINTR || err == libc::ENOENT {
                        continue;
                    }
                    break;
                }
                if stop_notify.load(Ordering::Acquire) {
                    break;
                }
                let tid = notif.pid as libc::pid_t;
                let is_x32 = (notif.data.nr as u32 & X32_SYSCALL_BIT) != 0;
                if notif.data.arch != EXPECTED_AUDIT_ARCH || is_x32 {
                    let mut guard = stream_arc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.stops += 1;
                    guard.mark_untraced(0, "foreign_syscall_abi");
                } else {
                    let mut guard = stream_arc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.stops += 1;
                    if guard.active() {
                        guard.no_peek = true;
                        guard.notif_valid = Some((notif_fd, notif.id));
                        let args = SyscallArgs {
                            nr: notif.data.nr as u64,
                            a: notif.data.args,
                            pc: notif.data.instruction_pointer,
                        };
                        observe_seccomp_stop_with_args(tid, &args, &mut guard, false);
                        guard.notif_valid = None;
                        guard.no_peek = false;
                    }
                }
                let valid = unsafe {
                    libc::ioctl(
                        notif_fd,
                        SECCOMP_IOCTL_NOTIF_ID_VALID as _,
                        &notif.id as *const u64,
                    )
                } == 0;
                if !valid {
                    continue;
                }
                let nr = notif.data.nr as i64;
                if nr == libc::SYS_open || nr == libc::SYS_openat || nr == i64::from(NR_OPENAT2) {
                    continued_open_pc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(tid, notif.data.instruction_pointer);
                }
                let mut resp = SeccompNotifResp {
                    id: notif.id,
                    val: 0,
                    error: 0,
                    flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
                };
                let _ = unsafe {
                    libc::ioctl(
                        notif_fd,
                        SECCOMP_IOCTL_NOTIF_SEND as _,
                        &mut resp as *mut SeccompNotifResp,
                    )
                };
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn maybe_rewrite_eintr_for_notif(
        tid: libc::pid_t,
        continued_open_pc: &Mutex<HashMap<libc::pid_t, u64>>,
    ) {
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
        if rc != 0 || regs.rax != ERESTARTSYS {
            return;
        }
        let nr = regs.orig_rax as u32;
        if !USER_NOTIF_SYSCALLS.contains(&nr) {
            return;
        }
        let is_open = regs.orig_rax as i64 == libc::SYS_open
            || regs.orig_rax as i64 == libc::SYS_openat
            || regs.orig_rax as i64 == i64::from(NR_OPENAT2);
        if is_open {
            let mut map = continued_open_pc
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if map.get(&tid).copied() == Some(regs.rip) {
                map.remove(&tid);
                return;
            }
        }
        regs.rax = ERESTARTNOINTR;
        let mut set_iov = libc::iovec {
            iov_base: (&mut regs as *mut libc::user_regs_struct).cast(),
            iov_len: std::mem::size_of::<libc::user_regs_struct>(),
        };
        let _ = unsafe {
            libc::ptrace(
                libc::PTRACE_SETREGSET,
                tid,
                libc::NT_PRSTATUS as libc::c_long,
                &mut set_iov as *mut libc::iovec,
            )
        };
    }

    fn run_ptrace_loop(
        root_pid: libc::pid_t,
        stream_arc: &Arc<Mutex<TraceStream>>,
        sense_impurities: bool,
        use_notify: bool,
        stop_notify: &AtomicBool,
        continued_open_pc: &Mutex<HashMap<libc::pid_t, u64>>,
    ) -> Option<libc::c_int> {
        let mut tracked_tids: HashMap<libc::pid_t, TidState> = HashMap::new();
        tracked_tids.insert(root_pid, TidState::Running);
        let mut root_status: Option<libc::c_int> = None;
        let mut syscall_info_supported = true;

        loop {
            let mut status: libc::c_int = 0;
            let pid = waitpid_eintr(-1, &mut status, libc::__WALL);
            if pid < 0 {
                break;
            }
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                tracked_tids.remove(&pid);
                if use_notify {
                    continued_open_pc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&pid);
                }
                {
                    let mut stream = stream_arc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    stream.cwd_cache.remove(&pid);
                }
                if pid == root_pid {
                    root_status = Some(status);
                    if use_notify {
                        stop_notify.store(true, Ordering::Release);
                        for &tid in tracked_tids.keys() {
                            unsafe {
                                libc::kill(tid, libc::SIGKILL);
                            }
                        }
                        while !tracked_tids.is_empty() {
                            let mut st = 0;
                            let reaped = waitpid_eintr(-1, &mut st, libc::__WALL);
                            if reaped <= 0 {
                                break;
                            }
                            if libc::WIFEXITED(st) || libc::WIFSIGNALED(st) {
                                tracked_tids.remove(&reaped);
                            } else if libc::WIFSTOPPED(st) {
                                unsafe {
                                    libc::ptrace(libc::PTRACE_CONT, reaped, 0, 0);
                                }
                            }
                        }
                    }
                    break;
                }
                continue;
            }
            if !libc::WIFSTOPPED(status) {
                continue;
            }
            {
                let mut stream = stream_arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                stream.stops += 1;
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
                {
                    let mut stream = stream_arc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    stream.cwd_cache.remove(&pid);
                    // Also names an interpreter chosen by `binfmt_misc`.
                    match readlink_proc_path(&format!("/proc/{pid}/exe")) {
                        Ok(Some(exe)) if !exe.starts_with(b"/memfd:") => {
                            stream.observe(pid, RawTraceKind::Content, exe);
                        }
                        Ok(_) => {}
                        Err(err) => stream.mark_unreadable(err),
                    }
                }
                unsafe {
                    libc::ptrace(libc::PTRACE_CONT, pid, 0, 0);
                }
                continue;
            }

            if event == libc::PTRACE_EVENT_SECCOMP {
                tracked_tids.insert(pid, TidState::Running);
                let mut need_restart_ptrace = false;
                {
                    let mut stream = stream_arc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut handled = false;
                    if syscall_info_supported {
                        let mut info: PtraceSyscallInfo = unsafe { std::mem::zeroed() };
                        let rc = unsafe {
                            libc::ptrace(
                                PTRACE_GET_SYSCALL_INFO as _,
                                pid,
                                std::mem::size_of::<PtraceSyscallInfo>(),
                                &mut info as *mut PtraceSyscallInfo,
                            )
                        };
                        if rc >= 0 {
                            if info.op == PTRACE_SYSCALL_INFO_SECCOMP {
                                handled = true;
                                #[cfg(target_arch = "x86_64")]
                                let is_x32 = (info.seccomp.nr & u64::from(X32_SYSCALL_BIT)) != 0;
                                #[cfg(not(target_arch = "x86_64"))]
                                let is_x32 = false;
                                if info.arch != EXPECTED_AUDIT_ARCH
                                    || info.seccomp.ret_data == TRACE_DATA_FOREIGN_ARCH
                                    || is_x32
                                {
                                    stream.mark_untraced(0, "foreign_syscall_abi");
                                } else if stream.active() {
                                    let args = SyscallArgs {
                                        nr: info.seccomp.nr,
                                        a: info.seccomp.args,
                                        pc: info.instruction_pointer,
                                    };
                                    if use_notify && installs_listener(&args) {
                                        stream.needs_ptrace = true;
                                        need_restart_ptrace = true;
                                    } else {
                                        observe_seccomp_stop_with_args(
                                            pid,
                                            &args,
                                            &mut stream,
                                            sense_impurities,
                                        );
                                    }
                                }
                            }
                        } else if matches!(last_errno(), libc::EIO | libc::EINVAL) {
                            syscall_info_supported = false;
                        }
                    }
                    if !handled {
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
                            if use_notify
                                && let Some(args) = read_syscall_args(pid)
                                && installs_listener(&args)
                            {
                                stream.needs_ptrace = true;
                                need_restart_ptrace = true;
                            } else {
                                observe_seccomp_stop(pid, &mut stream, sense_impurities);
                            }
                        }
                    }
                }
                if need_restart_ptrace {
                    stop_notify.store(true, Ordering::Release);
                    for &t in tracked_tids.keys() {
                        unsafe {
                            libc::kill(t, libc::SIGKILL);
                        }
                    }
                    break;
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
                        #[cfg(target_arch = "x86_64")]
                        if use_notify {
                            maybe_rewrite_eintr_for_notif(pid, continued_open_pc);
                        }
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
        /// Address behind the instruction that made the call.
        pc: u64,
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
                pc: regs.rip,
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
                pc: regs.pc,
            })
        }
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

    /// `PTRACE_PEEKDATA` gives `EIO` for a bad address and for a refusal. The
    /// instruction that made the call is mapped, so only a refusal keeps that
    /// one from being read, too.
    fn peek_tracee(tid: libc::pid_t, addr: u64, out: &mut [u8]) -> Result<usize, ProcReadError> {
        let copied = peek_tracee_bytes(tid, addr, out);
        if copied == 0
            && let Some(args) = read_syscall_args(tid)
            && peek_tracee_bytes(tid, args.pc - 1, &mut [0u8]) == 0
        {
            let err = last_errno();
            if err != libc::ESRCH {
                return Err(ProcReadError::Refused(err));
            }
        }
        Ok(copied)
    }

    /// How much of `out` could be read. Nothing is an answer only where the
    /// call fails too (`EFAULT`), or is not made because the thread is gone.
    fn read_tracee(
        tid: libc::pid_t,
        addr: u64,
        out: &mut [u8],
        allow_peek: bool,
    ) -> Result<usize, ProcReadError> {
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
            return Ok(n as usize);
        }
        match last_errno() {
            libc::EFAULT | libc::ESRCH => Ok(0),
            err if !allow_peek => Err(ProcReadError::Refused(err)),
            _ => peek_tracee(tid, addr, out),
        }
    }

    fn read_tracee_bytes(
        tid: libc::pid_t,
        addr: u64,
        out: &mut [u8],
        allow_peek: bool,
    ) -> Result<bool, ProcReadError> {
        Ok(addr != 0 && read_tracee(tid, addr, out, allow_peek)? == out.len())
    }

    fn read_tracee_cstr(
        tid: libc::pid_t,
        addr: u64,
        allow_peek: bool,
    ) -> Result<Option<Vec<u8>>, ProcReadError> {
        if addr == 0 {
            return Ok(None);
        }
        let mut cur = addr;
        let mut first = [0u8; 256];
        let first_len =
            ((MAX_TRACE_PATH_BYTES + 1).min(4096usize - ((cur as usize) & 4095))).min(first.len());
        let got = read_tracee(tid, cur, &mut first[..first_len], allow_peek)?;
        if got == 0 {
            return Ok(None);
        }
        if let Some(nul) = first[..got].iter().position(|&b| b == 0) {
            return Ok(Some(first[..nul].to_vec()));
        }
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&first[..got]);
        cur = cur.saturating_add(got as u64);

        let mut rest = [0u8; 1024];
        while out.len() <= MAX_TRACE_PATH_BYTES {
            let remaining = (MAX_TRACE_PATH_BYTES + 1) - out.len();
            let page_rem = 4096usize - ((cur as usize) & 4095);
            let chunk_len = remaining.min(page_rem).min(rest.len());
            let got = read_tracee(tid, cur, &mut rest[..chunk_len], allow_peek)?;
            if got == 0 {
                return Ok(None);
            }
            if let Some(nul) = rest[..got].iter().position(|&b| b == 0) {
                out.extend_from_slice(&rest[..nul]);
                if out.len() > MAX_TRACE_PATH_BYTES {
                    return Err(ProcReadError::PathTooLong);
                }
                return Ok(Some(out));
            }
            out.extend_from_slice(&rest[..got]);
            cur = cur.saturating_add(got as u64);
        }
        Err(ProcReadError::PathTooLong)
    }

    enum ProcReadError {
        PathTooLong,
        /// The kernel does not let the tracer look, though the call may work.
        Refused(i32),
    }

    /// The kernel appends the suffix to the name of a deleted file. A name may
    /// also end that way by itself.
    pub(crate) fn strip_deleted_suffix(bytes: &[u8]) -> &[u8] {
        match bytes.strip_suffix(b" (deleted)") {
            Some(name) if std::fs::symlink_metadata(OsStr::from_bytes(bytes)).is_err() => name,
            _ => bytes,
        }
    }

    fn readlink_proc_path(proc_path: &str) -> Result<Option<Vec<u8>>, ProcReadError> {
        let Ok(c_path) = CString::new(proc_path) else {
            return Ok(None);
        };
        let mut buf = [0u8; MAX_TRACE_PATH_BYTES + 64];
        let n = unsafe { libc::readlink(c_path.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            // Without the descriptor or the thread there is no call.
            return match last_errno() {
                libc::ENOENT | libc::ESRCH => Ok(None),
                libc::EACCES => {
                    if let Some(tid_str) = proc_path
                        .strip_prefix("/proc/")
                        .and_then(|rest| rest.split('/').next())
                        && let Ok(tid) = tid_str.parse::<libc::pid_t>()
                    {
                        let dead =
                            unsafe { libc::kill(tid, 0) != 0 && last_errno() == libc::ESRCH }
                                || std::fs::symlink_metadata(format!("/proc/{tid}")).is_err();
                        if dead {
                            return Ok(None);
                        }
                    }
                    Err(ProcReadError::Refused(libc::EACCES))
                }
                err => Err(ProcReadError::Refused(err)),
            };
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

    fn resolve_cwd_cached(
        tid: libc::pid_t,
        dirfd: libc::c_int,
        stream: &mut TraceStream,
    ) -> Result<Option<Vec<u8>>, ProcReadError> {
        if dirfd == libc::AT_FDCWD {
            if let Some(cached) = stream.cwd_cache.get(&tid) {
                return Ok(Some(cached.clone()));
            }
            let dir = resolve_proc_fd(tid, libc::AT_FDCWD)?;
            if let Some(ref bytes) = dir {
                stream.cwd_cache.insert(tid, bytes.clone());
            }
            return Ok(dir);
        }
        resolve_proc_fd(tid, dirfd)
    }

    fn resolve_at(
        tid: libc::pid_t,
        dirfd: libc::c_int,
        path_addr: u64,
        allow_empty_path: bool,
        stream: &mut TraceStream,
    ) -> Result<Option<Vec<u8>>, ProcReadError> {
        let Some(path) = read_tracee_cstr(tid, path_addr, !stream.no_peek)? else {
            return Ok(None);
        };
        if path.is_empty() {
            if allow_empty_path {
                return resolve_cwd_cached(tid, dirfd, stream);
            }
            return Ok(None);
        }
        if path.starts_with(b"/") {
            return Ok(Some(path));
        }
        let Some(mut base) = resolve_cwd_cached(tid, dirfd, stream)? else {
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

    /// True when the action may see what the file held before the call. A write
    /// without truncation keeps part of it.
    pub(crate) fn takes_content(flags: u64) -> bool {
        let exclusive = (libc::O_CREAT | libc::O_EXCL) as u64;
        flags & (libc::O_TRUNC | libc::O_PATH) as u64 == 0 && flags & exclusive != exclusive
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
        match resolve_at(tid, dirfd, path_addr, false, stream) {
            Ok(Some(abs)) => {
                if !sense_impurities && stream.is_skipped(&abs) {
                    return;
                }
                if flags.is_some_and(|flags| flags & libc::O_TRUNC as u64 != 0) {
                    stream.note_emptied(tid, &abs);
                }
                if sense_impurities {
                    if flags.is_some_and(is_write_mutation_open) {
                        stream.observe(tid, RawTraceKind::WriteMutation, abs);
                    } else if is_sysfs(&abs) && flags.is_none_or(takes_content) {
                        // Some of these may be looked up, but not read.
                        stream.observe(tid, RawTraceKind::Content, abs);
                    } else {
                        stream.observe(tid, RawTraceKind::Path, abs);
                    }
                } else if flags.is_some_and(is_write_only_create_trunc) {
                    stream.observe(tid, RawTraceKind::WriteCreate, abs);
                } else if flags.is_none_or(takes_content) {
                    stream.observe(tid, RawTraceKind::Content, abs);
                } else {
                    stream.observe(tid, RawTraceKind::Path, abs);
                }
            }
            Ok(None) => {}
            Err(err) => stream.mark_unreadable(err),
        }
    }

    fn record_mutation(
        tid: libc::pid_t,
        dirfd: libc::c_int,
        path_addr: u64,
        allow_empty: bool,
        stream: &mut TraceStream,
    ) {
        match resolve_at(tid, dirfd, path_addr, allow_empty, stream) {
            Ok(Some(abs)) => stream.observe(tid, RawTraceKind::WriteMutation, abs),
            Ok(None) => {}
            Err(err) => stream.mark_unreadable(err),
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
                Ok(Some(abs)) => stream.observe(tid, RawTraceKind::WriteMutation, abs),
                Ok(None) if dirfd >= 0 => {
                    stream.emit(
                        RawTraceKind::WriteMutation,
                        format!("fd:{dirfd}").into_bytes(),
                    );
                }
                Ok(None) => {}
                Err(err) => stream.mark_unreadable(err),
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
        match read_tracee_bytes(tid, addr, &mut buf[..read_len], true) {
            Ok(true) => {}
            Ok(false) => return,
            Err(err) => return stream.mark_unreadable(err),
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
            Err(err) => stream.mark_unreadable(err),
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
        match read_tracee_bytes(tid, msg_ptr, msg_bytes, true) {
            Ok(true) => {}
            Ok(false) => return,
            Err(err) => return stream.mark_unreadable(err),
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
        match resolve_at(tid, dirfd, path_addr, allow_empty, stream) {
            Ok(Some(abs)) => stream.observe(tid, RawTraceKind::Path, abs),
            Ok(None) => {}
            Err(err) => stream.mark_unreadable(err),
        }
    }

    fn record_exec(
        tid: libc::pid_t,
        dirfd: libc::c_int,
        path_addr: u64,
        allow_empty: bool,
        stream: &mut TraceStream,
    ) {
        match resolve_at(tid, dirfd, path_addr, allow_empty, stream) {
            Ok(Some(abs)) => {
                stream.observe(tid, RawTraceKind::Content, abs.clone());
                stream.observe_interpreters(tid, abs);
            }
            Ok(None) => {}
            Err(err) => stream.mark_unreadable(err),
        }
    }

    /// Content keeps its identity under a new name, so the old name is what the
    /// action read, even if no other call ever mentions it.
    fn observe_naming(tid: libc::pid_t, args: &SyscallArgs, stream: &mut TraceStream) {
        let cwd = libc::AT_FDCWD as u64;
        let a = &args.a;
        let existence = EXISTENCE_SYSCALLS
            .iter()
            .find(|(nr, _, _)| *nr == args.nr as libc::c_long);
        let kind = match existence {
            // Truncating to a length keeps the content before it.
            Some((libc::SYS_truncate, _, _)) if a[1] != 0 => RawTraceKind::Content,
            Some(_) => RawTraceKind::Path,
            None => RawTraceKind::Content,
        };
        let source = |stream: &mut TraceStream, dir: u64, path: u64, flags: u64, moved: bool| {
            let empty = flags & libc::AT_EMPTY_PATH as u64 != 0;
            let follow = empty || flags & libc::AT_SYMLINK_FOLLOW as u64 != 0;
            match resolve_at(tid, dir as libc::c_int, path, empty, stream) {
                Ok(Some(abs)) => {
                    if stream.is_skipped(&abs) {
                        return;
                    }
                    stream.observe_source(tid, kind, abs, follow, moved);
                }
                Ok(None) => {}
                Err(err) => stream.mark_unreadable(err),
            }
        };
        if let Some((_, dir, path)) = existence {
            let follow = libc::AT_SYMLINK_FOLLOW as u64;
            return source(
                stream,
                dir.map_or(cwd, |dir| a[dir]),
                a[*path],
                follow,
                false,
            );
        }
        let rename_pair = |stream: &mut TraceStream,
                           sdir: u64,
                           spath: u64,
                           ddir: u64,
                           dpath: u64,
                           exchange: bool| {
            let src = match resolve_at(tid, sdir as libc::c_int, spath, false, stream) {
                Ok(src) => src,
                Err(err) => return stream.mark_unreadable(err),
            };
            let dst = match resolve_at(tid, ddir as libc::c_int, dpath, false, stream) {
                Ok(dst) => dst,
                Err(err) => return stream.mark_unreadable(err),
            };
            let both_skipped = src.as_deref().is_some_and(|s| stream.is_skipped(s))
                && dst.as_deref().is_some_and(|d| stream.is_skipped(d));
            if both_skipped {
                return;
            }
            if let Some(abs) = src {
                stream.observe_source(tid, kind, abs, false, true);
            }
            if exchange && let Some(abs) = dst {
                stream.observe_source(tid, kind, abs, false, true);
            }
        };
        match args.nr as libc::c_long {
            #[cfg(target_arch = "x86_64")]
            libc::SYS_rename => rename_pair(stream, cwd, a[0], cwd, a[1], false),
            libc::SYS_renameat => rename_pair(stream, a[0], a[1], a[2], a[3], false),
            libc::SYS_renameat2 => {
                let exchange = a[4] & u64::from(libc::RENAME_EXCHANGE) != 0;
                rename_pair(stream, a[0], a[1], a[2], a[3], exchange);
            }
            #[cfg(target_arch = "x86_64")]
            libc::SYS_link => source(stream, cwd, a[0], 0, false),
            libc::SYS_linkat => source(stream, a[0], a[1], a[4], false),
            #[cfg(target_arch = "x86_64")]
            libc::SYS_symlink => {
                stream.symlink_seen = true;
                stream.names_changed();
            }
            libc::SYS_symlinkat => {
                stream.symlink_seen = true;
                stream.names_changed();
            }
            _ => {}
        }
    }

    /// The kernel prefers the answer of such a filter to that of the tracer, so
    /// the calls it covers are not seen. Without a filter program the call only
    /// asks whether the flag exists, as `libseccomp` does.
    fn installs_listener(args: &SyscallArgs) -> bool {
        args.nr == libc::SYS_seccomp as u64
            && args.a[0] as u32 == libc::SECCOMP_SET_MODE_FILTER
            && args.a[1] as u32 & libc::SECCOMP_FILTER_FLAG_NEW_LISTENER as u32 != 0
            && args.a[2] != 0
    }

    /// A ring opens files without a system call per file. Node.js creates one
    /// for `epoll_ctl` only, so what a ring submits decides, not its existence.
    fn observe_io_uring(tid: libc::pid_t, args: &SyscallArgs, stream: &mut TraceStream) {
        let opaque = if args.nr == u64::from(NR_IO_URING_SETUP) {
            let mut flags = [0u8; 4];
            !matches!(
                read_tracee_bytes(tid, args.a[1] + 8, &mut flags, true),
                Ok(true)
            ) || u32::from_ne_bytes(flags) & (IORING_SETUP_SQPOLL | IORING_SETUP_NO_MMAP) != 0
        } else {
            args.nr == u64::from(NR_IO_URING_ENTER)
                && args.a[1] != 0
                && !stream.seen.contains(&(TAG_OPAQUE, b"io_uring".to_vec()))
                && submits_path_ops(tid)
        };
        if opaque {
            stream.emit(RawTraceKind::Opaque, b"io_uring".to_vec());
        }
    }

    /// True unless every mapped submission entry is known not to name a path.
    fn submits_path_ops(tid: libc::pid_t) -> bool {
        let Ok(maps) = std::fs::read_to_string(format!("/proc/{tid}/maps")) else {
            return true;
        };
        let mut found = false;
        for line in maps.lines().filter(|line| line.contains("[io_uring]")) {
            let mut fields = line.split_ascii_whitespace();
            let range = fields.next().and_then(|range| range.split_once('-'));
            let hex = |text: &str| u64::from_str_radix(text, 16).ok();
            let (Some((Some(from), Some(to))), Some(offset)) = (
                range.map(|(from, to)| (hex(from), hex(to))),
                fields.nth(1).and_then(hex),
            ) else {
                return true;
            };
            if offset < IORING_OFF_SQES {
                continue;
            }
            found = true;
            let mut entries = vec![0u8; (to - from) as usize];
            if !matches!(read_tracee_bytes(tid, from, &mut entries, true), Ok(true))
                || entries
                    .chunks(64)
                    .any(|entry| IORING_PATH_OPS.contains(&entry[0]))
            {
                return true;
            }
        }
        !found
    }

    fn record_fd(tid: libc::pid_t, fd: libc::c_int, kind: RawTraceKind, stream: &mut TraceStream) {
        if fd < 0 {
            return;
        }
        match resolve_proc_fd(tid, fd) {
            Ok(Some(abs)) => stream.observe(tid, kind, abs),
            Ok(None) => {}
            Err(err) => stream.mark_unreadable(err),
        }
    }

    // `ceiling: multi-threaded seccomp-ptrace reads user-space path/sockaddr buffers at syscall entry, which is vulnerable to an intentional in-process pointer-overwrite race across threads; revisit: seccomp_unotify + process_vm_readv or Landlock strict RO`.
    fn observe_seccomp_stop(tid: libc::pid_t, stream: &mut TraceStream, sense_impurities: bool) {
        let Some(args) = read_syscall_args(tid) else {
            return;
        };
        observe_seccomp_stop_with_args(tid, &args, stream, sense_impurities);
    }

    fn observe_seccomp_stop_with_args(
        tid: libc::pid_t,
        args: &SyscallArgs,
        stream: &mut TraceStream,
        sense_impurities: bool,
    ) {
        #[cfg(target_arch = "x86_64")]
        if (args.nr & u64::from(X32_SYSCALL_BIT)) != 0 {
            stream.mark_untraced(0, "foreign_syscall_abi");
            return;
        }

        if let Some((_, name)) = OPAQUE_SYSCALLS
            .iter()
            .find(|(nr, _)| *nr == args.nr as libc::c_long)
        {
            stream.cwd_cache.clear();
            stream.emit(RawTraceKind::Opaque, name.as_bytes().to_vec());
            return;
        }
        if installs_listener(args) {
            stream.mark_untraced(0, "seccomp_listener");
            return;
        }
        observe_naming(tid, args, stream);
        observe_io_uring(tid, args, stream);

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
            libc::SYS_creat => {
                let flags = libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC;
                record_open(
                    tid,
                    libc::AT_FDCWD,
                    args.a[0],
                    Some(flags as u64),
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
                let flags = read_openat2_flags(tid, args.a[2], args.a[3], stream.no_peek);
                record_open(
                    tid,
                    args.a[0] as libc::c_int,
                    args.a[1],
                    flags,
                    sense_impurities,
                    stream,
                );
            }
            libc::SYS_stat | libc::SYS_lstat | libc::SYS_access | libc::SYS_readlink => {
                record_path(tid, libc::AT_FDCWD, args.a[0], false, stream);
            }
            libc::SYS_chdir => {
                record_path(tid, libc::AT_FDCWD, args.a[0], false, stream);
                stream.cwd_cache.clear();
            }
            libc::SYS_fchdir => {
                stream.cwd_cache.clear();
            }
            libc::SYS_execve => {
                stream.cwd_cache.remove(&tid);
                record_exec(tid, libc::AT_FDCWD, args.a[0], false, stream);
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
                stream.cwd_cache.remove(&tid);
                let empty = (args.a[4] as libc::c_int & libc::AT_EMPTY_PATH) != 0;
                record_exec(tid, args.a[0] as libc::c_int, args.a[1], empty, stream);
            }
            libc::SYS_getdents | libc::SYS_getdents64 => {
                record_fd(tid, args.a[0] as libc::c_int, RawTraceKind::Dir, stream);
            }
            libc::SYS_unlink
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
                observe_common_impurity_syscall(tid, args, stream);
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
                let flags = read_openat2_flags(tid, args.a[2], args.a[3], stream.no_peek);
                record_open(
                    tid,
                    args.a[0] as libc::c_int,
                    args.a[1],
                    flags,
                    sense_impurities,
                    stream,
                );
            }
            libc::SYS_chdir => {
                record_path(tid, libc::AT_FDCWD, args.a[0], false, stream);
                stream.cwd_cache.clear();
            }
            libc::SYS_fchdir => {
                stream.cwd_cache.clear();
            }
            libc::SYS_execve => {
                stream.cwd_cache.remove(&tid);
                record_exec(tid, libc::AT_FDCWD, args.a[0], false, stream);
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
                stream.cwd_cache.remove(&tid);
                let empty = (args.a[4] as libc::c_int & libc::AT_EMPTY_PATH) != 0;
                record_exec(tid, args.a[0] as libc::c_int, args.a[1], empty, stream);
            }
            libc::SYS_getdents64 => {
                record_fd(tid, args.a[0] as libc::c_int, RawTraceKind::Dir, stream);
            }
            _ if sense_impurities => {
                observe_common_impurity_syscall(tid, args, stream);
            }
            _ => {}
        }
    }

    fn read_openat2_flags(
        tid: libc::pid_t,
        how_addr: u64,
        size: u64,
        no_peek: bool,
    ) -> Option<u64> {
        if how_addr == 0 || size < 8 {
            return None;
        }
        let mut buf = [0u8; 8];
        if matches!(
            read_tracee_bytes(tid, how_addr, &mut buf, !no_peek),
            Ok(true)
        ) {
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
            for insns in [&base_insns, &imp_insns] {
                for nr in [
                    NR_IO_URING_SETUP,
                    NR_IO_URING_ENTER,
                    libc::SYS_seccomp as u32,
                ]
                .into_iter()
                .chain(NAMING_SYSCALLS.iter().map(|nr| *nr as u32))
                .chain(OPAQUE_SYSCALLS.iter().map(|(nr, _)| *nr as u32))
                .chain(EXISTENCE_SYSCALLS.iter().map(|(nr, _, _)| *nr as u32))
                {
                    assert_eq!(insns.iter().filter(|i| i.k == nr).count(), 1, "{nr}");
                }
            }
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
            let env = std::env::vars()
                .filter_map(|(name, value)| CString::new(format!("{name}={value}")).ok())
                .collect();
            supervise_trace(args, env);
        }

        #[test]
        fn deleted_suffix_stripped_cleanly() {
            assert_eq!(strip_deleted_suffix(b"/work/dir (deleted)"), b"/work/dir");
            assert_eq!(strip_deleted_suffix(b"/work/dir"), b"/work/dir");
            let named = xqua_test_support::scratch("named").join("x (deleted)");
            std::fs::create_dir_all(&named).expect("dir");
            let named = named.as_os_str().as_bytes();
            assert_eq!(strip_deleted_suffix(named), named);
        }

        #[test]
        fn only_opens_that_keep_content_take_it_in() {
            for flags in [
                libc::O_RDONLY,
                libc::O_RDWR | libc::O_CREAT,
                libc::O_WRONLY | libc::O_APPEND,
            ] {
                assert!(takes_content(flags as u64), "{flags:#x}");
            }
            for flags in [
                libc::O_WRONLY | libc::O_TRUNC,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                libc::O_PATH,
            ] {
                assert!(!takes_content(flags as u64), "{flags:#x}");
            }
        }

        #[test]
        fn live_seccomp_probe_in_libtest() {
            let probe = probe_read_patch();
            assert!(!probe.detail.is_empty());
        }

        /// The trace of `sh -c <script>` with impurity sensing.
        fn trace_sh(script: String) -> crate::readpatch::TraceOutcome {
            trace_sh_with_skip(script, None, true)
        }

        fn trace_sh_with_skip(
            script: String,
            skip_dir: Option<&Path>,
            sense_impurities: bool,
        ) -> crate::readpatch::TraceOutcome {
            trace_sh_opts(script, skip_dir, sense_impurities, false)
        }

        fn trace_sh_opts(
            script: String,
            skip_dir: Option<&Path>,
            sense_impurities: bool,
            prefer_notify: bool,
        ) -> crate::readpatch::TraceOutcome {
            use std::os::unix::{io::AsRawFd, process::CommandExt};

            let (death_r_fd, death_w_fd) = raw_pipe_cloexec().expect("death pipe");
            let (trace_r_fd, trace_w_fd) = raw_pipe_cloexec().expect("trace pipe");
            let death_r = unsafe { File::from_raw_fd(death_r_fd) };
            let death_w = unsafe { File::from_raw_fd(death_w_fd) };
            let trace_r = unsafe { File::from_raw_fd(trace_r_fd) };
            let trace_w = unsafe { File::from_raw_fd(trace_w_fd) };

            let trace_args = [
                death_r.as_raw_fd().to_string(),
                trace_w.as_raw_fd().to_string(),
                "-1".to_string(),
                "require".to_string(),
                "0".to_string(),
                if sense_impurities { "1" } else { "0" }.to_string(),
                skip_dir.map_or_else(String::new, |p| p.to_string_lossy().into_owned()),
                if prefer_notify { "1" } else { "0" }.to_string(),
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
            outcome
        }

        #[test]
        fn unreadable_socket_address_is_untraced() {
            if probe_read_patch().backend != ReadPatchBackend::SeccompTraceV1 {
                return;
            }
            for call in ["u.connect(name)", "u.sendmsg([b'x'],[],0,name)"] {
                let script = format!(
                    "python3 -I -c \"import ctypes, os, socket; \
                     r,u=[socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) for _ in 'ru']; \
                     name=b'\\0xqua-%d' % os.getpid(); r.bind(name); \
                     assert ctypes.CDLL(None).prctl(4,0,0,0,0) == 0; {call}; \
                     ctypes.CDLL(None).prctl(4,1,0,0,0)\""
                );
                let outcome = trace_sh(script);
                assert!(
                    matches!(&outcome, crate::readpatch::TraceOutcome::Untraced { reason, .. }
                        if reason.contains("read_refused")),
                    "{call}: {outcome:?}"
                );
            }
        }

        /// The fallback cannot tell a bad address from a refusal by its errno.
        #[test]
        fn peek_tells_a_refusal_from_a_bad_address() {
            if probe_read_patch().backend != ReadPatchBackend::SeccompTraceV1 {
                return;
            }
            const LEN: usize = 65536;
            let base = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    2 * LEN,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(base, libc::MAP_FAILED);
            let end = base as u64 + LEN as u64;
            for dumpable in [1, 0] {
                let pid = unsafe { libc::fork() };
                assert!(pid >= 0);
                if pid == 0 {
                    unsafe {
                        libc::munmap(base.byte_add(LEN), LEN);
                        libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0);
                        libc::prctl(libc::PR_SET_DUMPABLE, dumpable, 0, 0, 0);
                        libc::raise(libc::SIGSTOP);
                        libc::_exit(0);
                    }
                }
                let mut status = 0;
                assert_eq!(waitpid_eintr(pid, &mut status, 0), pid);
                assert!(libc::WIFSTOPPED(status), "{status:#x}");
                let peek = |addr| peek_tracee(pid, addr, &mut [0u8; 4]).ok();
                let seen = [peek(end - 4), peek(end), peek(1)];
                let refused = dumpable == 0;
                unsafe { libc::kill(pid, libc::SIGKILL) };
                assert_eq!(waitpid_eintr(pid, &mut status, 0), pid);
                assert_eq!(
                    seen,
                    if refused {
                        [None; 3]
                    } else {
                        [Some(4), Some(0), Some(0)]
                    }
                );
                assert_eq!(peek(end - 4), Some(0), "the thread is gone");
            }
            unsafe { libc::munmap(base, 2 * LEN) };
        }

        #[test]
        fn live_seccomp_impurity_sensing_roundtrip() {
            if probe_read_patch().backend != ReadPatchBackend::SeccompTraceV1 {
                return;
            }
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
            let outcome = trace_sh(script);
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

        #[test]
        fn trace_cwd_cache_invalidates_on_chdir_and_fchdir_and_reads_long_paths() {
            if probe_read_patch().backend != ReadPatchBackend::SeccompTraceV1 {
                return;
            }
            if !std::path::Path::new("/usr/bin/python3").exists() {
                return;
            }
            let dir = xqua_test_support::scratch("trace-cwd-cache");
            let sub_a = dir.join("sub_a");
            let sub_b = dir.join("sub_b");
            let deep = dir.join("d".repeat(140)).join("e".repeat(140));
            std::fs::create_dir_all(&sub_a).unwrap();
            std::fs::create_dir_all(&sub_b).unwrap();
            std::fs::create_dir_all(&deep).unwrap();
            std::fs::write(sub_a.join("a.txt"), b"a").unwrap();
            std::fs::write(sub_b.join("b.txt"), b"b").unwrap();
            let long_file = deep.join("long_target.txt");
            std::fs::write(&long_file, b"long").unwrap();

            let script = format!(
                "python3 -I -c 'import os; \
                 os.chdir({sub_a:?}); open(\"a.txt\").read(); \
                 fd = os.open({sub_b:?}, os.O_RDONLY); os.fchdir(fd); \
                 open(\"b.txt\").read(); os.close(fd); open({long_file:?}).read()'"
            );
            let outcome = trace_sh(script);
            let crate::readpatch::TraceOutcome::Captured { events, .. } = outcome else {
                panic!("expected Captured, got {outcome:?}");
            };
            let paths: Vec<String> = events
                .iter()
                .map(|ev| String::from_utf8_lossy(&ev.abs_path).into_owned())
                .collect();
            assert!(
                paths.iter().any(|p| p.ends_with("/sub_a/a.txt")),
                "missing sub_a/a.txt in {paths:?}"
            );
            assert!(
                paths.iter().any(|p| p.ends_with("/sub_b/b.txt")),
                "missing sub_b/b.txt after fchdir in {paths:?}"
            );
            assert!(
                paths
                    .iter()
                    .any(|p| p.ends_with("/long_target.txt") && p.len() > 280),
                "missing >256B long_target.txt in {paths:?}"
            );
        }

        #[test]
        fn normalized_inside_checks_prefix_and_parent_escapes() {
            let prefix = b"/tmp/work/incr";
            assert!(normalized_inside(b"/tmp/work/incr/a.o", prefix));
            assert!(normalized_inside(b"/tmp/work/incr/./sub/a.o", prefix));
            assert!(normalized_inside(b"/tmp/work/incr/sub/../a.o", prefix));
            assert!(!normalized_inside(b"/tmp/work/incr2/a.o", prefix));
            assert!(!normalized_inside(b"/tmp/work/incr/../out.o", prefix));
            assert!(!normalized_inside(b"/proc/self/fd/3", prefix));
        }

        #[test]
        fn ptrace_syscall_info_layout_matches_linux_uapi() {
            assert_eq!(std::mem::size_of::<PtraceSyscallInfo>(), 88);
        }

        #[test]
        fn trace_skip_dir_skips_incr_reads_until_symlink_appears() {
            if probe_read_patch().backend != ReadPatchBackend::SeccompTraceV1 {
                return;
            }
            if !std::path::Path::new("/usr/bin/python3").exists() {
                return;
            }
            let dir = xqua_test_support::scratch("trace-skip-dir");
            let incr = dir.join("incr");
            let outside = dir.join("outside");
            std::fs::create_dir_all(&incr).unwrap();
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::write(incr.join("local.o"), b"obj").unwrap();
            std::fs::write(outside.join("secret.txt"), b"sec").unwrap();

            let canon_incr = std::fs::canonicalize(&incr).unwrap();
            // 1. Without symlinks, reads inside `incr` are skipped.
            let script_no_sym = format!(
                "python3 -I -c 'open({:?}).read(); open({:?}).read()'",
                incr.join("local.o"),
                outside.join("secret.txt")
            );
            let out1 = trace_sh_with_skip(script_no_sym, Some(&canon_incr), false);
            let crate::readpatch::TraceOutcome::Captured { events: ev1, .. } = out1 else {
                panic!("expected Captured, got {out1:?}");
            };
            let paths1: Vec<String> = ev1
                .iter()
                .map(|ev| String::from_utf8_lossy(&ev.abs_path).into_owned())
                .collect();
            assert!(!paths1.iter().any(|p| p.ends_with("/incr/local.o")));
            assert!(paths1.iter().any(|p| p.ends_with("/outside/secret.txt")));

            // 2. Once `symlinkat` occurs, `skip_dir` disables and symlink target is recorded.
            let link = incr.join("link.txt");
            let script_sym = format!(
                "python3 -I -c 'import os; os.symlink({:?}, {:?}); open({:?}).read()'",
                outside.join("secret.txt"),
                link,
                link
            );
            let out2 = trace_sh_with_skip(script_sym, Some(&canon_incr), false);
            let crate::readpatch::TraceOutcome::Captured { events: ev2, .. } = out2 else {
                panic!("expected Captured, got {out2:?}");
            };
            let paths2: Vec<String> = ev2
                .iter()
                .map(|ev| String::from_utf8_lossy(&ev.abs_path).into_owned())
                .collect();
            assert!(
                paths2.iter().any(|p| p.ends_with("/outside/secret.txt")),
                "symlink target outside skip_dir must be captured: {paths2:?}"
            );
        }

        #[cfg(target_arch = "x86_64")]
        #[test]
        fn seccomp_notif_structs_layout() {
            assert_eq!(std::mem::size_of::<SeccompData>(), 64);
            assert_eq!(std::mem::size_of::<SeccompNotif>(), 80);
            assert_eq!(std::mem::size_of::<SeccompNotifResp>(), 24);
        }

        #[test]
        fn test_same_record_from_both_transports() {
            if !user_notif_available() || !std::path::Path::new("/usr/bin/python3").exists() {
                return;
            }
            let dir = xqua_test_support::scratch("notify-same-record");
            std::fs::create_dir_all(&dir).unwrap();
            let f1 = dir.join("one.txt");
            let f2 = dir.join("two.txt");
            std::fs::write(&f1, b"1").unwrap();
            std::fs::write(&f2, b"2").unwrap();
            std::thread::sleep(Duration::from_millis(25));
            let script = format!(
                "python3 -I -c 'import os; open({f1:?}).read(); os.stat({f2:?}); os.listdir({dir:?})'"
            );
            let ptrace_out = trace_sh_opts(script.clone(), None, false, false);
            let notify_out = trace_sh_opts(script, None, false, true);
            let (
                crate::readpatch::TraceOutcome::Captured { events: ev_p, .. },
                crate::readpatch::TraceOutcome::Captured { events: ev_n, .. },
            ) = (ptrace_out, notify_out)
            else {
                panic!("expected both ptrace and notify to capture");
            };
            let set_p: std::collections::BTreeSet<_> = ev_p
                .iter()
                .map(|e| (format!("{:?}", e.kind), e.abs_path.clone()))
                .collect();
            let set_n: std::collections::BTreeSet<_> = ev_n
                .iter()
                .map(|e| (format!("{:?}", e.kind), e.abs_path.clone()))
                .collect();
            assert_eq!(set_p, set_n);
        }

        #[test]
        fn test_path_calls_never_return_eintr() {
            if !user_notif_available() || !std::path::Path::new("/usr/bin/python3").exists() {
                return;
            }
            let dir = xqua_test_support::scratch("notify-eintr");
            std::fs::create_dir_all(&dir).unwrap();
            let target = dir.join("f.txt");
            std::fs::write(&target, b"ok").unwrap();
            let script = format!(
                "python3 -I -c 'import os, signal; \
                 signal.signal(signal.SIGALRM, lambda s, f: None); \
                 signal.siginterrupt(signal.SIGALRM, True); \
                 signal.setitimer(signal.ITIMER_REAL, 0.0002, 0.0002); \
                 [os.stat({target:?}) for _ in range(300)]; \
                 signal.setitimer(signal.ITIMER_REAL, 0, 0)'"
            );
            let out = trace_sh_opts(script, None, false, true);
            assert!(
                matches!(out, crate::readpatch::TraceOutcome::Captured { .. }),
                "expected clean capture under SIGALRM timer, got {out:?}"
            );
        }

        #[test]
        fn test_killed_thread_leaves_no_event() {
            if !user_notif_available() || !std::path::Path::new("/usr/bin/python3").exists() {
                return;
            }
            let dir = xqua_test_support::scratch("notify-killed-thread");
            std::fs::create_dir_all(&dir).unwrap();
            let target = dir.join("t.txt");
            std::fs::write(&target, b"t").unwrap();
            let script = format!(
                "python3 -I -c 'import os, threading; \
                 w = lambda: [os.stat({target:?}) for _ in range(50)]; \
                 ts = [threading.Thread(target=w) for _ in range(4)]; \
                 [t.start() for t in ts]; \
                 [t.join() for t in ts]'"
            );
            let out = trace_sh_opts(script, None, false, true);
            assert!(
                matches!(out, crate::readpatch::TraceOutcome::Captured { .. }),
                "expected clean capture with threaded stats, got {out:?}"
            );
        }

        #[test]
        fn test_descendants_die_before_the_listener() {
            if !user_notif_available() || !std::path::Path::new("/usr/bin/python3").exists() {
                return;
            }
            let dir = xqua_test_support::scratch("notify-descendants");
            std::fs::create_dir_all(&dir).unwrap();
            let marker = dir.join("enosys.txt");
            let py_script = dir.join("descendants.py");
            let py_lines = [
                "import os, time".to_string(),
                "if os.fork() == 0:".to_string(),
                "    while True:".to_string(),
                "        try:".to_string(),
                "            os.stat(\"/\")".to_string(),
                "        except OSError as e:".to_string(),
                "            if e.errno == 38:".to_string(),
                format!("                open({marker:?}, \"w\").write(\"ENOSYS\")"),
                "            break".to_string(),
                "else:".to_string(),
                "    time.sleep(0.02)".to_string(),
            ];
            std::fs::write(&py_script, py_lines.join("\n")).unwrap();
            let script = format!("python3 -I {py_script:?}");
            let out = trace_sh_opts(script, None, false, true);
            assert!(matches!(
                out,
                crate::readpatch::TraceOutcome::Captured { .. }
            ));
            assert!(
                !marker.exists(),
                "descendant observed ENOSYS after root exit"
            );
        }

        #[test]
        fn test_probe_falls_back() {
            // Probe must always succeed (either notify or ptrace) and never panic.
            let probe = probe_read_patch();
            assert!(!probe.detail.is_empty());
        }
    }
}

pub use imp::probe_read_patch;
#[cfg(unix)]
pub use imp::supervise_trace;
