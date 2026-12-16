//! `AF_VSOCK` / `AF_HYPERV` socket FFI.
//!
//! Safe wrappers live in [`crate::vsock`]. Every `unsafe` block documents the
//! pointer, lifetime, and handle-ownership invariant it relies on. Non-Linux
//! Unix builds keep the socket implementation in a `forbid(unsafe_code)` stub.
//! Descriptor redirect for daemons is separate: `dup2` has no safe wrapper.

#[cfg(any(target_os = "linux", windows))]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
mod imp {
    #![allow(unsafe_code)]

    use std::{
        io,
        mem::size_of,
        os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        time::{Duration, Instant},
    };

    use super::poll_millis;
    use crate::vsock::{VMADDR_PORT_ANY, VsockAddr, VsockEndpoint};

    const LISTEN_BACKLOG: libc::c_int = 128;

    const _: () = assert!(size_of::<libc::sockaddr_vm>() == 16);

    #[derive(Debug)]
    pub struct VsockListener {
        fd: OwnedFd,
        cid: u32,
        port: u32,
    }

    #[derive(Debug)]
    pub struct VsockStream {
        fd: OwnedFd,
        io_timeout: Option<Duration>,
    }

    impl VsockListener {
        pub fn bind(addr: &VsockAddr) -> io::Result<Self> {
            let (cid, port) = match *addr {
                VsockAddr::Linux { cid, port } => (cid, port),
                VsockAddr::HyperV { .. } => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Hyper-V vsock addresses are only supported on Windows",
                    ));
                }
            };
            let fd = new_socket()?;
            let kernel_port = if port == 0 || port == VMADDR_PORT_ANY {
                VMADDR_PORT_ANY
            } else {
                port
            };
            bind_fd(fd.as_raw_fd(), cid, kernel_port)?;
            // SAFETY: `fd` is an open bound `AF_VSOCK` socket we own. `listen`
            // marks it passive with a backlog of 128 and does not retain the fd.
            let rc = unsafe { libc::listen(fd.as_raw_fd(), LISTEN_BACKLOG) };
            if rc != 0 {
                return Err(unavailable(io::Error::last_os_error()));
            }
            let bound_port = local_port(fd.as_raw_fd())?;
            if bound_port == 0 || bound_port == VMADDR_PORT_ANY {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "AF_VSOCK bind did not assign a concrete port",
                ));
            }
            set_nonblocking(fd.as_raw_fd(), true)?;
            Ok(Self {
                fd,
                cid,
                port: bound_port,
            })
        }

        pub fn local_port(&self) -> u32 {
            self.port
        }

        pub fn local_endpoint(&self) -> VsockEndpoint {
            VsockEndpoint::Linux {
                cid: self.cid,
                port: self.port,
            }
        }

        pub fn accept_timeout(&mut self, timeout: Duration) -> io::Result<Option<VsockStream>> {
            let revents = poll_fd(self.fd.as_raw_fd(), libc::POLLIN, timeout)?;
            if revents == 0 {
                return Ok(None);
            }
            if revents & libc::POLLNVAL != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "vsock listener rejected by poll",
                ));
            }
            let mut addr = vm_addr(0, 0);
            let mut len = size_of::<libc::sockaddr_vm>() as libc::socklen_t;
            // SAFETY: `addr` is a writable `sockaddr_vm` (16 bytes) and `len` is that
            // size. `accept4` writes at most `len` bytes and, on success, returns a
            // new descriptor owned by the caller with `SOCK_CLOEXEC` set.
            let raw = unsafe {
                libc::accept4(
                    self.fd.as_raw_fd(),
                    (&mut addr as *mut libc::sockaddr_vm).cast(),
                    &mut len,
                    libc::SOCK_CLOEXEC,
                )
            };
            if raw < 0 {
                let err = io::Error::last_os_error();
                if accept_spurious(&err) {
                    return Ok(None);
                }
                return Err(unavailable(err));
            }
            // SAFETY: `accept4` just returned this descriptor. We take ownership
            // exactly once. `SOCK_CLOEXEC` keeps it out of a later `exec`.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            set_nonblocking(fd.as_raw_fd(), false)?;
            Ok(Some(VsockStream {
                fd,
                io_timeout: None,
            }))
        }
    }

    impl VsockStream {
        pub fn connect_timeout(addr: &VsockAddr, timeout: Duration) -> io::Result<Self> {
            let (cid, port) = match *addr {
                VsockAddr::Linux { cid, port } => (cid, port),
                VsockAddr::HyperV { .. } => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Hyper-V vsock addresses are only supported on Windows",
                    ));
                }
            };
            if port == 0 || port == VMADDR_PORT_ANY {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "vsock connect requires a concrete port",
                ));
            }
            let fd = new_socket()?;
            set_nonblocking(fd.as_raw_fd(), true)?;
            let sock_addr = vm_addr(cid, port);
            // SAFETY: `fd` is an open `AF_VSOCK` socket we own. `sock_addr` is a
            // 16-byte `sockaddr_vm` live for the call. `connect` reads exactly that
            // many bytes and does not retain the pointer.
            let rc = unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&sock_addr as *const libc::sockaddr_vm).cast(),
                    size_of::<libc::sockaddr_vm>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if !connect_in_progress(&err) {
                    return Err(unavailable(err));
                }
                let revents = poll_fd(fd.as_raw_fd(), libc::POLLOUT | libc::POLLERR, timeout)?;
                if revents == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "vsock connect timed out",
                    ));
                }
                let so_error = socket_error(fd.as_raw_fd())?;
                if so_error != 0 {
                    return Err(unavailable(io::Error::from_raw_os_error(so_error)));
                }
            }
            set_nonblocking(fd.as_raw_fd(), false)?;
            Ok(Self {
                fd,
                io_timeout: None,
            })
        }

        pub fn set_io_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
            let tv = timeout_timeval(timeout);
            for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
                // SAFETY: `fd` is an open socket we own. `tv` is a valid `timeval`.
                // `setsockopt` reads exactly `sizeof(timeval)` bytes and does not
                // retain the pointer. A zero `timeval` means no deadline.
                let rc = unsafe {
                    libc::setsockopt(
                        self.fd.as_raw_fd(),
                        libc::SOL_SOCKET,
                        opt,
                        (&tv as *const libc::timeval).cast(),
                        size_of::<libc::timeval>() as libc::socklen_t,
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            self.io_timeout = timeout;
            Ok(())
        }

        pub fn try_clone(&self) -> io::Result<Self> {
            let mut cloned = Self {
                fd: self.fd.try_clone()?,
                io_timeout: None,
            };
            cloned.set_io_timeout(self.io_timeout)?;
            Ok(cloned)
        }

        pub fn peer_closed(&self) -> io::Result<bool> {
            let revents = poll_fd(
                self.fd.as_raw_fd(),
                libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                Duration::ZERO,
            )?;
            if revents == 0 {
                return Ok(false);
            }
            if revents & libc::POLLNVAL != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "vsock descriptor rejected by poll",
                ));
            }
            let mut byte = [0u8; 1];
            loop {
                // SAFETY: `fd` is an open socket we own. `byte` is one writable byte.
                // `MSG_PEEK` does not consume data. `MSG_DONTWAIT` returns `EAGAIN`
                // instead of blocking when the poll edge was stale.
                let rc = unsafe {
                    libc::recv(
                        self.fd.as_raw_fd(),
                        byte.as_mut_ptr().cast(),
                        1,
                        libc::MSG_PEEK | libc::MSG_DONTWAIT,
                    )
                };
                if rc == 0 {
                    return Ok(true);
                }
                if rc > 0 {
                    return Ok(false);
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(false);
                }
                if peer_gone(&err) {
                    return Ok(true);
                }
                return Err(err);
            }
        }

        pub fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            loop {
                // SAFETY: `fd` is an open socket we own. `buf` is writable for
                // `buf.len()` bytes. `read` writes at most that many and does not
                // retain the pointer.
                let rc =
                    unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if rc >= 0 {
                    return Ok(rc as usize);
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(self.map_timed(err));
            }
        }

        pub fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            loop {
                // SAFETY: `fd` is an open socket we own. `buf` is readable for
                // `buf.len()` bytes. `MSG_NOSIGNAL` stops a closed peer from
                // raising `SIGPIPE`. `send` does not retain the pointer.
                let rc = unsafe {
                    libc::send(
                        self.fd.as_raw_fd(),
                        buf.as_ptr().cast(),
                        buf.len(),
                        libc::MSG_NOSIGNAL,
                    )
                };
                if rc >= 0 {
                    return Ok(rc as usize);
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(self.map_timed(err));
            }
        }

        pub fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn map_timed(&self, err: io::Error) -> io::Error {
            if self.io_timeout.is_some() && err.kind() == io::ErrorKind::WouldBlock {
                io::Error::new(io::ErrorKind::TimedOut, "vsock io timed out")
            } else {
                err
            }
        }
    }

    fn new_socket() -> io::Result<OwnedFd> {
        // SAFETY: `socket` creates a new `AF_VSOCK` stream. `SOCK_CLOEXEC` is set
        // at creation so the descriptor is never inherited across `exec`. On
        // success the returned fd is owned by the caller. Protocol `0` selects
        // the default vsock transport.
        let raw =
            unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(unavailable(io::Error::last_os_error()));
        }
        // SAFETY: `raw` is the descriptor just returned by `socket`. Ownership
        // moves into `OwnedFd`, which closes it on drop.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    fn vm_addr(cid: u32, port: u32) -> libc::sockaddr_vm {
        libc::sockaddr_vm {
            svm_family: libc::AF_VSOCK as libc::sa_family_t,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
            svm_zero: [0; 4],
        }
    }

    fn bind_fd(fd: RawFd, cid: u32, port: u32) -> io::Result<()> {
        let addr = vm_addr(cid, port);
        // SAFETY: `fd` is an open `AF_VSOCK` socket we own. `addr` is a 16-byte
        // `sockaddr_vm` (`family`, reserved 0, port, cid, 4 zero bytes) live for
        // the call. `bind` reads exactly that many bytes.
        let rc = unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_vm).cast(),
                size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            Err(unavailable(io::Error::last_os_error()))
        } else {
            Ok(())
        }
    }

    fn local_port(fd: RawFd) -> io::Result<u32> {
        let mut addr = vm_addr(0, 0);
        let mut len = size_of::<libc::sockaddr_vm>() as libc::socklen_t;
        // SAFETY: `addr` is a writable 16-byte `sockaddr_vm` and `len` starts at
        // that size. `getsockname` writes at most `len` bytes and updates `len`
        // to the stored length. We read `svm_port` only after success and only
        // when the kernel reported the full address.
        let rc = unsafe {
            libc::getsockname(fd, (&mut addr as *mut libc::sockaddr_vm).cast(), &mut len)
        };
        if rc != 0 {
            return Err(unavailable(io::Error::last_os_error()));
        }
        if (len as usize) < size_of::<libc::sockaddr_vm>() || addr.svm_family != libc::AF_VSOCK as _
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "getsockname returned a truncated sockaddr_vm",
            ));
        }
        Ok(addr.svm_port)
    }

    fn set_nonblocking(fd: RawFd, on: bool) -> io::Result<()> {
        loop {
            // SAFETY: `fd` is an open socket we own. `F_GETFL` reads its status
            // flags and does not change the descriptor.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let next = if on {
                flags | libc::O_NONBLOCK
            } else {
                flags & !libc::O_NONBLOCK
            };
            if next == flags {
                return Ok(());
            }
            // SAFETY: `fd` is an open socket we own. `next` is the previous
            // status flags with only `O_NONBLOCK` changed. `F_SETFL` does not
            // affect `FD_CLOEXEC`.
            let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, next) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn socket_error(fd: RawFd) -> io::Result<i32> {
        let mut code: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is an open socket we own. `code` and `len` are writable
        // outputs. `getsockopt(SO_ERROR)` writes one `c_int` and clears the
        // pending socket error.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut code as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(code)
        }
    }

    fn poll_fd(fd: RawFd, events: libc::c_short, timeout: Duration) -> io::Result<libc::c_short> {
        let started = Instant::now();
        loop {
            let ms = poll_millis(timeout, started);
            if !timeout.is_zero() && ms == 0 {
                return Ok(0);
            }
            let mut pfd = libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            // SAFETY: `pfd.fd` is an open descriptor we own. `poll` reads that
            // one entry (`nfds == 1`) and writes `revents`. It does not close
            // the descriptor or retain the pointer.
            let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Ok(0);
            }
            return Ok(pfd.revents);
        }
    }

    fn timeout_timeval(timeout: Option<Duration>) -> libc::timeval {
        let Some(timeout) = timeout else {
            return libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            };
        };
        let micros = timeout.as_micros().max(1);
        let secs = micros / 1_000_000;
        let usec = micros % 1_000_000;
        let secs = i64::try_from(secs).unwrap_or(i64::MAX);
        libc::timeval {
            tv_sec: secs as libc::time_t,
            tv_usec: usec as libc::suseconds_t,
        }
    }

    fn connect_in_progress(err: &io::Error) -> bool {
        // `EAGAIN` and `EWOULDBLOCK` are the same value on Linux, so compare
        // instead of matching both arms.
        let Some(code) = err.raw_os_error() else {
            return false;
        };
        code == libc::EINPROGRESS
            || code == libc::EALREADY
            || code == libc::EINTR
            || code == libc::EAGAIN
            || code == libc::EWOULDBLOCK
    }

    fn accept_spurious(err: &io::Error) -> bool {
        matches!(
            err.kind(),
            io::ErrorKind::WouldBlock
                | io::ErrorKind::Interrupted
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
        )
    }

    fn peer_gone(err: &io::Error) -> bool {
        matches!(
            err.kind(),
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::NotConnected
                | io::ErrorKind::ConnectionAborted
        )
    }

    fn unavailable(err: io::Error) -> io::Error {
        let missing = matches!(
            err.raw_os_error(),
            Some(
                libc::EAFNOSUPPORT
                    | libc::EPROTONOSUPPORT
                    | libc::EPFNOSUPPORT
                    | libc::ENODEV
                    | libc::ENOSYS
                    | libc::EOPNOTSUPP
                    | libc::EPERM
                    | libc::EACCES
            )
        );
        if missing {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("vsock unavailable: {err}"),
            )
        } else {
            err
        }
    }
}

#[cfg(windows)]
mod imp {
    #![allow(unsafe_code)]

    use std::{
        io,
        mem::size_of,
        sync::OnceLock,
        time::{Duration, Instant},
    };

    use windows_sys::{
        Win32::{
            Foundation::{
                CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT,
                INVALID_HANDLE_VALUE, SetHandleInformation,
            },
            Networking::WinSock::{
                AF_HYPERV, FIONBIO, INVALID_SOCKET, MSG_PEEK, POLLERR, POLLHUP, POLLIN, POLLNVAL,
                POLLOUT, SO_ERROR, SOCK_STREAM, SOCKET, SOCKET_ERROR, SOL_SOCKET,
                WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED, WSADATA, WSADuplicateSocketW,
                WSAEACCES, WSAEADDRINUSE, WSAEAFNOSUPPORT, WSAEALREADY, WSAEINPROGRESS, WSAEINTR,
                WSAEPFNOSUPPORT, WSAEPROTONOSUPPORT, WSAESOCKTNOSUPPORT, WSAEWOULDBLOCK,
                WSAGetLastError, WSAPOLLFD, WSAPROTOCOL_INFOW, WSAPoll, WSASocketW, WSAStartup,
                accept, bind, closesocket, connect, getsockopt, ioctlsocket, listen, recv, send,
            },
            Storage::FileSystem::{
                CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
                OPEN_EXISTING,
            },
            System::{
                Console::{STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle},
                Hypervisor::{
                    HV_GUID_CHILDREN, HV_GUID_PARENT, HV_GUID_VSOCK_TEMPLATE, HV_PROTOCOL_RAW,
                    SOCKADDR_HV,
                },
                Threading::GetCurrentProcessId,
            },
        },
        core::GUID,
    };

    use super::poll_millis;
    use crate::vsock::{HvVmId, VsockAddr, VsockEndpoint};

    const LISTEN_BACKLOG: i32 = 128;
    const EPHEMERAL_LO: u32 = 49_152;
    const EPHEMERAL_SPAN: u32 = 65_535 - 49_152 + 1;
    const NUL_NAME: &[u16] = &[
        b'\\' as u16,
        b'\\' as u16,
        b'.' as u16,
        b'\\' as u16,
        b'N' as u16,
        b'U' as u16,
        b'L' as u16,
        0,
    ];

    const _: () = assert!(size_of::<SOCKADDR_HV>() == 36);

    struct WinSocket(SOCKET);

    impl Drop for WinSocket {
        fn drop(&mut self) {
            if self.0 != INVALID_SOCKET {
                // SAFETY: `self.0` is an open Winsock socket this value owns.
                // `closesocket` releases that one handle. `INVALID_SOCKET` is
                // never passed. The field is cleared so a second observation
                // of this value cannot close it again.
                unsafe { closesocket(self.0) };
                self.0 = INVALID_SOCKET;
            }
        }
    }

    impl std::fmt::Debug for WinSocket {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_tuple("WinSocket").field(&self.0).finish()
        }
    }

    #[derive(Debug)]
    pub struct VsockListener {
        sock: WinSocket,
        vm_id: Option<HvVmId>,
        port: u32,
    }

    #[derive(Debug)]
    pub struct VsockStream {
        sock: WinSocket,
        io_timeout: Option<Duration>,
    }

    impl VsockListener {
        pub fn bind(addr: &VsockAddr) -> io::Result<Self> {
            let (vm_id, port) = match *addr {
                VsockAddr::HyperV { vm_id, port } => (vm_id, port),
                VsockAddr::Linux { .. } => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "AF_VSOCK addresses are only supported on Linux",
                    ));
                }
            };
            let sock = new_socket()?;
            let vm = vm_guid(vm_id, true);
            let bound = bind_listener(sock.0, vm, port)?;
            // SAFETY: `sock` is an open bound `AF_HYPERV` socket we own. `listen`
            // marks it passive with a backlog of 128 and does not retain the handle.
            let rc = unsafe { listen(sock.0, LISTEN_BACKLOG) };
            if rc == SOCKET_ERROR {
                return Err(unavailable(wsa_err()));
            }
            set_nonblocking(sock.0, true)?;
            Ok(Self {
                sock,
                vm_id,
                port: bound,
            })
        }

        pub fn local_port(&self) -> u32 {
            self.port
        }

        pub fn local_endpoint(&self) -> VsockEndpoint {
            VsockEndpoint::HyperV {
                vm_id: self.vm_id,
                port: self.port,
            }
        }

        pub fn accept_timeout(&mut self, timeout: Duration) -> io::Result<Option<VsockStream>> {
            let revents = poll_sock(self.sock.0, POLLIN, timeout)?;
            if revents == 0 {
                return Ok(None);
            }
            if revents & POLLNVAL != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "vsock listener rejected by poll",
                ));
            }
            let mut addr = SOCKADDR_HV::default();
            let mut len = i32::try_from(size_of::<SOCKADDR_HV>()).unwrap_or(36);
            // SAFETY: `self.sock` is an open listening socket we own. `addr` is a
            // writable 36-byte `SOCKADDR_HV` and `len` is that size. `accept`
            // writes at most `len` bytes and, on success, returns a new socket
            // owned by the caller.
            let raw = unsafe {
                accept(
                    self.sock.0,
                    (&mut addr as *mut SOCKADDR_HV).cast(),
                    &mut len,
                )
            };
            if raw == INVALID_SOCKET {
                let err = wsa_err();
                if accept_spurious(&err) {
                    return Ok(None);
                }
                return Err(unavailable(err));
            }
            let sock = WinSocket(raw);
            clear_inherit(sock.0)?;
            set_nonblocking(sock.0, false)?;
            Ok(Some(VsockStream {
                sock,
                io_timeout: None,
            }))
        }
    }

    impl VsockStream {
        pub fn connect_timeout(addr: &VsockAddr, timeout: Duration) -> io::Result<Self> {
            let (vm_id, port) = match *addr {
                VsockAddr::HyperV { vm_id, port } => (vm_id, port),
                VsockAddr::Linux { .. } => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "AF_VSOCK addresses are only supported on Linux",
                    ));
                }
            };
            if port == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Hyper-V vsock connect refuses port 0",
                ));
            }
            let sock = new_socket()?;
            set_nonblocking(sock.0, true)?;
            let hv = hv_addr(vm_guid(vm_id, false), port);
            // SAFETY: `sock` is an open `AF_HYPERV` socket we own. `hv` is a
            // 36-byte `SOCKADDR_HV` with a non-zero service port. `connect`
            // reads exactly that many bytes and does not retain the pointer.
            let rc = unsafe {
                connect(
                    sock.0,
                    (&hv as *const SOCKADDR_HV).cast(),
                    i32::try_from(size_of::<SOCKADDR_HV>()).unwrap_or(36),
                )
            };
            if rc == SOCKET_ERROR {
                let err = wsa_err();
                if !connect_in_progress(&err) {
                    return Err(unavailable(err));
                }
                // WSAPoll rejects output-only POLLERR/POLLHUP/POLLNVAL in `events` with WSAEINVAL.
                let revents = poll_sock(sock.0, POLLOUT, timeout)?;
                if revents == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "vsock connect timed out",
                    ));
                }
                let so_error = socket_error(sock.0)?;
                if so_error != 0 {
                    return Err(unavailable(io::Error::from_raw_os_error(so_error)));
                }
            }
            set_nonblocking(sock.0, false)?;
            Ok(Self {
                sock,
                io_timeout: None,
            })
        }

        pub fn set_io_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
            // Hyper-V sockets (`hvsocket.sys`) abort the connection (`WSAECONNABORTED`)
            // when `SO_RCVTIMEO`/`SO_SNDTIMEO` fires; enforce I/O deadlines via `WSAPoll`
            // in `read` and `write` instead so the stream stays reusable after a timeout.
            self.io_timeout = timeout;
            Ok(())
        }

        pub fn try_clone(&self) -> io::Result<Self> {
            ensure_wsa()?;
            let mut info = WSAPROTOCOL_INFOW::default();
            // SAFETY: `sock` is an open socket we own. `info` is a writable
            // `WSAPROTOCOL_INFOW` (plain data, zeroed by `Default`). The call
            // fills it for this process id and does not close the original.
            let rc = unsafe { WSADuplicateSocketW(self.sock.0, GetCurrentProcessId(), &mut info) };
            if rc != 0 {
                return Err(wsa_err());
            }
            // SAFETY: `info` was filled by `WSADuplicateSocketW` for this process.
            // `WSASocketW` creates a new socket for the same connection. The flags
            // request overlapped IO and a non-inheritable handle. On success the
            // returned `SOCKET` is owned by the caller.
            let raw = unsafe {
                WSASocketW(
                    info.iAddressFamily,
                    info.iSocketType,
                    info.iProtocol,
                    &info,
                    0,
                    WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
                )
            };
            if raw == INVALID_SOCKET {
                return Err(wsa_err());
            }
            let sock = WinSocket(raw);
            clear_inherit(sock.0)?;
            let mut cloned = Self {
                sock,
                io_timeout: None,
            };
            cloned.set_io_timeout(self.io_timeout)?;
            Ok(cloned)
        }

        pub fn peer_closed(&self) -> io::Result<bool> {
            // WSAPoll reports POLLHUP/POLLERR/POLLNVAL in `revents` automatically and rejects them in `events`.
            let revents = poll_sock(self.sock.0, POLLIN, Duration::ZERO)?;
            if revents == 0 {
                return Ok(false);
            }
            if revents & POLLNVAL != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "vsock descriptor rejected by poll",
                ));
            }
            let mut byte = [0u8; 1];
            loop {
                // SAFETY: `sock` is an open socket we own. `byte` is one writable
                // byte. `MSG_PEEK` does not consume data. `poll` already reported
                // readability, so this does not wait for a new packet.
                let rc = unsafe { recv(self.sock.0, byte.as_mut_ptr(), 1, MSG_PEEK) };
                if rc == 0 {
                    return Ok(true);
                }
                if rc > 0 {
                    return Ok(false);
                }
                let err = wsa_err();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(false);
                }
                if peer_gone(&err) {
                    return Ok(true);
                }
                return Err(err);
            }
        }

        pub fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = io_len(buf.len());
            loop {
                if let Some(timeout) = self.io_timeout {
                    let revents = poll_sock(self.sock.0, POLLIN, timeout)?;
                    if revents == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "vsock read timed out",
                        ));
                    }
                }
                // SAFETY: `sock` is an open socket we own. `buf` is writable for
                // at least `len` bytes (`len` is capped at `i32::MAX`). `recv`
                // writes at most `len` bytes and does not retain the pointer.
                let rc = unsafe { recv(self.sock.0, buf.as_mut_ptr(), len, 0) };
                if rc >= 0 {
                    return Ok(rc as usize);
                }
                let err = wsa_err();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(self.map_timed(err));
            }
        }

        pub fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = io_len(buf.len());
            loop {
                if let Some(timeout) = self.io_timeout {
                    let revents = poll_sock(self.sock.0, POLLOUT, timeout)?;
                    if revents == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "vsock write timed out",
                        ));
                    }
                }
                // SAFETY: `sock` is an open socket we own. `buf` is readable for
                // at least `len` bytes. `send` reads at most `len` bytes and does
                // not retain the pointer.
                let rc = unsafe { send(self.sock.0, buf.as_ptr(), len, 0) };
                if rc >= 0 {
                    return Ok(rc as usize);
                }
                let err = wsa_err();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(self.map_timed(err));
            }
        }

        pub fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn map_timed(&self, err: io::Error) -> io::Error {
            if self.io_timeout.is_some() && err.kind() == io::ErrorKind::WouldBlock {
                io::Error::new(io::ErrorKind::TimedOut, "vsock io timed out")
            } else {
                err
            }
        }
    }

    pub fn close_standard_io_for_daemon() -> io::Result<()> {
        // `SetStdHandle` replaces the process standard handles with `NUL`.
        // Rust may already have cached the previous stdout handle after the
        // readiness write, so this updates later `GetStdHandle` callers and
        // child spawns rather than that cached Rust handle.
        let mut opened: [HANDLE; 3] = [std::ptr::null_mut(); 3];
        let mut count = 0usize;
        for slot in &mut opened {
            match open_nul() {
                Ok(handle) => {
                    *slot = handle;
                    count += 1;
                }
                Err(err) => {
                    close_handles(&opened[..count]);
                    return Err(err);
                }
            }
        }
        let ids = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE];
        for (index, id) in ids.into_iter().enumerate() {
            // SAFETY: `opened[index]` is an open `NUL` file we own and have not
            // installed yet. `SetStdHandle` publishes it as this process's
            // standard handle. On success the process owns that handle for the
            // rest of the process lifetime, so it is not closed here.
            let ok = unsafe { SetStdHandle(id, opened[index]) };
            if ok == 0 {
                let err = io::Error::last_os_error();
                close_handles(&opened[index..]);
                return Err(err);
            }
        }
        Ok(())
    }

    fn close_handles(handles: &[HANDLE]) {
        for handle in handles {
            if !handle.is_null() && *handle != INVALID_HANDLE_VALUE {
                // SAFETY: each handle is a `NUL` file this function still owns
                // because it was not installed with `SetStdHandle`.
                unsafe { CloseHandle(*handle) };
            }
        }
    }

    fn open_nul() -> io::Result<HANDLE> {
        // SAFETY: `NUL_NAME` is a NUL-terminated wide path to the `NUL` device.
        // `CreateFileW` returns a new owned handle, or `INVALID_HANDLE_VALUE`.
        // Share flags let the three standard handles open `NUL` together.
        let handle = unsafe {
            CreateFileW(
                NUL_NAME.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(handle)
        }
    }

    fn new_socket() -> io::Result<WinSocket> {
        ensure_wsa()?;
        // SAFETY: `WSAStartup` has completed on this process. `WSASocketW`
        // creates an `AF_HYPERV` stream with `HV_PROTOCOL_RAW` (1). The protocol
        // info pointer is null because this is not a duplicate. The flags request
        // overlapped IO and a non-inheritable handle. On success the `SOCKET` is
        // owned by the caller.
        let raw = unsafe {
            WSASocketW(
                i32::from(AF_HYPERV),
                SOCK_STREAM,
                i32::try_from(HV_PROTOCOL_RAW).unwrap_or(1),
                std::ptr::null(),
                0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if raw == INVALID_SOCKET {
            return Err(unavailable(wsa_err()));
        }
        let sock = WinSocket(raw);
        clear_inherit(sock.0)?;
        Ok(sock)
    }

    fn ensure_wsa() -> io::Result<()> {
        static STARTED: OnceLock<Result<(), i32>> = OnceLock::new();
        let code = STARTED.get_or_init(|| {
            let mut data = WSADATA::default();
            // SAFETY: `data` is a writable `WSADATA` (plain C data, vendor pointer
            // null from `Default`). `WSAStartup` initializes Winsock 2.2 for this
            // process and writes the structure. `OnceLock` runs this once.
            let rc = unsafe { WSAStartup(0x0202, &mut data) };
            if rc == 0 { Ok(()) } else { Err(rc) }
        });
        match code {
            Ok(()) => Ok(()),
            Err(code) => Err(io::Error::from_raw_os_error(*code)),
        }
    }

    fn clear_inherit(sock: SOCKET) -> io::Result<()> {
        // SAFETY: `sock` is an open Winsock socket in this process. The cast
        // preserves the kernel handle value (`SOCKET` is pointer-sized).
        // `SetHandleInformation` clears only `HANDLE_FLAG_INHERIT` on that object.
        let ok = unsafe { SetHandleInformation(sock as HANDLE, HANDLE_FLAG_INHERIT, 0) };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn vm_guid(id: Option<HvVmId>, listen: bool) -> GUID {
        match id {
            Some(id) => {
                let (data1, data2, data3, data4) = id.parts();
                GUID {
                    data1,
                    data2,
                    data3,
                    data4,
                }
            }
            None if listen => HV_GUID_CHILDREN,
            None => HV_GUID_PARENT,
        }
    }

    fn vsock_service_guid(port: u32) -> GUID {
        debug_assert!(port != 0);
        let mut guid = HV_GUID_VSOCK_TEMPLATE;
        guid.data1 = port;
        guid
    }

    fn hv_addr(vm: GUID, port: u32) -> SOCKADDR_HV {
        SOCKADDR_HV {
            Family: AF_HYPERV,
            Reserved: 0,
            VmId: vm,
            ServiceId: vsock_service_guid(port),
        }
    }

    fn bind_port(sock: SOCKET, vm: GUID, port: u32) -> io::Result<()> {
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hyper-V vsock bind refuses port 0",
            ));
        }
        let addr = hv_addr(vm, port);
        // SAFETY: `sock` is an open `AF_HYPERV` socket we own. `addr` is a
        // 36-byte `SOCKADDR_HV` (`Family`, `Reserved` 0, `VmId`, `ServiceId`).
        // `ServiceId.data1` is the non-zero vsock port. `bind` reads exactly
        // `namelen` bytes and does not retain the pointer.
        let rc = unsafe {
            bind(
                sock,
                (&addr as *const SOCKADDR_HV).cast(),
                i32::try_from(size_of::<SOCKADDR_HV>()).unwrap_or(36),
            )
        };
        if rc == SOCKET_ERROR {
            Err(unavailable(wsa_err()))
        } else {
            Ok(())
        }
    }

    fn bind_listener(sock: SOCKET, vm: GUID, port: u32) -> io::Result<u32> {
        if port != 0 {
            bind_port(sock, vm, port)?;
            return Ok(port);
        }
        let ports = ephemeral_ports()?;
        let mut last = io::Error::new(
            io::ErrorKind::AddrInUse,
            "Hyper-V vsock ephemeral ports were busy",
        );
        for candidate in ports {
            debug_assert!((EPHEMERAL_LO..=65_535).contains(&candidate));
            match bind_port(sock, vm, candidate) {
                Ok(()) => return Ok(candidate),
                Err(err) if is_addr_in_use(&err) => last = err,
                Err(err) => return Err(err),
            }
        }
        Err(last)
    }

    fn ephemeral_ports() -> io::Result<[u32; 32]> {
        let seed = crate::random_16()?;
        let mut lo = [0u8; 8];
        let mut hi = [0u8; 8];
        lo.copy_from_slice(&seed[..8]);
        hi.copy_from_slice(&seed[8..]);
        let mut state = u64::from_le_bytes(lo) ^ u64::from_le_bytes(hi).rotate_left(17);
        if state == 0 {
            state = 0x9E37_79B9_7F4A_7C15;
        }
        let mut ports = [0u32; 32];
        for port in &mut ports {
            // Numerical Recipes LCG, seeded by one `random_16` draw.
            state = state
                .wrapping_mul(0x5851_F42D_4C95_7F2D)
                .wrapping_add(0x1405_7B7E_F767_814F);
            let pick = (state >> 33) % u64::from(EPHEMERAL_SPAN);
            *port = EPHEMERAL_LO + u32::try_from(pick).unwrap_or(0);
        }
        Ok(ports)
    }

    fn set_nonblocking(sock: SOCKET, on: bool) -> io::Result<()> {
        let mut flag: u32 = u32::from(on);
        // SAFETY: `sock` is an open socket we own. `flag` is 0 or 1. `FIONBIO`
        // reads that value and does not retain the pointer.
        let rc = unsafe { ioctlsocket(sock, FIONBIO, &mut flag) };
        if rc == SOCKET_ERROR {
            Err(wsa_err())
        } else {
            Ok(())
        }
    }

    fn socket_error(sock: SOCKET) -> io::Result<i32> {
        let mut code: i32 = 0;
        let mut len = i32::try_from(size_of::<i32>()).unwrap_or(4);
        // SAFETY: `sock` is an open socket we own. `code` and `len` are writable.
        // `getsockopt(SO_ERROR)` writes one `i32` and clears the pending error.
        let rc = unsafe {
            getsockopt(
                sock,
                SOL_SOCKET,
                SO_ERROR,
                (&mut code as *mut i32).cast(),
                &mut len,
            )
        };
        if rc == SOCKET_ERROR {
            Err(wsa_err())
        } else {
            Ok(code)
        }
    }

    fn poll_sock(sock: SOCKET, events: i16, timeout: Duration) -> io::Result<i16> {
        let started = Instant::now();
        loop {
            let ms = poll_millis(timeout, started);
            if !timeout.is_zero() && started.elapsed() >= timeout && ms == 0 {
                return Ok(0);
            }
            let mut pfd = WSAPOLLFD {
                fd: sock,
                events,
                revents: 0,
            };
            // SAFETY: `pfd.fd` is an open socket we own. `WSAPoll` reads that one
            // entry and writes `revents`. It does not close the socket or retain
            // the pointer.
            let rc = unsafe { WSAPoll(&mut pfd, 1, ms) };
            if rc == SOCKET_ERROR {
                let err = wsa_err();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Ok(0);
            }
            return Ok(pfd.revents);
        }
    }

    fn io_len(len: usize) -> i32 {
        i32::try_from(len).unwrap_or(i32::MAX)
    }

    fn wsa_err() -> io::Error {
        // SAFETY: `WSAGetLastError` reads this thread's Winsock error and has
        // no pointer arguments. It does not clear the error.
        io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
    }

    fn connect_in_progress(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(WSAEWOULDBLOCK | WSAEINPROGRESS | WSAEALREADY | WSAEINTR)
        )
    }

    fn is_addr_in_use(err: &io::Error) -> bool {
        err.kind() == io::ErrorKind::AddrInUse || err.raw_os_error() == Some(WSAEADDRINUSE)
    }

    fn accept_spurious(err: &io::Error) -> bool {
        matches!(
            err.kind(),
            io::ErrorKind::WouldBlock
                | io::ErrorKind::Interrupted
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
        )
    }

    fn peer_gone(err: &io::Error) -> bool {
        matches!(
            err.kind(),
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::NotConnected
                | io::ErrorKind::ConnectionAborted
        )
    }

    fn unavailable(err: io::Error) -> io::Error {
        let missing = matches!(
            err.raw_os_error(),
            Some(
                WSAEAFNOSUPPORT
                    | WSAEPROTONOSUPPORT
                    | WSAEPFNOSUPPORT
                    | WSAESOCKTNOSUPPORT
                    | WSAEACCES
            )
        );
        if missing {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("vsock unavailable: {err}"),
            )
        } else {
            err
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    #![forbid(unsafe_code)]

    use std::{io, time::Duration};

    use crate::vsock::{VsockAddr, VsockEndpoint};

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "AF_VSOCK and AF_HYPERV are not supported on this platform",
        )
    }

    #[derive(Debug)]
    pub struct VsockListener {
        #[allow(dead_code)]
        _private: (),
    }

    impl VsockListener {
        pub fn bind(_addr: &VsockAddr) -> io::Result<Self> {
            Err(unsupported())
        }

        pub fn local_port(&self) -> u32 {
            0
        }

        pub fn local_endpoint(&self) -> VsockEndpoint {
            VsockEndpoint::Linux { cid: 0, port: 0 }
        }

        pub fn accept_timeout(&mut self, _timeout: Duration) -> io::Result<Option<VsockStream>> {
            Err(unsupported())
        }
    }

    #[derive(Debug)]
    pub struct VsockStream {
        #[allow(dead_code)]
        _private: (),
    }

    impl VsockStream {
        pub fn connect_timeout(_addr: &VsockAddr, _timeout: Duration) -> io::Result<Self> {
            Err(unsupported())
        }

        pub fn set_io_timeout(&mut self, _timeout: Option<Duration>) -> io::Result<()> {
            Err(unsupported())
        }

        pub fn try_clone(&self) -> io::Result<Self> {
            Err(unsupported())
        }

        pub fn peer_closed(&self) -> io::Result<bool> {
            Err(unsupported())
        }

        pub fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(unsupported())
        }

        pub fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(unsupported())
        }

        pub fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(unix)]
mod daemon_stdio {
    #![allow(unsafe_code)]

    use std::{io, os::fd::RawFd};

    pub fn close_standard_io_for_daemon() -> io::Result<()> {
        let fd = open_dev_null()?;
        for dst in 0..3 {
            if fd == dst {
                continue;
            }
            if let Err(err) = dup2_retry(fd, dst) {
                // SAFETY: `fd` is the temporary `/dev/null` descriptor we still
                // own. `close` releases only that descriptor.
                unsafe { libc::close(fd) };
                return Err(err);
            }
        }
        if fd >= 3 {
            // SAFETY: `fd` is the temporary `/dev/null` descriptor, already
            // duplicated onto 0, 1, and 2. `close` releases only that temporary.
            unsafe { libc::close(fd) };
        }
        Ok(())
    }

    fn open_dev_null() -> io::Result<RawFd> {
        loop {
            // SAFETY: the path is a static NUL-terminated `/dev/null`. `open`
            // returns a new owned descriptor with `O_CLOEXEC`, or `-1`.
            let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            if fd >= 0 {
                return Ok(fd);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn dup2_retry(src: RawFd, dst: RawFd) -> io::Result<()> {
        loop {
            // SAFETY: `src` is an open `/dev/null` descriptor we own. `dst` is
            // standard descriptor 0, 1, or 2. `dup2` replaces `dst` with a
            // duplicate of `src` and does not close `src`. The new `dst` is
            // inheritable (`dup2` clears `FD_CLOEXEC` on the target).
            let rc = unsafe { libc::dup2(src, dst) };
            if rc >= 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
}

#[cfg(unix)]
pub use daemon_stdio::close_standard_io_for_daemon;
#[cfg(windows)]
pub use imp::close_standard_io_for_daemon;
pub use imp::{VsockListener, VsockStream};

#[cfg(any(target_os = "linux", windows))]
fn poll_millis(timeout: Duration, started: Instant) -> i32 {
    if timeout.is_zero() {
        return 0;
    }
    let elapsed = started.elapsed();
    if elapsed >= timeout {
        return 0;
    }
    let remaining = timeout - elapsed;
    i32::try_from(remaining.as_millis().clamp(1, i32::MAX as u128)).unwrap_or(i32::MAX)
}
