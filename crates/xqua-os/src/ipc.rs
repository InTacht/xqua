//! Cross-platform single-user local IPC (`UnixSocket` on Unix, `NamedPipe` on Windows).

use std::{
    io::{self, Read, Write},
    path::PathBuf,
    time::Duration,
};

/// Maximum byte length of a Unix domain socket path (`sun_path` minus NUL).
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub const MAX_UNIX_SOCKET_PATH: usize = 103;

/// Maximum byte length of a Unix domain socket path (`sun_path` minus NUL).
#[cfg(not(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
pub const MAX_UNIX_SOCKET_PATH: usize = 107;

/// Limit of each read and write on a connection between two users.
#[cfg(unix)]
pub(crate) const OTHER_USER_TIMEOUT: Duration = Duration::from_secs(30);

/// Local IPC endpoint address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcEndpoint {
    UnixSocket(PathBuf),
    NamedPipe(String),
}

impl IpcEndpoint {
    /// Transport identifier recorded in daemon status and welcome frames.
    pub fn transport_label(&self) -> &'static str {
        match self {
            Self::UnixSocket(_) => "unix-socket",
            Self::NamedPipe(_) => "named-pipe",
        }
    }

    /// Human-readable endpoint address for logs and diagnostics.
    pub fn display_addr(&self) -> String {
        match self {
            Self::UnixSocket(path) => path.display().to_string(),
            Self::NamedPipe(name) => name.clone(),
        }
    }
}

/// Single-user local IPC listener.
#[derive(Debug)]
pub struct LocalIpcListener {
    inner: crate::sys::LocalIpcListener,
}

impl LocalIpcListener {
    /// Bind a single-user local IPC endpoint.
    ///
    /// Unix: ensures parent dir `0o700`, verifies path length `<= MAX_UNIX_SOCKET_PATH`,
    /// binds, sets socket `0o600`, and switches listener to nonblocking mode.
    /// Windows: creates initial pipe instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`,
    /// `PIPE_REJECT_REMOTE_CLIENTS`, explicit `TokenUser` Owner + DACL, and arms overlapped accept.
    pub fn bind(endpoint: &IpcEndpoint) -> io::Result<Self> {
        Ok(Self {
            inner: crate::sys::LocalIpcListener::bind(endpoint)?,
        })
    }

    /// Like [`LocalIpcListener::bind`] for the clients of one other user, by id. The
    /// caller has to be root. The directory must exist, only its owner may be able to
    /// change it, and it keeps its mode. Each read and write of an accepted stream fails
    /// after 30 seconds. Unix only.
    pub fn bind_for_user(endpoint: &IpcEndpoint, user: u32) -> io::Result<Self> {
        #[cfg(unix)]
        return Ok(Self {
            inner: crate::sys::LocalIpcListener::bind_for_user(endpoint, user)?,
        });
        #[cfg(not(unix))]
        {
            let _ = (endpoint, user);
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    /// Wait up to `timeout` for an authenticated client of the expected user.
    ///
    /// Returns `Ok(None)` on timeout, and `Err(PermissionDenied)` on peer UID/SID mismatch.
    pub fn accept_timeout(&mut self, timeout: Duration) -> io::Result<Option<LocalIpcStream>> {
        Ok(self
            .inner
            .accept_timeout(timeout)?
            .map(|inner| LocalIpcStream { inner }))
    }
}

/// Bidirectional full-duplex local IPC stream.
#[derive(Debug)]
pub struct LocalIpcStream {
    inner: crate::sys::LocalIpcStream,
}

impl LocalIpcStream {
    /// Connect to a local IPC endpoint and verify peer ownership before returning.
    pub fn connect(endpoint: &IpcEndpoint) -> io::Result<Self> {
        Ok(Self {
            inner: crate::sys::LocalIpcStream::connect(endpoint)?,
        })
    }

    /// Like [`LocalIpcStream::connect`] to a server of one other user, by id. Unix only.
    pub fn connect_to_user(endpoint: &IpcEndpoint, user: u32) -> io::Result<Self> {
        #[cfg(unix)]
        return Ok(Self {
            inner: crate::sys::LocalIpcStream::connect_to_user(endpoint, user)?,
        });
        #[cfg(not(unix))]
        {
            let _ = (endpoint, user);
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    /// Clone handle for concurrent `Read` on one clone and `Write` on another.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            inner: self.inner.try_clone()?,
        })
    }

    /// Set per-stream read timeout (`None` for blocking/infinite).
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    /// Create a connected bidirectional stream pair for tests.
    pub fn pair() -> io::Result<(Self, Self)> {
        let (a, b) = crate::sys::LocalIpcStream::pair()?;
        Ok((Self { inner: a }, Self { inner: b }))
    }
}

impl Read for LocalIpcStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for LocalIpcStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::{Read, Write},
        path::PathBuf,
        sync::{Arc, Barrier},
        thread,
        time::Duration,
    };

    use super::*;

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        #[cfg_attr(not(unix), allow(dead_code))]
        fn new(tag: &str) -> Self {
            Self(xqua_test_support::scratch(tag))
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn test_endpoint(tag: &str) -> (Option<ScratchDir>, IpcEndpoint) {
        #[cfg(unix)]
        {
            let dir = ScratchDir::new(tag);
            let sock = dir.0.join("ipc.sock");
            (Some(dir), IpcEndpoint::UnixSocket(sock))
        }
        #[cfg(windows)]
        {
            let rand = crate::random_16_hex().expect("random hex");
            let name = format!(r"\\.\pipe\xqua-test-{tag}-{}-{rand}", std::process::id());
            (None, IpcEndpoint::NamedPipe(name))
        }
    }

    #[test]
    fn test_endpoint_labels() {
        let u = IpcEndpoint::UnixSocket(PathBuf::from("/tmp/x.sock"));
        assert_eq!(u.transport_label(), "unix-socket");
        assert_eq!(u.display_addr(), "/tmp/x.sock");

        let w = IpcEndpoint::NamedPipe(r"\\.\pipe\xqua-d-1234".to_string());
        assert_eq!(w.transport_label(), "named-pipe");
        assert_eq!(w.display_addr(), r"\\.\pipe\xqua-d-1234");
    }

    #[test]
    fn test_round_trip_and_accept_timeout() {
        let (_dir, ep) = test_endpoint("rt");
        let mut listener = LocalIpcListener::bind(&ep).expect("bind");

        assert!(
            listener
                .accept_timeout(Duration::from_millis(20))
                .expect("accept timeout")
                .is_none()
        );

        let ep_client = ep.clone();
        let client = thread::spawn(move || {
            let mut stream = LocalIpcStream::connect(&ep_client).expect("connect");
            stream.write_all(b"hello xqua").expect("write");
            let mut reply = [0u8; 5];
            stream.read_exact(&mut reply).expect("read reply");
            assert_eq!(&reply, b"world");
        });

        let mut server = loop {
            if let Some(s) = listener
                .accept_timeout(Duration::from_millis(200))
                .expect("accept")
            {
                break s;
            }
        };
        let mut req = [0u8; 10];
        server.read_exact(&mut req).expect("read req");
        assert_eq!(&req, b"hello xqua");
        server.write_all(b"world").expect("write reply");
        drop(server);

        client.join().expect("client join");
    }

    #[test]
    fn test_immediate_drop_after_write_preserves_data() {
        let (_dir, ep) = test_endpoint("dropwrite");
        let mut listener = LocalIpcListener::bind(&ep).expect("bind");
        let payload = vec![0x5au8; 8192];
        let expected = payload.clone();
        let server_dropped = Arc::new(Barrier::new(2));
        let client_wait = Arc::clone(&server_dropped);

        let ep_client = ep.clone();
        let client = thread::spawn(move || {
            let mut stream = LocalIpcStream::connect(&ep_client).expect("connect");
            client_wait.wait();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).expect("read_to_end");
            assert_eq!(received, expected);
        });

        let mut server = loop {
            if let Some(s) = listener
                .accept_timeout(Duration::from_millis(200))
                .expect("accept")
            {
                break s;
            }
        };
        server.write_all(&payload).expect("write payload");
        drop(server);
        server_dropped.wait();

        client.join().expect("client join");
    }

    #[test]
    fn test_concurrent_full_duplex_try_clone() {
        let (mut a_reader, mut b_reader) = LocalIpcStream::pair().expect("pair");
        let mut a_writer = a_reader.try_clone().expect("clone a");
        let mut b_writer = b_reader.try_clone().expect("clone b");

        const COUNT: usize = 256;
        const CHUNK: usize = 64;

        let t_write_a = thread::spawn(move || {
            for i in 0..COUNT {
                let buf = [i as u8; CHUNK];
                a_writer.write_all(&buf).expect("a write");
            }
        });
        let t_read_a = thread::spawn(move || {
            for i in 0..COUNT {
                let mut buf = [0u8; CHUNK];
                a_reader.read_exact(&mut buf).expect("a read");
                assert!(buf.iter().all(|&b| b == (i as u8).wrapping_add(1)));
            }
        });
        let t_write_b = thread::spawn(move || {
            for i in 0..COUNT {
                let buf = [(i as u8).wrapping_add(1); CHUNK];
                b_writer.write_all(&buf).expect("b write");
            }
        });
        let t_read_b = thread::spawn(move || {
            for i in 0..COUNT {
                let mut buf = [0u8; CHUNK];
                b_reader.read_exact(&mut buf).expect("b read");
                assert!(buf.iter().all(|&b| b == i as u8));
            }
        });

        t_write_a.join().expect("t_write_a");
        t_read_a.join().expect("t_read_a");
        t_write_b.join().expect("t_write_b");
        t_read_b.join().expect("t_read_b");
    }

    #[test]
    fn test_read_timeout_and_recovery() {
        let (mut a, mut b) = LocalIpcStream::pair().expect("pair");
        a.set_read_timeout(Some(Duration::from_millis(30)))
            .expect("set_read_timeout");

        let mut buf = [0u8; 16];
        let err = a.read(&mut buf).expect_err("expected timeout");
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "unexpected timeout error kind: {err:?}"
        );

        b.write_all(b"recovered").expect("write after timeout");
        a.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set longer timeout");
        let mut out = [0u8; 9];
        a.read_exact(&mut out).expect("read after timeout");
        assert_eq!(&out, b"recovered");
    }

    #[cfg(unix)]
    #[test]
    fn test_unix_permissions_and_path_limit() {
        use std::os::unix::fs::PermissionsExt;

        let dir = ScratchDir::new("unixperm");
        let run_dir = dir.0.join("run");
        fs::create_dir_all(&run_dir).expect("create run_dir");
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o755)).expect("chmod 755");

        let sock = run_dir.join("x.sock");
        let ep = IpcEndpoint::UnixSocket(sock.clone());
        let listener = LocalIpcListener::bind(&ep).expect("bind");

        let dir_mode = fs::metadata(&run_dir)
            .expect("run_dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);

        let sock_mode = fs::metadata(&sock).expect("sock meta").permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600);

        drop(listener);
        assert!(!sock.exists(), "socket must be unlinked on Drop");

        let mut too_long = String::from("/tmp/");
        while too_long.len() <= MAX_UNIX_SOCKET_PATH {
            too_long.push('a');
        }
        let err = LocalIpcListener::bind(&IpcEndpoint::UnixSocket(PathBuf::from(too_long)))
            .expect_err("over-limit socket path must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg(windows)]
    #[test]
    fn test_windows_squat_rejection_and_owner_check() {
        let (_dir, ep) = test_endpoint("squat");
        let _first = LocalIpcListener::bind(&ep).expect("bind first");
        let err = LocalIpcListener::bind(&ep).expect_err("squatted pipe must fail");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);

        let _stream = LocalIpcStream::connect(&ep).expect("connect to owned pipe");
    }
}
