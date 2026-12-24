#![deny(unsafe_code)]
//! Safe vsock and bridge-process seam.
//!
//! `AF_VSOCK` and `AF_HYPERV` FFI stays in [`crate::sys::vsock`]. This module
//! is the public surface: addresses, listeners, streams, and the piped
//! bootstrap helper that keeps `std::process::Command` inside `xqua-os`.

use std::{
    io::{self, Read, Write},
    path::Path,
    process::{Child, ChildStderr, ChildStdin, ChildStdout, ExitStatus},
    time::Duration,
};

/// Wildcard CID (`VMADDR_CID_ANY`).
pub const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;
/// Loopback CID (`VMADDR_CID_LOCAL`). Requires the `vsock_loopback` module on Linux.
pub const VMADDR_CID_LOCAL: u32 = 1;
/// Host CID as seen from a guest (`VMADDR_CID_HOST`).
pub const VMADDR_CID_HOST: u32 = 2;
/// Wildcard port (`VMADDR_PORT_ANY`). On Linux, bind treats `0` the same way.
pub const VMADDR_PORT_ANY: u32 = 0xFFFF_FFFF;

/// Hyper-V VM identity parsed from `wslinfo --vm-id` (braced or bare GUID).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HvVmId {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

impl HvVmId {
    /// Parse `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` or the same form without braces.
    pub fn parse_guid(text: &str) -> Option<Self> {
        let text = text.trim();
        let text = if let Some(inner) = text.strip_prefix('{') {
            inner.strip_suffix('}')?
        } else if text.ends_with('}') {
            return None;
        } else {
            text
        };
        let mut groups = text.split('-');
        let g1 = groups.next()?;
        let g2 = groups.next()?;
        let g3 = groups.next()?;
        let g4 = groups.next()?;
        let g5 = groups.next()?;
        if groups.next().is_some() {
            return None;
        }
        if g1.len() != 8 || g2.len() != 4 || g3.len() != 4 || g4.len() != 4 || g5.len() != 12 {
            return None;
        }
        let data1 = u32::from_str_radix(g1, 16).ok()?;
        let data2 = u16::from_str_radix(g2, 16).ok()?;
        let data3 = u16::from_str_radix(g3, 16).ok()?;
        let mut data4 = [0u8; 8];
        parse_hex_bytes(g4, &mut data4[..2])?;
        parse_hex_bytes(g5, &mut data4[2..])?;
        Some(Self {
            data1,
            data2,
            data3,
            data4,
        })
    }

    /// Lowercase `8-4-4-4-12` GUID without braces.
    pub fn to_guid_string(&self) -> String {
        format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7],
        )
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn parts(self) -> (u32, u16, u16, [u8; 8]) {
        (self.data1, self.data2, self.data3, self.data4)
    }

    /// Bind-side `HV_GUID_CHILDREN`. [`VsockAddr::HyperV`] stores that as `None`.
    pub fn children() -> Option<Self> {
        None
    }
}

fn parse_hex_bytes(text: &str, out: &mut [u8]) -> Option<()> {
    if text.len() != out.len() * 2 {
        return None;
    }
    for (index, byte) in out.iter_mut().enumerate() {
        let start = index * 2;
        *byte = u8::from_str_radix(&text[start..start + 2], 16).ok()?;
    }
    Some(())
}

/// Address passed to bind or connect.
///
/// `port == 0` on bind asks the kernel (`AF_VSOCK`) or a userspace ephemeral
/// pick (`AF_HYPERV`, range `49152..=65535`) for a concrete port. Connect
/// requires a non-zero port. `HyperV.vm_id == None` means `HV_GUID_CHILDREN`
/// on bind and `HV_GUID_PARENT` on connect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsockAddr {
    /// Linux `AF_VSOCK` context id and port.
    Linux { cid: u32, port: u32 },
    /// Windows `AF_HYPERV` VM id and vsock service port.
    HyperV { vm_id: Option<HvVmId>, port: u32 },
}

/// Resolved endpoint. Same shape as [`VsockAddr`], after bind has chosen a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsockEndpoint {
    /// Linux `AF_VSOCK` context id and concrete port.
    Linux { cid: u32, port: u32 },
    /// Windows `AF_HYPERV` VM id and concrete service port.
    HyperV { vm_id: Option<HvVmId>, port: u32 },
}

impl VsockEndpoint {
    /// Concrete port. Zero only for an unusable stub value.
    pub fn port(self) -> u32 {
        match self {
            Self::Linux { port, .. } | Self::HyperV { port, .. } => port,
        }
    }
}

/// Listening `AF_VSOCK` or `AF_HYPERV` socket.
///
/// The descriptor is `SOCK_CLOEXEC` on Linux and non-inheritable on Windows.
#[derive(Debug)]
pub struct VsockListener {
    inner: crate::sys::vsock::VsockListener,
}

impl VsockListener {
    /// Bind `addr` and listen.
    pub fn bind(addr: &VsockAddr) -> io::Result<Self> {
        Ok(Self {
            inner: crate::sys::vsock::VsockListener::bind(addr)?,
        })
    }

    /// Port chosen by the kernel (Linux) or the ephemeral picker (Windows).
    pub fn local_port(&self) -> u32 {
        self.inner.local_port()
    }

    /// Bound endpoint, including the concrete port.
    pub fn local_endpoint(&self) -> VsockEndpoint {
        self.inner.local_endpoint()
    }

    /// Accept one connection, or `Ok(None)` when `timeout` elapses.
    pub fn accept_timeout(&mut self, timeout: Duration) -> io::Result<Option<VsockStream>> {
        Ok(self
            .inner
            .accept_timeout(timeout)?
            .map(|inner| VsockStream { inner }))
    }
}

/// Connected `AF_VSOCK` or `AF_HYPERV` stream.
#[derive(Debug)]
pub struct VsockStream {
    inner: crate::sys::vsock::VsockStream,
}

impl VsockStream {
    /// Connect to `addr`. `timeout` bounds the handshake, not later reads.
    pub fn connect_timeout(addr: &VsockAddr, timeout: Duration) -> io::Result<Self> {
        Ok(Self {
            inner: crate::sys::vsock::VsockStream::connect_timeout(addr, timeout)?,
        })
    }

    /// Set the socket send and receive timeout. `None` blocks without a deadline.
    pub fn set_io_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_io_timeout(timeout)
    }

    /// Duplicate the socket. The clone is non-inheritable / `CLOEXEC`.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            inner: self.inner.try_clone()?,
        })
    }

    /// `Ok(true)` when the peer has closed or reset the stream.
    ///
    /// A pending payload returns `Ok(false)` so the caller can still read it.
    pub fn peer_closed(&self) -> io::Result<bool> {
        self.inner.peer_closed()
    }
}

impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Child with piped stdin, stdout, and stderr.
///
/// Spawned by [`spawn_piped_bridge`] so bridge code does not import `Command`.
#[derive(Debug)]
pub struct PipedChild {
    child: Child,
}

impl PipedChild {
    /// OS process id.
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Piped stdin, if it has not been taken.
    pub fn stdin(&mut self) -> Option<&mut ChildStdin> {
        self.child.stdin.as_mut()
    }

    /// Piped stdout, if it has not been taken.
    pub fn stdout(&mut self) -> Option<&mut ChildStdout> {
        self.child.stdout.as_mut()
    }

    /// Piped stderr, if it has not been taken.
    pub fn stderr(&mut self) -> Option<&mut ChildStderr> {
        self.child.stderr.as_mut()
    }

    /// Take stdin so another task can read stdout at the same time.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.stdin.take()
    }

    /// Take stdout so another task can write stdin at the same time.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    /// Take stderr.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }

    /// Non-blocking wait.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    /// Blocking wait.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.wait()
    }

    /// Ask the OS to kill the child. Call [`PipedChild::wait`] to reap it.
    pub fn kill(&mut self) -> io::Result<()> {
        self.child.kill()
    }

    /// The underlying child, including any pipes not yet taken.
    pub fn into_child(self) -> Child {
        self.child
    }
}

/// Spawn `program` with piped standard IO and `env` applied on top of the parent environment.
pub fn spawn_piped_bridge(
    program: &Path,
    args: &[String],
    env: &[(String, String)],
) -> io::Result<PipedChild> {
    if program.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bridge program path is empty",
        ));
    }
    if program_has_nul(program) || args.iter().any(|arg| arg.contains('\0')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bridge program or argument contains NUL",
        ));
    }
    for (key, value) in env {
        if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bridge env key or value is empty, contains '=', or contains NUL",
            ));
        }
    }
    let mut cmd = std::process::Command::new(program);
    cmd.args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for (key, value) in env {
        cmd.env(key, value);
    }
    let child = spawn_command(&mut cmd)?;
    Ok(PipedChild { child })
}

fn program_has_nul(program: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        program.as_os_str().as_bytes().contains(&0)
    }
    #[cfg(not(unix))]
    {
        use std::os::windows::ffi::OsStrExt;
        program.as_os_str().encode_wide().any(|unit| unit == 0)
    }
}

fn spawn_command(cmd: &mut std::process::Command) -> io::Result<Child> {
    #[cfg(windows)]
    {
        crate::sys::spawn_serialized(cmd)
    }
    #[cfg(not(windows))]
    {
        cmd.spawn()
    }
}

/// Point descriptors 0, 1, and 2 at `/dev/null` (Unix) or `NUL` (Windows).
///
/// Call after flushing the readiness line so a daemon does not keep the
/// parent's pipe open.
pub fn close_standard_io_for_daemon() -> io::Result<()> {
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    crate::sys::vsock::close_standard_io_for_daemon()
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        time::Duration,
    };

    use super::*;

    #[test]
    fn test_hv_vm_id_guid_parser() {
        let parent = "a42e7cda-d03f-480c-9cc2-a4de20abb878";
        let parsed = HvVmId::parse_guid(parent).expect("bare guid");
        assert_eq!(parsed.to_guid_string(), parent);
        assert_eq!(parsed.parts().0, 0xa42e_7cda);
        assert_eq!(parsed.parts().1, 0xd03f);
        assert_eq!(parsed.parts().2, 0x480c);
        assert_eq!(
            parsed.parts().3,
            [0x9c, 0xc2, 0xa4, 0xde, 0x20, 0xab, 0xb8, 0x78]
        );

        let braced = HvVmId::parse_guid("{A42E7CDA-D03F-480C-9CC2-A4DE20ABB878}").expect("braced");
        assert_eq!(braced, parsed);
        assert_eq!(
            HvVmId::parse_guid("  {a42e7cda-d03f-480c-9cc2-a4de20abb878}  "),
            Some(parsed)
        );

        let template =
            HvVmId::parse_guid("00000000-facb-11e6-bd58-64006a7986d3").expect("template");
        assert_eq!(
            template.to_guid_string(),
            "00000000-facb-11e6-bd58-64006a7986d3"
        );
        assert_eq!(template.parts().0, 0);
        assert_eq!(template.parts().1, 0xfacb);
        assert_eq!(template.parts().2, 0x11e6);
        assert_eq!(
            template.parts().3,
            [0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3]
        );
        let service = HvVmId::parse_guid("0000c350-facb-11e6-bd58-64006a7986d3").expect("port");
        assert_eq!(service.parts().0, 50_000);

        for bad in [
            "",
            "{}",
            "{a42e7cda-d03f-480c-9cc2-a4de20abb878",
            "a42e7cda-d03f-480c-9cc2-a4de20abb878}",
            "a42e7cda-d03f-480c-9cc2-a4de20abb878-extra",
            "a42e7cd-d03f-480c-9cc2-a4de20abb878",
            "a42e7cda-d03f-480c-9cc2-a4de20abb87",
            "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz",
            "a42e7cdad03f480c9cc2a4de20abb878",
            "a42e7cda-d03f-480c-9cc2-a4de 20abb878",
            "a42e7cda-d03f-480c-9ccg-a4de20abb878",
        ] {
            assert_eq!(HvVmId::parse_guid(bad), None, "{bad}");
        }
    }

    fn loopback_missing(err: &io::Error) -> bool {
        matches!(
            err.kind(),
            io::ErrorKind::Unsupported
                | io::ErrorKind::AddrNotAvailable
                | io::ErrorKind::PermissionDenied
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::HostUnreachable
        )
    }

    fn loopback_addr(port: u32) -> VsockAddr {
        #[cfg(windows)]
        {
            let vm_id = HvVmId::parse_guid("e0e16197-dd56-4a10-9195-5ee7a155a838")
                .expect("HV_GUID_LOOPBACK");
            VsockAddr::HyperV {
                vm_id: Some(vm_id),
                port,
            }
        }
        #[cfg(not(windows))]
        {
            VsockAddr::Linux {
                cid: VMADDR_CID_LOCAL,
                port,
            }
        }
    }

    #[test]
    fn test_vsock_loopback_roundtrip_and_timeout() {
        assert_eq!(VMADDR_CID_ANY, u32::MAX);
        assert_eq!(VMADDR_CID_LOCAL, 1);
        assert_eq!(VMADDR_CID_HOST, 2);
        assert_eq!(VMADDR_PORT_ANY, u32::MAX);

        let mut listener = match VsockListener::bind(&loopback_addr(0)) {
            Ok(listener) => listener,
            Err(err) if loopback_missing(&err) => {
                #[cfg(not(any(target_os = "linux", windows)))]
                assert_eq!(err.kind(), io::ErrorKind::Unsupported);
                return;
            }
            Err(err) => panic!("vsock bind failed: {err}"),
        };
        let port = listener.local_port();
        assert_ne!(port, 0);
        assert_ne!(port, VMADDR_PORT_ANY);
        assert_eq!(listener.local_endpoint().port(), port);
        #[cfg(windows)]
        assert!((49_152..=65_535).contains(&port));

        assert!(
            listener
                .accept_timeout(Duration::from_millis(30))
                .expect("accept timeout")
                .is_none()
        );

        let mut client =
            match VsockStream::connect_timeout(&loopback_addr(port), Duration::from_secs(2)) {
                Ok(stream) => stream,
                Err(err) if loopback_missing(&err) => return,
                Err(err) => panic!("vsock connect failed: {err}"),
            };
        let mut server = listener
            .accept_timeout(Duration::from_secs(2))
            .expect("accept")
            .expect("connected client");

        client.write_all(b"bridge").expect("client write");
        let mut buf = [0u8; 6];
        server.read_exact(&mut buf).expect("server read");
        assert_eq!(&buf, b"bridge");

        let mut cloned = client.try_clone().expect("clone");
        cloned.write_all(b"!").expect("clone write");
        let mut extra = [0u8; 1];
        server.read_exact(&mut extra).expect("clone byte");
        assert_eq!(&extra, b"!");

        server.write_all(b"ok").expect("server write");
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).expect("client read");
        assert_eq!(&reply, b"ok");
        assert!(!server.peer_closed().expect("peer open"));

        client
            .set_io_timeout(Some(Duration::from_millis(50)))
            .expect("timeout");
        let err = client.read(&mut buf).expect_err("read should time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // A `Vec`, because the stream stub of other platforms has nothing to drop.
        drop(vec![cloned, client]);
        let n = server.read(&mut buf).expect("eof");
        assert_eq!(n, 0);
        assert!(server.peer_closed().expect("peer closed"));
    }
}
