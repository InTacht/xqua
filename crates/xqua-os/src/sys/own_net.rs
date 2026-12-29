//! A network namespace of its own, with its own loopback, for one Linux run.
//!
//! The child enters it between fork and exec, before Landlock, which would refuse
//! the id maps. Everything the child runs here makes only system calls.

#![allow(unsafe_code)]

use std::{
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::process::CommandExt,
    },
    process::Command,
    sync::{Mutex, PoisonError},
};

use crate::{
    Clock,
    sandbox::{ClosedNet, LoopbackError, LoopbackStep},
};

/// How long a failed probe holds. A changed system setting is seen after it.
const FAILURE_HOLDS_NS: u64 = 30_000_000_000;

/// Waits between tries while the system is at a limit, 0.3 s together.
const RETRY_MS: [libc::c_long; 5] = [10, 20, 40, 80, 150];

/// Whether a closed run gets its own loopback on this machine now.
pub(super) fn decide() -> ClosedNet {
    // SAFETY: always succeeds and has no arguments.
    let euid = unsafe { libc::geteuid() };
    decide_for(euid, has_ip_stdio(), || {
        PROBED.get(crate::RealClock.mono_ns(), probe)
    })
}

fn decide_for(
    euid: libc::uid_t,
    ip_stdio: bool,
    probe: impl FnOnce() -> Result<(), LoopbackError>,
) -> ClosedNet {
    let refused = |step| ClosedNet::NoLocalTcp(Some(LoopbackError { step, errno: 0 }));
    if euid == 0 {
        // In its own user namespace, root loses its rights over files of other users.
        return refused(LoopbackStep::RootUser);
    }
    if ip_stdio {
        return refused(LoopbackStep::InheritedSocket);
    }
    match probe() {
        Ok(()) => ClosedNet::OwnLoopback,
        Err(error) => ClosedNet::NoLocalTcp(Some(error)),
    }
}

/// Whether a private `devpts` mount can be set up for a sandboxed child now.
pub(super) fn pty_available() -> bool {
    // SAFETY: always succeeds and has no arguments.
    if unsafe { libc::geteuid() } == 0 {
        return false;
    }
    PROBED_PTY
        .get(crate::RealClock.mono_ns(), probe_pty)
        .is_ok()
}

/// Forget a good probe, because a start has failed since.
pub(super) fn forget_probe() {
    PROBED.forget();
    PROBED_PTY.forget();
}

/// Let the next start believe that the last probe was good.
#[cfg(test)]
pub(super) fn assume_good_probe() {
    PROBED.forget();
    assert_eq!(PROBED.get(0, || Ok(())), Ok(()));
}

static PROBED: Probed = Probed(Mutex::new(None));
static PROBED_PTY: Probed = Probed(Mutex::new(None));

/// The last probe. A success holds until [`Probed::forget`].
struct Probed(Mutex<Option<(u64, Result<(), LoopbackError>)>>);

impl Probed {
    /// Callers at the same time wait for one probe.
    fn get(
        &self,
        now_ns: u64,
        probe: impl FnOnce() -> Result<(), LoopbackError>,
    ) -> Result<(), LoopbackError> {
        let mut last = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at_ns, result)) = *last
            && (result.is_ok() || now_ns.saturating_sub(at_ns) < FAILURE_HOLDS_NS)
        {
            return result;
        }
        let result = probe();
        *last = Some((now_ns, result));
        result
    }

    fn forget(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// True when standard input, output, or error is an IPv4 or IPv6 socket. It would
/// keep the network it was made in.
fn has_ip_stdio() -> bool {
    (0..=2).any(is_ip_socket)
}

fn is_ip_socket(fd: RawFd) -> bool {
    let mut domain: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: writes one integer into `domain`; any other descriptor is refused.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&raw mut domain).cast(),
            &raw mut len,
        )
    };
    rc == 0 && matches!(domain, libc::AF_INET | libc::AF_INET6)
}

/// The way into the namespace for one start. Keep it until the start has returned.
pub(super) struct OwnNet {
    maps: IdMaps,
    need_net: bool,
    pty_ruleset: Option<(RawFd, u32)>,
    report_read: OwnedFd,
    report_write: OwnedFd,
}

impl OwnNet {
    pub(super) fn new(need_net: bool, pty_ruleset: Option<(RawFd, u32)>) -> io::Result<Self> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: fills `fds` with two new descriptors, which get one owner each.
        let (report_read, report_write) = unsafe {
            if libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) != 0 {
                return Err(io::Error::last_os_error());
            }
            (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
        };
        Ok(Self {
            maps: IdMaps::current(),
            need_net,
            pty_ruleset,
            report_read,
            report_write,
        })
    }

    /// Let the child of `cmd` enter the namespace, or fail before its exec.
    pub(super) fn install(&self, cmd: &mut Command) {
        let (maps, need_net, pty_ruleset, report) = (
            self.maps,
            self.need_net,
            self.pty_ruleset,
            self.report_write.as_raw_fd(),
        );
        // SAFETY: the closure makes only system calls on buffers made here, and the
        // caller keeps `report` open until the start has returned.
        unsafe {
            cmd.pre_exec(move || {
                enter(&maps, need_net, pty_ruleset.is_some(), pty_ruleset).map_err(|error| {
                    send(report, Err(error));
                    io::Error::from_raw_os_error(error.errno)
                })
            });
        }
    }

    /// The step that failed in the child, if it was one of this namespace. The
    /// program has not started then: the hook runs before its exec.
    pub(super) fn failure(&self) -> Option<LoopbackError> {
        receive(self.report_read.as_raw_fd())?.err()
    }
}

/// Go through all steps in a child of this process.
fn probe() -> Result<(), LoopbackError> {
    probe_with(true, false)
}

fn probe_pty() -> Result<(), LoopbackError> {
    probe_with(false, true)
}

fn probe_with(need_net: bool, need_pty: bool) -> Result<(), LoopbackError> {
    let failed = |error: io::Error| LoopbackError {
        step: LoopbackStep::Unshare,
        errno: error.raw_os_error().unwrap_or(libc::EIO),
    };
    let net = OwnNet::new(need_net, None).map_err(failed)?;
    let report = net.report_write.as_raw_fd();
    // SAFETY: the child makes only system calls on buffers made before the fork.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(failed(io::Error::last_os_error()));
    }
    if pid == 0 {
        // SAFETY: as above. The child closes its copies of all other descriptors, so
        // a lock that this process gives back meanwhile is not held on by it.
        unsafe {
            if libc::dup2(report, 0) == 0 {
                libc::syscall(libc::SYS_close_range, 1u32, libc::c_uint::MAX, 0u32);
                let res = enter(&net.maps, need_net, need_pty, None).and_then(|()| {
                    if need_pty {
                        let fd = libc::open(
                            c"/dev/ptmx".as_ptr(),
                            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
                        );
                        if fd < 0 {
                            return Err(LoopbackError {
                                step: LoopbackStep::Unshare,
                                errno: errno(),
                            });
                        }
                        libc::close(fd);
                    }
                    Ok(())
                });
                send(0, res);
            }
            libc::_exit(0);
        }
    }
    // SAFETY: waits for the child made above.
    while unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) } < 0
        && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
    {}
    receive(net.report_read.as_raw_fd())
        .unwrap_or_else(|| Err(failed(io::Error::from_raw_os_error(libc::EIO))))
}

/// Tell the parent how [`enter`] ended: the step, 0 for success, and the errno.
fn send(fd: RawFd, result: Result<(), LoopbackError>) {
    let (step, errno) = match result {
        Ok(()) => (0, 0),
        Err(error) => (error.step as u8, error.errno),
    };
    let [a, b, c, d] = errno.to_ne_bytes();
    let message = [step, a, b, c, d];
    // SAFETY: writes from a local buffer; so few bytes are written at once or not.
    unsafe { libc::write(fd, message.as_ptr().cast(), message.len()) };
}

fn receive(fd: RawFd) -> Option<Result<(), LoopbackError>> {
    let mut message = [0u8; 5];
    // SAFETY: reads into a local buffer and does not block.
    let len = unsafe { libc::read(fd, message.as_mut_ptr().cast(), message.len()) };
    if len != 5 {
        return None;
    }
    let [step, a, b, c, d] = message;
    let errno = i32::from_ne_bytes([a, b, c, d]);
    match LoopbackStep::from_code(step) {
        Some(step) => Some(Err(LoopbackError { step, errno })),
        None => Some(Ok(())),
    }
}

/// `<id> <id> 1` for the user and the group, plus `devpts` mount options, ready before the fork.
#[derive(Clone, Copy)]
struct IdMaps {
    uid: ([u8; 32], usize),
    gid: ([u8; 32], usize),
    pts_opts: [u8; 96],
}

impl IdMaps {
    fn current() -> Self {
        let line = |id: u32| {
            let mut text = [0u8; 32];
            let mut rest = &mut text[..];
            // Two numbers of up to 10 digits fit.
            write!(rest, "{id} {id} 1").expect("an id map fits");
            let left = rest.len();
            (text, 32 - left)
        };
        // SAFETY: both always succeed and have no arguments.
        let (uid_val, gid_val) = unsafe { (libc::geteuid(), libc::getegid()) };
        let mut pts_opts = [0u8; 96];
        {
            let mut rest = &mut pts_opts[..];
            write!(
                rest,
                "newinstance,ptmxmode=0666,mode=0620,uid={uid_val},gid={gid_val}\0"
            )
            .expect("pts_opts fits");
        }
        Self {
            uid: line(uid_val),
            gid: line(gid_val),
            pts_opts,
        }
    }
}

/// Move this process, which must have one thread, into new user/net/mount
/// namespaces, keep its ids, bring loopback up if asked, and mount private devpts if asked.
fn enter(
    maps: &IdMaps,
    need_net: bool,
    need_pty: bool,
    pty_ruleset: Option<(RawFd, u32)>,
) -> Result<(), LoopbackError> {
    let at = |step| move |errno| LoopbackError { step, errno };
    let mut flags = libc::CLONE_NEWUSER;
    if need_net {
        flags |= libc::CLONE_NEWNET;
    }
    if need_pty {
        flags |= libc::CLONE_NEWNS;
    }
    unshare(flags).map_err(at(LoopbackStep::Unshare))?;
    write_file(c"/proc/self/setgroups", b"deny").map_err(at(LoopbackStep::SetGroups))?;
    write_file(c"/proc/self/uid_map", &maps.uid.0[..maps.uid.1])
        .map_err(at(LoopbackStep::UidMap))?;
    write_file(c"/proc/self/gid_map", &maps.gid.0[..maps.gid.1])
        .map_err(at(LoopbackStep::GidMap))?;
    if need_net {
        loopback_up().map_err(at(LoopbackStep::LoopbackUp))?;
    }
    if need_pty {
        mount_private_devpts(maps).map_err(at(LoopbackStep::Unshare))?;
        if let Some((ruleset_fd, abi)) = pty_ruleset {
            super::landlock::add_pty_rules_in_child(ruleset_fd, abi)
                .map_err(at(LoopbackStep::Unshare))?;
        }
    }
    Ok(())
}

fn mount_private_devpts(maps: &IdMaps) -> Result<(), i32> {
    // SAFETY: runs inside a fresh mount namespace with pre-formatted C strings.
    unsafe {
        if libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err(errno());
        }
        if libc::mount(
            c"devpts".as_ptr(),
            c"/dev/pts".as_ptr(),
            c"devpts".as_ptr(),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            maps.pts_opts.as_ptr().cast(),
        ) != 0
        {
            return Err(errno());
        }
        if libc::mount(
            c"/dev/pts/ptmx".as_ptr(),
            c"/dev/ptmx".as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ) != 0
        {
            return Err(errno());
        }
    }
    Ok(())
}

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn unshare(flags: libc::c_int) -> Result<(), i32> {
    let mut waits = RETRY_MS.iter();
    loop {
        // SAFETY: only changes the namespaces of this process.
        if unsafe { libc::unshare(flags) } == 0 {
            return Ok(());
        }
        let errno = errno();
        let at_a_limit = matches!(
            errno,
            libc::ENOSPC | libc::EAGAIN | libc::ENOMEM | libc::EUSERS
        );
        let Some(ms) = waits.next().filter(|_| at_a_limit) else {
            return Err(errno);
        };
        let wait = libc::timespec {
            tv_sec: 0,
            tv_nsec: ms * 1_000_000,
        };
        // SAFETY: reads a local value. A wait cut short by a signal does no harm.
        unsafe { libc::nanosleep(&raw const wait, std::ptr::null_mut()) };
    }
}

fn write_file(path: &std::ffi::CStr, bytes: &[u8]) -> Result<(), i32> {
    // SAFETY: opens, writes, and closes one descriptor of its own.
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(errno());
        }
        let written = libc::write(fd, bytes.as_ptr().cast(), bytes.len());
        let result = match written {
            0.. if written as usize == bytes.len() => Ok(()),
            0.. => Err(libc::EIO),
            _ => Err(errno()),
        };
        libc::close(fd);
        result
    }
}

fn loopback_up() -> Result<(), i32> {
    // SAFETY: `ifreq` is plain data. The calls act on a socket and an interface of
    // the new namespace.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(errno());
        }
        let mut request: libc::ifreq = std::mem::zeroed();
        request.ifr_name[0] = b'l' as libc::c_char;
        request.ifr_name[1] = b'o' as libc::c_char;
        request.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        let rc = libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &raw const request);
        let result = if rc == 0 { Ok(()) } else { Err(errno()) };
        libc::close(fd);
        result
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const FULL: LoopbackError = LoopbackError {
        step: LoopbackStep::Unshare,
        errno: libc::ENOSPC,
    };

    #[test]
    fn failed_probe_is_forgotten() {
        let probed = Probed(Mutex::new(None));
        let runs = Cell::new(0);
        let ask = |now, result| {
            probed.get(now, || {
                runs.set(runs.get() + 1);
                result
            })
        };
        assert_eq!(ask(5, Err(FULL)), Err(FULL));
        assert_eq!(ask(4 + FAILURE_HOLDS_NS, Ok(())), Err(FULL), "still held");
        assert_eq!(ask(5 + FAILURE_HOLDS_NS, Ok(())), Ok(()), "asked again");
        assert_eq!(runs.get(), 2);
        assert_eq!(ask(u64::MAX, Err(FULL)), Ok(()), "a success holds");
        assert_eq!(runs.get(), 2);
        probed.forget();
        assert_eq!(ask(u64::MAX, Err(FULL)), Err(FULL), "after a failed start");
        assert_eq!(runs.get(), 3);
    }

    #[test]
    fn root_keeps_todays_rule() {
        let step = |net| match net {
            ClosedNet::NoLocalTcp(Some(error)) => Some(error.step),
            _ => None,
        };
        let never = || panic!("root needs no probe");
        assert_eq!(
            step(decide_for(0, false, never)),
            Some(LoopbackStep::RootUser)
        );
        assert_eq!(
            step(decide_for(1000, true, never)),
            Some(LoopbackStep::InheritedSocket)
        );
        assert_eq!(
            decide_for(1000, false, || Err(FULL)),
            ClosedNet::NoLocalTcp(Some(FULL))
        );
        assert_eq!(decide_for(1000, false, || Ok(())), ClosedNet::OwnLoopback);
    }

    #[test]
    fn only_ip_sockets_count_as_such() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (unix, _other) = std::os::unix::net::UnixStream::pair().unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(is_ip_socket(tcp.as_raw_fd()));
        assert!(is_ip_socket(udp.as_raw_fd()));
        assert!(!is_ip_socket(unix.as_raw_fd()));
        assert!(!is_ip_socket(file.as_raw_fd()));
        assert!(!is_ip_socket(-1));
    }

    #[test]
    fn every_step_reaches_the_parent() {
        let net = OwnNet::new(true, None).unwrap();
        let (read, write) = (net.report_read.as_raw_fd(), net.report_write.as_raw_fd());
        assert_eq!(net.failure(), None, "nothing was sent");
        send(write, Ok(()));
        assert_eq!(receive(read), Some(Ok(())));
        for step in LoopbackStep::ALL {
            let error = LoopbackError { step, errno: 28 };
            send(write, Err(error));
            assert_eq!(net.failure(), Some(error));
        }
    }

    #[test]
    fn id_maps_hold_the_largest_ids() {
        let maps = IdMaps::current();
        // SAFETY: always succeeds.
        let uid = unsafe { libc::geteuid() };
        assert_eq!(
            &maps.uid.0[..maps.uid.1],
            format!("{uid} {uid} 1").as_bytes()
        );
        assert!(format!("{0} {0} 1", u32::MAX).len() <= 32);
    }
}
