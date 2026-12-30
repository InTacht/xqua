//! Cross-platform sandbox preparation and Linux Landlock ruleset construction.
//!
//! Linux applies Landlock in `pre_exec` with two async-signal-safe calls; macOS
//! prepares an SBPL profile for `sys::seatbelt` inside the supervisor; Windows
//! delegates to `sys::windows_sandbox` for honest restricted-token and Job
//! Object fallback under `Auto` and fails closed under `Require`.

#![allow(unsafe_code)]

use std::{io, path::Path, process::Command};

#[cfg(any(target_os = "linux", test))]
use crate::sandbox::ClosedNet;
#[cfg(any(target_os = "linux", target_os = "macos", test))]
use crate::sandbox::{NetState, SandboxBackend};
use crate::{
    grants::PathGrants,
    sandbox::{LoopbackError, SandboxMode, SandboxPolicy, SandboxStatus},
};

/// Decide the Linux Landlock status for `mode` given a probed ABI.
/// `network` false on ABI below 4 cannot deny TCP, so `Require` fails. `closed` is
/// asked only where TCP can be denied and the network is off.
#[cfg(any(target_os = "linux", test))]
pub fn resolve_status(
    mode: SandboxMode,
    network: bool,
    abi: Option<u32>,
    closed: impl FnOnce() -> ClosedNet,
) -> io::Result<SandboxStatus> {
    if mode == SandboxMode::Off {
        return Ok(SandboxStatus::Off);
    }
    let Some(abi) = abi else {
        return if mode == SandboxMode::Require {
            Err(unsupported())
        } else {
            Ok(SandboxStatus::Unsupported)
        };
    };
    if abi < 1 {
        return if mode == SandboxMode::Require {
            Err(unsupported())
        } else {
            Ok(SandboxStatus::Unsupported)
        };
    }
    if mode == SandboxMode::Require && !network && abi < 4 {
        return Err(unsupported());
    }
    Ok(SandboxStatus::Enforced {
        backend: SandboxBackend::Landlock { abi },
        net: if !network && abi >= 4 {
            NetState::Closed(closed())
        } else {
            NetState::Unenforced
        },
    })
}

/// The one place that decides on the own loopback of a run. `failed` is why a start
/// just before could not have one.
#[cfg(target_os = "linux")]
fn decide_status(
    policy: &SandboxPolicy,
    failed: Option<LoopbackError>,
) -> io::Result<SandboxStatus> {
    resolve_status(policy.mode, policy.network, probe_landlock_abi(), || {
        if failed.is_none() && policy.wants_own_loopback() {
            super::own_net::decide()
        } else {
            ClosedNet::NoLocalTcp(failed)
        }
    })
}

/// Status a spawn with this policy would record, without building a ruleset. A wish
/// for an own loopback can start a short probe process.
pub fn predict_status(policy: &SandboxPolicy) -> io::Result<SandboxStatus> {
    #[cfg(target_os = "linux")]
    {
        decide_status(policy, None)
    }
    #[cfg(target_os = "macos")]
    {
        if policy.mode == SandboxMode::Off {
            Ok(SandboxStatus::Off)
        } else {
            Ok(SandboxStatus::Enforced {
                backend: SandboxBackend::Seatbelt,
                net: NetState::without_loopback(!policy.network),
            })
        }
    }
    #[cfg(windows)]
    {
        super::windows_sandbox::predict_status(policy)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        match policy.mode {
            SandboxMode::Off => Ok(SandboxStatus::Off),
            SandboxMode::Auto => Ok(SandboxStatus::Unsupported),
            SandboxMode::Require => Err(unsupported()),
        }
    }
}

/// True when `Require` can be satisfied for this `network` flag.
pub fn require_satisfiable(network: bool) -> bool {
    #[cfg(target_os = "linux")]
    {
        let closed = || ClosedNet::NoLocalTcp(None);
        resolve_status(SandboxMode::Require, network, probe_landlock_abi(), closed).is_ok()
    }
    #[cfg(target_os = "macos")]
    {
        let _ = network;
        true
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = network;
        false
    }
}

/// Probed Landlock ABI, or `None` when the kernel or the OS has no Landlock.
pub fn probe_landlock_abi() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        cached_abi()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub(super) fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "sandbox.unsupported")
}

/// The caller asked for more access and for no limits at once.
pub(crate) fn grants_without_sandbox() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "grant.no_sandbox: path grants need a sandbox",
    )
}

#[cfg(unix)]
fn setup(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("sandbox.setup_failed: {error}"))
}

/// The own network of a run could not be set up. The program has not started.
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct OwnNetworkFailed(LoopbackError);

#[cfg(target_os = "linux")]
impl std::fmt::Display for OwnNetworkFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sandbox.setup_failed: own network: {}", self.0)
    }
}

#[cfg(target_os = "linux")]
impl std::error::Error for OwnNetworkFailed {}

/// Call `start`. When the own network fails in the child, before the program starts,
/// call it once more with the reason: [`prepare_sandbox`] then decides ruleset, hook,
/// and status again, without an own network.
#[cfg(target_os = "linux")]
pub(crate) fn or_without_loopback<T>(
    mut start: impl FnMut(Option<LoopbackError>) -> io::Result<T>,
) -> io::Result<T> {
    let error = match start(None) {
        Err(error) => error,
        done => return done,
    };
    let failed = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<OwnNetworkFailed>());
    match failed {
        Some(OwnNetworkFailed(reason)) => start(Some(*reason)),
        None => Err(error),
    }
}

/// Other systems have no own network that could fail.
#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn or_without_loopback<T>(
    mut start: impl FnMut(Option<LoopbackError>) -> io::Result<T>,
) -> io::Result<T> {
    start(None)
}

/// A prepared OS sandbox built in the parent. Drop it only after `Command::spawn` returns.
pub struct PreparedSandbox {
    status: SandboxStatus,
    /// With `own_net` it does not limit TCP, so it leaves this type only together
    /// with the hook of `own_net`.
    #[cfg(target_os = "linux")]
    ruleset: Option<std::os::fd::OwnedFd>,
    #[cfg(target_os = "linux")]
    own_net: Option<super::own_net::OwnNet>,
    #[cfg(target_os = "macos")]
    sbpl: Option<String>,
    #[cfg(windows)]
    restrict_job: bool,
}

impl PreparedSandbox {
    /// No sandbox. The recorded status is `off`.
    pub fn inactive() -> Self {
        Self {
            status: SandboxStatus::Off,
            #[cfg(target_os = "linux")]
            ruleset: None,
            #[cfg(target_os = "linux")]
            own_net: None,
            #[cfg(target_os = "macos")]
            sbpl: None,
            #[cfg(windows)]
            restrict_job: false,
        }
    }

    #[cfg(windows)]
    pub(super) fn with_windows(status: SandboxStatus, restrict_job: bool) -> Self {
        Self {
            status,
            restrict_job,
        }
    }

    /// The status to record for this spawn.
    pub fn status(&self) -> SandboxStatus {
        self.status.clone()
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn sbpl(&self) -> Option<&str> {
        self.sbpl.as_deref()
    }

    /// Let the child of `cmd` inherit the ruleset, for a supervisor that applies it
    /// to the program. Returns its number.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn pass_ruleset(&self, cmd: &mut Command) -> Option<std::os::fd::RawFd> {
        use std::os::fd::AsRawFd;
        let fd = self.ruleset.as_ref()?.as_raw_fd();
        if let Some(own_net) = &self.own_net {
            own_net.install(cmd);
        }
        super::unix::inherit_fd_in_child(cmd, fd);
        Some(fd)
    }

    /// True when Windows Job Object UI and exception restrictions should be
    /// applied to the spawned process.
    pub fn restrict_job(&self) -> bool {
        #[cfg(windows)]
        {
            self.restrict_job
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// Register the `pre_exec` hook. On non-Linux this is a no-op.
    pub fn install(&self, cmd: &mut Command) {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let Some(fd) = self.ruleset.as_ref().map(|fd| fd.as_raw_fd()) else {
                return;
            };
            // First, because Landlock would refuse the id maps.
            if let Some(own_net) = &self.own_net {
                own_net.install(cmd);
            }
            unsafe {
                use std::os::unix::process::CommandExt;
                cmd.pre_exec(move || restrict(fd));
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cmd;
        }
    }

    /// The error of a failed start. A hook hands over only an errno, so the step of
    /// the own network that failed comes another way.
    pub fn start_error(&self, error: io::Error) -> io::Error {
        #[cfg(target_os = "linux")]
        if let Some(failed) = self.own_net.as_ref().and_then(|net| net.failure()) {
            super::own_net::forget_probe();
            return io::Error::other(OwnNetworkFailed(failed));
        }
        error
    }
}

/// Build a sandbox for `policy` and the paths the user granted, plus file rules for
/// `tool_path` and `supervisor`. Grants without a sandbox are refused. With `failed`,
/// the own network of a start just before, the run gets none.
pub fn prepare_sandbox(
    policy: &SandboxPolicy,
    grants: Option<&PathGrants>,
    tool_path: &Path,
    supervisor: Option<&Path>,
    failed: Option<LoopbackError>,
) -> io::Result<PreparedSandbox> {
    #[cfg(not(target_os = "linux"))]
    let _ = failed;
    if grants.is_some() && policy.mode == SandboxMode::Off {
        return Err(grants_without_sandbox());
    }
    #[cfg(unix)]
    if policy.mode != SandboxMode::Off {
        for dir in &policy.held_dirs {
            dir.check_path().map_err(setup)?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        let status = decide_status(policy, failed)?;
        let SandboxStatus::Enforced {
            backend: SandboxBackend::Landlock { abi },
            net,
        } = status
        else {
            return Ok(PreparedSandbox {
                status,
                ruleset: None,
                own_net: None,
            });
        };
        let (handled_net, own_net) = net_rules(net);
        let (ruleset, granted) =
            build_ruleset(policy, grants, tool_path, supervisor, abi, handled_net)?;
        close_covered_homes(&granted)?;
        let own_pty = failed.is_none() && policy.wants_own_pty() && super::own_net::pty_available();
        let own_net = if own_net || own_pty {
            use std::os::fd::AsRawFd;
            let pty_ruleset = own_pty.then(|| (ruleset.as_raw_fd(), abi));
            Some(super::own_net::OwnNet::new(own_net, pty_ruleset).map_err(setup)?)
        } else {
            None
        };
        Ok(PreparedSandbox {
            status,
            ruleset: Some(ruleset),
            own_net,
        })
    }
    #[cfg(target_os = "macos")]
    {
        if policy.mode == SandboxMode::Off {
            return Ok(PreparedSandbox::inactive());
        }
        let Some(sup) = supervisor else {
            return if policy.mode == SandboxMode::Require || grants.is_some() {
                Err(unsupported())
            } else {
                Ok(PreparedSandbox {
                    status: SandboxStatus::Unsupported,
                    sbpl: None,
                })
            };
        };
        super::unix::check_supervisor_program(sup).map_err(setup)?;
        let sbpl = super::seatbelt::prepare_sbpl(policy, grants, tool_path, Some(sup))?;
        Ok(PreparedSandbox {
            status: SandboxStatus::Enforced {
                backend: SandboxBackend::Seatbelt,
                net: NetState::without_loopback(!policy.network),
            },
            sbpl: Some(sbpl),
        })
    }
    #[cfg(windows)]
    {
        let _ = (tool_path, supervisor);
        super::windows_sandbox::prepare_sandbox(policy, grants)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (tool_path, supervisor);
        let status = predict_status(policy)?;
        Ok(PreparedSandbox { status })
    }
}

#[cfg(target_os = "linux")]
fn restrict(ruleset_fd: std::os::fd::RawFd) -> io::Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn cached_abi() -> Option<u32> {
    use std::sync::OnceLock;
    static ABI: OnceLock<Option<u32>> = OnceLock::new();
    *ABI.get_or_init(probe_once)
}

#[cfg(target_os = "linux")]
fn probe_once() -> Option<u32> {
    // LANDLOCK_CREATE_RULESET_VERSION asks the kernel for its ABI.
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc > 0 { Some(rc as u32) } else { None }
}

/// The TCP rights that the ruleset denies, and whether the child enters its own
/// network. There it has the rights: without them it could not use its loopback.
#[cfg(target_os = "linux")]
fn net_rules(net: NetState) -> (u64, bool) {
    match net {
        NetState::Closed(ClosedNet::OwnLoopback) => (0, true),
        NetState::Closed(ClosedNet::NoLocalTcp(_)) => (BIND_TCP | CONNECT_TCP, false),
        NetState::Unenforced => (0, false),
    }
}

#[cfg(target_os = "linux")]
fn build_ruleset(
    policy: &SandboxPolicy,
    grants: Option<&PathGrants>,
    tool_path: &Path,
    supervisor: Option<&Path>,
    abi: u32,
    handled_net: u64,
) -> io::Result<(std::os::fd::OwnedFd, Granted)> {
    use std::os::{
        fd::{FromRawFd, OwnedFd},
        unix::io::AsRawFd,
    };

    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    let handled_fs = handled_access_fs(abi);
    let attr = RulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
    };
    let size = if abi >= 4 {
        std::mem::size_of::<RulesetAttr>()
    } else {
        std::mem::size_of::<u64>()
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            size,
            0u32,
        )
    };
    if rc < 0 {
        return Err(setup(io::Error::last_os_error()));
    }
    let ruleset = unsafe { OwnedFd::from_raw_fd(rc as std::os::fd::RawFd) };
    set_cloexec(ruleset.as_raw_fd())?;
    let mut granted = Granted::new();

    for path in &policy.ro_paths {
        add_path(
            ruleset.as_raw_fd(),
            path,
            policy.held(path),
            false,
            false,
            handled_fs,
            LANDLOCK_RULE_PATH_BENEATH,
            &mut granted,
        )?;
    }
    for path in &policy.optional_ro_paths {
        add_path(
            ruleset.as_raw_fd(),
            path,
            None,
            false,
            true,
            handled_fs,
            LANDLOCK_RULE_PATH_BENEATH,
            &mut granted,
        )?;
    }
    for path in &policy.rw_paths {
        add_path(
            ruleset.as_raw_fd(),
            path,
            policy.held(path),
            true,
            false,
            handled_fs,
            LANDLOCK_RULE_PATH_BENEATH,
            &mut granted,
        )?;
    }
    for path in &policy.rw_files {
        add_file(
            ruleset.as_raw_fd(),
            path,
            true,
            handled_fs,
            LANDLOCK_RULE_PATH_BENEATH,
            &mut granted,
        )?;
    }
    for (write, fd) in grants.into_iter().flat_map(PathGrants::descriptors) {
        add_fd(
            ruleset.as_raw_fd(),
            fd,
            write,
            handled_fs,
            LANDLOCK_RULE_PATH_BENEATH,
            &mut granted,
        )?;
    }
    add_file(
        ruleset.as_raw_fd(),
        tool_path,
        false,
        handled_fs,
        LANDLOCK_RULE_PATH_BENEATH,
        &mut granted,
    )?;
    if let Some(supervisor) = supervisor {
        add_file(
            ruleset.as_raw_fd(),
            supervisor,
            false,
            handled_fs,
            LANDLOCK_RULE_PATH_BENEATH,
            &mut granted,
        )?;
    }
    Ok((ruleset, granted))
}

/// Device and inode of every path in a ruleset, taken from the descriptors the
/// rules were made from.
#[cfg(target_os = "linux")]
type Granted = std::collections::HashSet<(u64, u64)>;

/// Close homes whose secrets lie at or below a granted path.
#[cfg(target_os = "linux")]
fn close_covered_homes(granted: &Granted) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    crate::exposure::close_covered_homes(|secret| {
        secret
            .ancestors()
            .any(|path| match std::fs::metadata(path) {
                Ok(meta) => granted.contains(&(meta.dev(), meta.ino())),
                Err(error) => !is_missing(&error),
            })
    })
    .map_err(setup)
}

#[cfg(target_os = "linux")]
fn set_cloexec(fd: std::os::fd::RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(setup(io::Error::last_os_error()));
    }
    Ok(())
}

/// Add the rule for `held`, else for what `path` names now.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn add_path(
    ruleset: std::os::fd::RawFd,
    path: &Path,
    held: Option<&crate::HeldDir>,
    write: bool,
    optional: bool,
    handled_fs: u64,
    rule_type: u32,
    granted: &mut Granted,
) -> io::Result<()> {
    use std::os::fd::AsFd;
    if let Some(dir) = held {
        return add_fd(ruleset, dir.as_fd(), write, handled_fs, rule_type, granted);
    }
    match open_path(path) {
        Ok(fd) => add_fd(ruleset, fd.as_fd(), write, handled_fs, rule_type, granted),
        Err(error) if optional && is_missing(&error) => Ok(()),
        Err(error) => Err(setup(error)),
    }
}

#[cfg(target_os = "linux")]
fn add_file(
    ruleset: std::os::fd::RawFd,
    path: &Path,
    write: bool,
    handled_fs: u64,
    rule_type: u32,
    granted: &mut Granted,
) -> io::Result<()> {
    use std::os::fd::AsFd;
    let fd = open_path(path).map_err(setup)?;
    add_fd(ruleset, fd.as_fd(), write, handled_fs, rule_type, granted)
}

#[cfg(target_os = "linux")]
fn add_fd(
    ruleset: std::os::fd::RawFd,
    fd: std::os::fd::BorrowedFd<'_>,
    write: bool,
    handled_fs: u64,
    rule_type: u32,
    granted: &mut Granted,
) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let raw = fd.as_raw_fd();
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(raw, &mut stat) } != 0 {
        return Err(setup(io::Error::last_os_error()));
    }
    let is_dir = (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    let access = access_mask(write, is_dir, handled_fs);
    let attr = PathBeneathAttr {
        allowed_access: access,
        parent_fd: raw,
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset,
            rule_type,
            &attr as *const PathBeneathAttr,
            0u32,
        )
    };
    if rc != 0 {
        return Err(setup(io::Error::last_os_error()));
    }
    granted.insert((stat.st_dev, stat.st_ino));
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_path(path: &Path) -> io::Result<std::os::fd::OwnedFd> {
    use std::{
        ffi::CString,
        os::{fd::FromRawFd, unix::ffi::OsStrExt},
    };
    let bytes = path.as_os_str().as_bytes();
    let c_path = CString::new(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in sandbox path"))?;
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
    }
}

#[cfg(target_os = "linux")]
fn is_missing(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(code) if code == libc::ENOENT || code == libc::ENOTDIR
    )
}

#[cfg(target_os = "linux")]
const EXECUTE: u64 = 1 << 0;
#[cfg(target_os = "linux")]
const WRITE_FILE: u64 = 1 << 1;
#[cfg(target_os = "linux")]
const READ_FILE: u64 = 1 << 2;
#[cfg(target_os = "linux")]
const READ_DIR: u64 = 1 << 3;
#[cfg(target_os = "linux")]
const BIND_TCP: u64 = 1 << 0;
#[cfg(target_os = "linux")]
const CONNECT_TCP: u64 = 1 << 1;

#[cfg(target_os = "linux")]
fn handled_access_fs(abi: u32) -> u64 {
    // ABI v1 file and directory rights, bits 0 through 12.
    let mut mask = 0x1fff_u64;
    if abi >= 2 {
        mask |= 1 << 13; // REFER
    }
    if abi >= 3 {
        mask |= 1 << 14; // TRUNCATE
    }
    mask
}

#[cfg(target_os = "linux")]
fn access_mask(write: bool, is_dir: bool, handled: u64) -> u64 {
    let mask = if is_dir {
        if write {
            handled
        } else {
            EXECUTE | READ_FILE | READ_DIR
        }
    } else if write {
        EXECUTE | READ_FILE | WRITE_FILE | (1 << 14)
    } else {
        EXECUTE | READ_FILE
    };
    mask & handled
}

#[cfg(target_os = "linux")]
pub(super) fn add_pty_rules_in_child(ruleset: std::os::fd::RawFd, abi: u32) -> Result<(), i32> {
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    let handled = handled_access_fs(abi);
    for (path, is_dir) in [(c"/dev/pts", true), (c"/dev/ptmx", false)] {
        // SAFETY: static CStr paths; closes `fd` before returning.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO));
        }
        let attr = PathBeneathAttr {
            allowed_access: access_mask(true, is_dir, handled) & !EXECUTE,
            parent_fd: fd,
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset,
                LANDLOCK_RULE_PATH_BENEATH,
                &attr as *const PathBeneathAttr,
                0u32,
            )
        };
        let err = if rc != 0 {
            Some(
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO),
            )
        } else {
            None
        };
        unsafe { libc::close(fd) };
        if let Some(e) = err {
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[cfg(target_os = "linux")]
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use std::path::PathBuf;

    use super::*;

    fn closed() -> ClosedNet {
        ClosedNet::NoLocalTcp(None)
    }

    #[test]
    fn resolve_require_refuses_a_missing_kernel() {
        let error = resolve_status(SandboxMode::Require, false, None, closed).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(
            resolve_status(SandboxMode::Auto, false, None, closed)
                .unwrap()
                .label()
                .eq("unsupported")
        );
        assert_eq!(
            resolve_status(SandboxMode::Off, true, Some(7), closed)
                .unwrap()
                .label(),
            "off"
        );
    }

    #[test]
    fn resolve_require_refuses_tcp_below_abi_4() {
        let error = resolve_status(SandboxMode::Require, false, Some(3), closed).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        let status = resolve_status(SandboxMode::Require, true, Some(3), closed).unwrap();
        assert_eq!(
            status,
            SandboxStatus::Enforced {
                backend: SandboxBackend::Landlock { abi: 3 },
                net: NetState::Unenforced
            }
        );
        let status = resolve_status(SandboxMode::Auto, false, Some(4), closed).unwrap();
        assert_eq!(
            status,
            SandboxStatus::Enforced {
                backend: SandboxBackend::Landlock { abi: 4 },
                net: NetState::without_loopback(true)
            }
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_abi_and_file_rules() {
        let abi = probe_landlock_abi().expect("this kernel exposes Landlock");
        assert!(abi >= 4, "expected Landlock ABI >= 4, got {abi}");
        let dir = xqua_test_support::scratch("landlock-masks");
        let file = dir.join("file");
        std::fs::write(&file, b"x").unwrap();
        let policy = SandboxPolicy {
            mode: SandboxMode::Require,
            ro_paths: vec![file],
            rw_paths: vec![dir],
            optional_ro_paths: vec![PathBuf::from("/no/such/landlock/optional")],
            deny_ro_paths: Vec::new(),
            ro_override_paths: Vec::new(),
            rw_files: vec![crate::sandbox::dev_null()],
            network: false,
            own_loopback: false,
            own_pty: false,
            held_dirs: Vec::new(),
        };
        let tool = std::env::current_exe().unwrap();
        let prepared = prepare_sandbox(&policy, None, &tool, None, None).expect("ruleset");
        assert!(prepared.status().label().starts_with("landlock-v"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_write_and_tcp() {
        let abi = probe_landlock_abi().expect("Landlock");
        assert!(abi >= 4, "expected ABI >= 4, got {abi}");
        let root = xqua_test_support::scratch("landlock-live");
        let inside = root.join("in");
        let outside = root.join("out");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let sh = PathBuf::from("/bin/sh");
        let policy = |network: bool| SandboxPolicy {
            mode: SandboxMode::Require,
            ro_paths: Vec::new(),
            rw_paths: vec![inside.clone()],
            optional_ro_paths: crate::sandbox::system_optional_ro(network),
            deny_ro_paths: Vec::new(),
            ro_override_paths: Vec::new(),
            rw_files: vec![crate::sandbox::dev_null()],
            network,
            own_loopback: false,
            own_pty: false,
            held_dirs: Vec::new(),
        };

        let ok = spawn_status(
            &sh,
            &policy(false),
            &[
                "-c",
                "printf ok > \"$1/ok\"",
                "sh",
                &inside.to_string_lossy(),
            ],
        );
        assert_eq!(ok, 0, "write inside RW root");
        assert_eq!(std::fs::read(inside.join("ok")).unwrap(), b"ok");

        let denied = spawn_status(
            &sh,
            &policy(false),
            &[
                "-c",
                "printf no > \"$1/no\"",
                "sh",
                &outside.to_string_lossy(),
            ],
        );
        assert_ne!(denied, 0, "write outside RW root");
        assert!(!outside.join("no").exists());

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let python = PathBuf::from("/usr/bin/python3");
        let script = "import socket,sys; socket.create_connection(('127.0.0.1', int(sys.argv[1])))";
        let blocked = spawn_status(&python, &policy(false), &["-c", script, &port]);
        assert_ne!(blocked, 0, "TCP connect with network=false");
        let allowed = spawn_status(&python, &policy(true), &["-c", script, &port]);
        assert_eq!(allowed, 0, "TCP connect with network=true");
        drop(listener);
    }

    /// A held directory gets the rule itself, whatever its path names by then.
    #[cfg(target_os = "linux")]
    #[test]
    fn live_held_dir_is_not_replaced_by_its_path() {
        let root = xqua_test_support::scratch("landlock-held");
        let root = std::fs::canonicalize(root).unwrap();
        let (dir, moved, other) = (root.join("tmp"), root.join("moved"), root.join("other"));
        std::fs::create_dir(&other).unwrap();
        let mut policy = SandboxPolicy {
            mode: SandboxMode::Require,
            rw_paths: vec![dir.clone()],
            optional_ro_paths: crate::sandbox::system_optional_ro(false),
            rw_files: vec![crate::sandbox::dev_null()],
            ..SandboxPolicy::default()
        };
        policy.hold(crate::HeldDir::create(&dir).unwrap());
        let sh = Path::new("/bin/sh");
        let write = |policy: &SandboxPolicy, dir: &Path| {
            let dir = dir.to_string_lossy();
            spawn_status(sh, policy, &["-c", "printf x > \"$1/file\"", "sh", &dir])
        };
        assert_eq!(write(&policy, &dir), 0, "the held directory");

        std::fs::rename(&dir, &moved).unwrap();
        for swap in ["link", "directory", "missing"] {
            match swap {
                "link" => std::os::unix::fs::symlink(&other, &dir).unwrap(),
                "directory" => std::fs::create_dir(&dir).unwrap(),
                _ => {}
            }
            let error = prepare_sandbox(&policy, None, sh, None, None)
                .err()
                .unwrap_or_else(|| panic!("{swap}: prepared for another directory"));
            assert!(
                error.to_string().starts_with("sandbox.setup_failed"),
                "{swap}: {error}"
            );
            match swap {
                "link" => std::fs::remove_file(&dir).unwrap(),
                "directory" => std::fs::remove_dir(&dir).unwrap(),
                _ => {}
            }
        }

        // The rule is made from the open directory, so a path that leads back to it
        // opens nothing else.
        std::os::unix::fs::symlink(&moved, &dir).unwrap();
        assert_eq!(write(&policy, &moved), 0, "the same directory");
        assert_ne!(write(&policy, &other), 0, "another directory");
    }

    /// The path without a supervisor, which `xqua exec` and `xqua test` use.
    #[cfg(target_os = "linux")]
    #[test]
    fn live_direct_tool_gets_only_passed_descriptors() {
        use std::io::Read;

        let _alone = crate::sys::unix::DESCRIPTOR_FLAGS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = xqua_test_support::scratch("landlock-fds");
        let open = |name: &str| {
            let file = std::fs::File::create(dir.join(name)).unwrap();
            crate::sys::set_inheritable(&file, true).unwrap();
            file
        };
        let left_open = [open("a"), open("b")];
        let passed = std::fs::File::create(dir.join("passed")).unwrap();
        let script = "for fd in /proc/$$/fd/*; do readlink $fd; done; true";
        let argv = ["sh", "-c", script].map(String::from);
        let run = |mode| {
            let policy = SandboxPolicy {
                mode,
                optional_ro_paths: crate::sandbox::system_optional_ro(false),
                rw_files: vec![crate::sandbox::dev_null()],
                ..SandboxPolicy::default()
            };
            let mut tree = crate::ProcessTree::spawn_direct(&crate::DirectCommand {
                argv: &argv,
                tool_path: Path::new("/bin/sh"),
                invoked: "sh",
                cwd: &dir,
                env: &std::collections::BTreeMap::new(),
                inherit: &[&passed],
                sandbox: Some(&policy),
                grants: None,
                stdio: crate::SupervisedStdio::PipedNullStdin,
            })
            .unwrap();
            let mut text = String::new();
            let mut stdout = tree.take_stdout().unwrap();
            stdout.read_to_string(&mut text).unwrap();
            assert!(tree.wait().unwrap().success());
            ["a", "b", "passed"].map(|name| {
                let path = dir.join(name);
                text.lines().any(|line| Path::new(line) == path)
            })
        };
        assert_eq!(run(SandboxMode::Require), [false, false, true]);
        assert_eq!(run(SandboxMode::Off), [true; 3], "unconfined");
        drop(left_open);
    }

    /// Whatever is decided, TCP is refused or the run is in its own network, unless the
    /// network is open.
    #[cfg(target_os = "linux")]
    #[test]
    fn ruleset_and_hook_go_together() {
        use crate::sandbox::LoopbackStep;
        let reasons = LoopbackStep::ALL.map(|step| Some(LoopbackError { step, errno: 1 }));
        for reason in reasons.into_iter().chain([None]) {
            let closed = NetState::Closed(ClosedNet::NoLocalTcp(reason));
            assert_eq!(net_rules(closed), (BIND_TCP | CONNECT_TCP, false));
        }
        let own = NetState::Closed(ClosedNet::OwnLoopback);
        assert_eq!(net_rules(own), (0, true));
        assert_eq!(net_rules(NetState::Unenforced), (0, false));

        let sh = Path::new("/bin/sh");
        for own_loopback in [false, true] {
            for network in [false, true] {
                let policy = SandboxPolicy {
                    own_loopback,
                    network,
                    ..SandboxPolicy::default()
                };
                for failed in [None, reasons[2]] {
                    let prepared = prepare_sandbox(&policy, None, sh, None, failed).unwrap();
                    let own = prepared.status().own_loopback();
                    assert_eq!(prepared.own_net.is_some(), own, "{policy:?}");
                    assert!(!own || own_loopback && !network && failed.is_none());
                    if !network {
                        assert!(prepared.status().net_enforced(), "{policy:?}");
                    }
                }
            }
        }
    }

    /// Start `python3 -c script` without a supervisor. Its status and exit code.
    #[cfg(target_os = "linux")]
    fn spawn_python(script: &str) -> (SandboxStatus, Option<i32>) {
        let policy = SandboxPolicy {
            mode: SandboxMode::Require,
            optional_ro_paths: crate::sandbox::system_optional_ro(false),
            rw_files: vec![crate::sandbox::dev_null()],
            own_loopback: true,
            ..SandboxPolicy::default()
        };
        let argv = ["python3", "-S", "-c", script].map(String::from);
        let mut tree = crate::ProcessTree::spawn_direct(&crate::DirectCommand {
            argv: &argv,
            tool_path: Path::new("/usr/bin/python3"),
            invoked: "python3",
            cwd: Path::new("/usr"),
            env: &std::collections::BTreeMap::new(),
            inherit: &[],
            sandbox: Some(&policy),
            grants: None,
            stdio: crate::SupervisedStdio::PipedNullStdin,
        })
        .unwrap();
        let code = tree.wait().unwrap().code();
        (tree.sandbox_status().clone(), code)
    }

    /// Exits with 0 when a server on loopback works, and with 5 when it is refused.
    #[cfg(target_os = "linux")]
    const SERVE: &str = "import socket, sys\n\
         server = socket.socket()\n\
         try: server.bind(('127.0.0.1', 0))\n\
         except PermissionError: sys.exit(5)\n\
         server.listen()\n\
         socket.create_connection(server.getsockname(), 5)\n\
         server.accept()";

    /// Runs again in a user namespace that `live_direct_start` makes, and does nothing
    /// in a normal test run.
    #[cfg(target_os = "linux")]
    #[test]
    fn helper_failed_start() {
        if std::env::var_os("XQUA_OS_NO_NAMESPACE").is_none() {
            return;
        }
        crate::sys::own_net::assume_good_probe();
        // The start fails, and the next one is refused by a new probe.
        for _ in 0..2 {
            let (status, code) = spawn_python(SERVE);
            let error = status.loopback_error().expect("reason");
            assert_eq!(error.step, crate::sandbox::LoopbackStep::Unshare);
            assert_eq!(error.errno, libc::ENOSPC);
            assert_eq!(code, Some(5), "{status:?}");
        }
        println!("closed twice");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_direct_start_has_its_own_loopback() {
        let (status, code) = spawn_python(SERVE);
        if let Some(error) = status.loopback_error() {
            assert!(std::env::var_os("CI").is_none(), "CI needs one: {error}");
            eprintln!("SKIP live_direct_start_has_its_own_loopback: {error}");
            assert_eq!(code, Some(5), "TCP is refused then");
            return;
        }
        assert!(status.own_loopback(), "{status:?}");
        assert_eq!(code, Some(0));

        // SAFETY: both always succeed.
        let (user, group) = unsafe { (libc::geteuid(), libc::getegid()) };
        let script = format!(
            "echo 0 > /proc/sys/user/max_net_namespaces && \
             exec unshare -U --map-user={user} --map-group={group} \"$0\" --exact --nocapture \
             sys::landlock::tests::helper_failed_start"
        );
        let out = Command::new("unshare")
            .args(["-Ur", "sh", "-c", &script])
            .arg(std::env::current_exe().unwrap())
            .env("XQUA_OS_NO_NAMESPACE", "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("closed twice"),
            "{out:?}"
        );
    }

    #[cfg(target_os = "linux")]
    fn spawn_status(tool: &Path, policy: &SandboxPolicy, args: &[&str]) -> i32 {
        let mut cmd = Command::new(tool);
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let prepared = prepare_sandbox(policy, None, tool, None, None).expect("prepare");
        prepared.install(&mut cmd);
        let mut child = cmd.spawn().expect("spawn");
        drop(prepared);
        child.wait().expect("wait").code().unwrap_or(1)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_private_pty_works_and_hides_host_pts() {
        if !crate::sys::own_net::pty_available() {
            assert!(std::env::var_os("CI").is_none(), "CI needs private pty");
            eprintln!("SKIP test_private_pty_works_and_hides_host_pts: userns/devpts unavailable");
            return;
        }
        let policy = SandboxPolicy {
            mode: SandboxMode::Require,
            optional_ro_paths: crate::sandbox::system_optional_ro(true),
            rw_files: vec![crate::sandbox::dev_null()],
            network: true,
            own_pty: true,
            ..SandboxPolicy::default()
        };
        let script = "import os, pty\n\
            before = sorted(os.listdir('/dev/pts'))\n\
            assert before == ['ptmx'], f'unexpected host pts visible: {before}'\n\
            m, s = pty.openpty()\n\
            os.write(m, b'ping\\n')\n\
            assert os.read(s, 5) == b'ping\\n'\n\
            after = sorted(os.listdir('/dev/pts'))\n\
            assert '0' in after and len(after) == 2, f'expected only 0 and ptmx: {after}'\n\
            os.close(s); os.close(m)";
        let argv = ["python3", "-S", "-c", script].map(String::from);
        let mut tree = crate::ProcessTree::spawn_direct(&crate::DirectCommand {
            argv: &argv,
            tool_path: Path::new("/usr/bin/python3"),
            invoked: "python3",
            cwd: Path::new("/usr"),
            env: &std::collections::BTreeMap::new(),
            inherit: &[],
            sandbox: Some(&policy),
            grants: None,
            stdio: crate::SupervisedStdio::PipedNullStdin,
        })
        .unwrap();
        let status = tree.wait().unwrap();
        assert!(status.success(), "private pty child failed: {status:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_rustc_policy_has_no_own_pty() {
        let policy = SandboxPolicy::default();
        assert!(!policy.own_pty);
        assert!(!policy.wants_own_pty());
        // Without own_pty, Landlock must refuse /dev/ptmx.
        let policy_require = SandboxPolicy {
            mode: SandboxMode::Require,
            optional_ro_paths: crate::sandbox::system_optional_ro(false),
            rw_files: vec![crate::sandbox::dev_null()],
            ..SandboxPolicy::default()
        };
        let code = spawn_status(
            Path::new("/usr/bin/python3"),
            &policy_require,
            &["-S", "-c", "open('/dev/ptmx', 'rb')"],
        );
        assert_ne!(code, 0, "/dev/ptmx must be denied when own_pty is false");
    }
}
