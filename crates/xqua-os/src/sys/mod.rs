//! Platform code. This is the only module tree allowed `unsafe`.

mod landlock;
#[cfg(target_os = "linux")]
mod own_net;
pub(crate) use landlock::grants_without_sandbox;
#[cfg(unix)]
pub(crate) use landlock::or_without_loopback;
pub(crate) mod seatbelt;
pub(crate) mod trace;
pub(crate) mod windows_sandbox;
pub use landlock::{
    PreparedSandbox, predict_status, prepare_sandbox, probe_landlock_abi, require_satisfiable,
};
pub use trace::probe_read_patch;
pub use windows_sandbox::WINDOWS_FALLBACK_LABEL;

/// Read `name` and remove it from this process, so that no child inherits it.
/// Call it only while the process has one thread.
#[allow(unsafe_code)]
pub fn take_env(name: &str) -> Option<std::ffi::OsString> {
    let value = std::env::var_os(name)?;
    // SAFETY: the caller runs on the only thread, so nothing reads the
    // environment at the same time.
    unsafe { std::env::remove_var(name) };
    Some(value)
}

/// Cross-platform symlink-safe file metadata with nanosecond timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStat {
    /// Device or volume serial identifier.
    pub dev: u64,
    /// Inode or NTFS file index.
    pub ino: u64,
    /// File byte size.
    pub size: u64,
    /// Last modification time in nanoseconds since the Unix epoch.
    pub mtime_ns: i128,
    /// Metadata change time in nanoseconds since the Unix epoch.
    pub ctime_ns: i128,
    /// True for a directory (never true for a symlink).
    pub is_dir: bool,
    /// True for a symlink or Windows reparse point.
    pub is_symlink: bool,
    /// Permission bits (`st_mode & 0o7777` on Unix, `0o644` on Windows).
    pub mode: u32,
}

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

#[cfg(target_os = "linux")]
pub(crate) mod watch_linux;
#[cfg(target_os = "linux")]
pub(crate) use watch_linux as watch;

#[cfg(target_os = "macos")]
pub(crate) mod watch_macos;
#[cfg(target_os = "macos")]
pub(crate) use watch_macos as watch;

#[cfg(windows)]
pub(crate) mod watch_windows;
#[cfg(windows)]
pub(crate) use watch_windows as watch;
#[cfg(windows)]
pub use watch_windows::{file_nlink, reflink_new};

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) mod watch_stub;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) use watch_stub as watch;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub use watch_stub::{file_nlink, reflink_new};

pub(crate) mod vsock;
