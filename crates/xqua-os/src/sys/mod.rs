//! Platform code. This is the only module tree allowed `unsafe`.

mod landlock;
pub(crate) mod seatbelt;
pub(crate) mod trace;
pub(crate) mod windows_sandbox;
pub use landlock::{
    PreparedSandbox, predict_status, prepare_sandbox, probe_landlock_abi, require_satisfiable,
};
pub use trace::probe_read_patch;
pub use windows_sandbox::WINDOWS_FALLBACK_LABEL;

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

pub(crate) mod vsock;
