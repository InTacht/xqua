#![deny(unsafe_code)]
//! The single OS seam for xqua.
//!
//! Every production crate takes a [`Host`] for file, clock, and fault work.
//! Real implementations live here; deterministic implementations live in the
//! dev-only `xqua-os-sim` crate, which is never a normal dependency.
//!
//! Platform-specific code (file locks, reflink, process groups, junctions) is
//! isolated under [`sys`] and is the only place allowed `unsafe`.

use std::{io, path::Path};

mod atomic;
mod error;
mod fskind;
mod iostat;
mod jobserver;
mod link;
mod lock;
mod probe;
mod process;
mod real;
mod sandbox;
mod seam;
mod sharing;
mod short;
mod sys;
mod trash;
mod wal;

pub use atomic::{atomic_write, atomic_write_mode, replace_unsynced};
pub use error::{EXIT_HOME, EXIT_INVARIANT, EXIT_OK, EXIT_OPERATIONAL, EXIT_USAGE, Error, Result};
pub use fskind::{NETWORK_FS_TYPES, classify_mounts, fs_kind_real, is_network_fs};
pub use iostat::{IoStats, io_stats, read_dir_counted, sync_dir_path, sync_handle};
pub use jobserver::Jobserver;
pub use link::dir_link;
pub use lock::{
    DEFAULT_LOCK_TIMEOUT_NS, RankFloor, RankedFile, flock_excludes, lock, lock_file, lock_with,
    rank_floor, try_lock, try_lock_file, try_lock_with,
};
pub use probe::spawn_probe;
pub use process::{ProcessTree, SupervisedCommand, kill_pid};
pub use real::{NoFailpoints, RealClock, RealFs};
pub use sandbox::{
    SandboxMode, SandboxPolicy, SandboxStatus, dev_null, system_optional_ro, toolchain_link_root,
    toolchain_root,
};
pub use seam::{
    Clock, DirEntry, Failpoints, Fault, FileMode, Fs, FsKind, Host, LockHandle, LockMode, Meta,
};
pub use sharing::{DirLink, FsCaps, Sharing, probe, share_file};
pub use short::short_path;
pub use sys::{
    PreparedSandbox, inherit_in_child, install_termination_flag, kill_group, predict_status,
    prepare_sandbox, probe_landlock_abi, require_satisfiable, run_supervisor_if_requested,
    set_inheritable, termination_requested,
};
pub use trash::trash;
pub use wal::{Commit, Deferred, WalFs, WriteAhead, barrier};

/// Sixteen random bytes from the OS.
pub fn random_16() -> io::Result<[u8; 16]> {
    crate::sys::random_16()
}

/// Sixteen random bytes as 32 lowercase hex characters.
pub fn random_16_hex() -> io::Result<String> {
    Ok(hex(&random_16()?))
}

/// Lowercase hex encoding. Kept local so xqua-os stays dependency free.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Bytes available on the real filesystem holding `path`, or `None` where the
/// platform is not measured.
pub fn free_bytes(path: &Path) -> io::Result<Option<u64>> {
    crate::sys::free_bytes(path)
}

/// Classify the real filesystem holding `path`.
pub fn fs_kind(path: &Path) -> io::Result<FsKind> {
    crate::sys::fs_kind_real(path)
}
