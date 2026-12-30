#![deny(unsafe_code)]
//! The single OS seam for xqua.
//!
//! Every production crate takes a [`Host`] for file, clock, and fault work.
//! Real implementations live here; deterministic implementations live in the
//! dev-only `xqua-os-sim` crate, which is never a normal dependency.
//!
//! Platform-specific code (file locks, reflink, process groups, junctions) is
//! isolated under [`sys`] and is the only place allowed `unsafe`.

use std::{collections::BTreeMap, io, path::Path};

mod atomic;
mod boot;
mod error;
mod exposure;
mod fskind;
mod grants;
mod held_dir;
mod holder;
mod iostat;
mod ipc;
mod jobserver;
mod link;
mod lock;
mod memory;
mod mmap;
mod probe;
mod process;
mod quiet;
mod readpatch;
mod real;
mod sandbox;
mod seam;
mod self_exe;
mod sharing;
mod short;
mod sys;
mod trash;
mod vsock;
mod wal;
mod watch;

pub use atomic::{atomic_write, atomic_write_mode, mode_or, replace_unsynced};
pub use boot::{BootId, boot_id};
pub use error::{EXIT_HOME, EXIT_INVARIANT, EXIT_OK, EXIT_OPERATIONAL, EXIT_USAGE, Error, Result};
pub use exposure::{
    BRIDGE_STATE, DAEMON_SECRET, bridge_cache_path, create_private_file, erase_private_file,
    home_exposed, protect_home,
};
pub use fskind::{NETWORK_FS_TYPES, classify_mounts, fs_kind_real, is_network_fs};
pub use grants::{
    ConsentedPaths, GrantAccess, GrantContext, GrantSpec, MAX_GRANTS, PathGrant, PathGrants,
    UserHomes, path_lies_inside, user_homes,
};
pub use held_dir::HeldDir;
pub use holder::{LockHolder, lock_holder};
pub use iostat::{
    IoStats, io_stats, read_dir_counted, sync_dir_path, sync_handle, sync_handle_ordered,
    sync_handle_written,
};
pub use ipc::{IpcEndpoint, LocalIpcListener, LocalIpcStream, MAX_UNIX_SOCKET_PATH};
pub use jobserver::Jobserver;
pub use link::dir_link;
pub use lock::{
    DEFAULT_LOCK_TIMEOUT_NS, RankFloor, RankedFile, flock_excludes, held_ranks, lock, lock_file,
    lock_with, lock_with_stop, rank_floor, try_lock, try_lock_file, try_lock_with,
};
pub use memory::usable_memory;
pub use mmap::MappedBytes;
pub use probe::{
    TRUSTED_TOOLCHAINS_ENV, XQUA_SHIM_MARKER_PREFIX, XQUA_SHIM_MARKER_SUFFIX, exec_passthrough,
    is_xqua_shim_binary, spawn_probe, trusted_toolchain_dir,
};
pub use process::{
    DetachedChild, DirectCommand, ProcessTree, SupervisedCommand, SupervisedStdio, kill_pid,
    spawn_detached,
};
pub use quiet::{quiet_dir, quiet_file};
pub use readpatch::{
    MAX_TRACE_EVENTS_RAW, MAX_TRACE_PATH_BYTES, MAX_TRACE_PIPE_BYTES, RawTraceEvent, RawTraceKind,
    ReadPatchBackend, ReadPatchMode, ReadPatchProbe, ReadPatchStatus, TraceHandle, TraceOutcome,
    TraceRequest, TraceSetupErrorKind, probe_read_patch,
};
pub use real::{
    NoFailpoints, RealClock, RealFs, replace_file, replace_file_no_unprotect,
    simplify_windows_verbatim, sync_file_path, touch_mtime,
};
pub use sandbox::{
    ClosedNet, LoopbackError, LoopbackStep, NetState, SandboxBackend, SandboxMode, SandboxPolicy,
    SandboxStatus, dev_null, go_modcache_root, go_store_root, is_enforced_sandbox_label,
    is_wide_go_mount, js_nm_root, js_store_root, py_envs_root, py_store_root, reject_wide_go_mount,
    staged_scratch_root, system_optional_ro, toolchain_link_root, toolchain_root,
};
pub use seam::{
    Clock, DirEntry, Failpoints, Fault, FileMode, Fs, FsKind, Host, LockHandle, LockMode, Meta,
};
pub use self_exe::{SelfExe, self_command, self_exe};
pub use sharing::{
    DirLink, FsCaps, Sharing, copy_file_exclusive, is_single_link, nlink, probe, reflink_new,
    share_file, share_file_with_mode,
};
pub use short::short_path;
pub use sys::{
    FileStat, PreparedSandbox, WINDOWS_FALLBACK_LABEL, file_nlink, file_stat, inherit_in_child,
    install_termination_flag, kill_group, open_read_nonblocking, predict_status, prepare_sandbox,
    probe_landlock_abi, require_satisfiable, run_supervisor_if_requested, set_inheritable,
    stdout_closed, take_env, terminate_pid, termination_flag_installed, termination_requested,
};
pub use trash::trash;
pub use vsock::{
    HvVmId, PipedChild, VMADDR_CID_ANY, VMADDR_CID_HOST, VMADDR_CID_LOCAL, VMADDR_PORT_ANY,
    VsockAddr, VsockEndpoint, VsockListener, VsockStream, close_standard_io_for_daemon,
    spawn_piped_bridge,
};
pub use wal::{Commit, Deferred, WalFs, WriteAhead, barrier};
pub use watch::{
    DEFAULT_MAX_WATCH_DIRS, FsWatcher, OsWatcher, RescanReason, WatchEvent, WatchEventQueue,
    WatchOptions, WatchRootId, is_ignored_path, new_os_watcher, watch_backend_name,
};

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

/// Total size in bytes of the filesystem holding `path`.
pub fn total_bytes(path: &Path) -> io::Result<u64> {
    crate::sys::total_bytes(path)
}

/// Classify the real filesystem holding `path`.
pub fn fs_kind(path: &Path) -> io::Result<FsKind> {
    crate::sys::fs_kind_real(path)
}

/// Set by `xqua test` for the suites it runs, and for every tool of a JS, Python, or
/// Go command. An `xqua` that a test starts does not ask the machine what would
/// count as a read of the suite. Never part of a key.
pub const IN_SUITE_ENV: &str = "XQUA_IN_SUITE";

/// Whether a test suite of an `xqua test` started this process.
pub fn in_suite() -> bool {
    std::env::var_os(IN_SUITE_ENV).is_some()
}

/// Insert or replace `key` in `env`. On Windows, any existing keys matching
/// `key` ASCII-case-insensitively are removed first so `"Path"` and `"PATH"`
/// never collide in the same environment map.
pub fn env_upsert(env: &mut BTreeMap<String, String>, key: &str, val: String) {
    #[cfg(windows)]
    {
        env_upsert_ci(env, key, val);
    }
    #[cfg(not(windows))]
    {
        env.insert(key.to_string(), val);
    }
}

/// Look up `key` in `env` (ASCII case-insensitive on Windows, exact on Unix).
pub fn env_get<'a>(env: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    #[cfg(windows)]
    {
        env_get_ci(env, key)
    }
    #[cfg(not(windows))]
    {
        env.get(key).map(String::as_str)
    }
}

/// Remove `key` from `env` (ASCII case-insensitive on Windows, exact on Unix).
pub fn env_remove(env: &mut BTreeMap<String, String>, key: &str) -> Option<String> {
    #[cfg(windows)]
    {
        env_remove_ci(env, key)
    }
    #[cfg(not(windows))]
    {
        env.remove(key)
    }
}

#[cfg(any(windows, test))]
fn env_upsert_ci(env: &mut BTreeMap<String, String>, key: &str, val: String) {
    let matches: Vec<String> = env
        .keys()
        .filter(|existing| existing.eq_ignore_ascii_case(key))
        .cloned()
        .collect();
    for existing in matches {
        env.remove(&existing);
    }
    env.insert(key.to_string(), val);
}

#[cfg(any(windows, test))]
fn env_get_ci<'a>(env: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    if let Some(val) = env.get(key) {
        return Some(val.as_str());
    }
    env.iter()
        .find(|(existing, _)| existing.eq_ignore_ascii_case(key))
        .map(|(_, val)| val.as_str())
}

#[cfg(any(windows, test))]
fn env_remove_ci(env: &mut BTreeMap<String, String>, key: &str) -> Option<String> {
    let matches: Vec<String> = env
        .keys()
        .filter(|existing| existing.eq_ignore_ascii_case(key))
        .cloned()
        .collect();
    let mut removed = None;
    for existing in matches {
        let val = env.remove(&existing);
        if removed.is_none() || existing == key {
            removed = val;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_env_ci_helpers() {
        let mut env = BTreeMap::new();
        env.insert("Path".to_string(), "C:\\Windows".to_string());
        assert_eq!(env_get_ci(&env, "PATH"), Some("C:\\Windows"));
        env_upsert_ci(&mut env, "PATH", "C:\\Tools;C:\\Windows".to_string());
        assert_eq!(env.len(), 1);
        assert_eq!(
            env.get("PATH").map(String::as_str),
            Some("C:\\Tools;C:\\Windows")
        );
        assert!(!env.contains_key("Path"));
        assert_eq!(
            env_remove_ci(&mut env, "path").as_deref(),
            Some("C:\\Tools;C:\\Windows")
        );
        assert!(env.is_empty());
    }
}
