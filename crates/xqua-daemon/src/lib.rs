#![forbid(unsafe_code)]
//! The optional xqua daemon: a local-IPC scheduler front end.
//!
//! Liveness is an exclusive OS file lock on `<home>/run/xquad.lock`, never a
//! pid file; probes only try it shared, and daemons race for the separate
//! `<home>/run/xquad.instance.lock`, so a probe is never taken for a daemon.
//! On Unix the endpoint is `<home>/run/xquad.sock` (0600 in a 0700 run dir);
//! on Windows it is a single-user named pipe `\\.\pipe\xqua-d-<hash16>`.

mod access;
pub mod client;
pub mod hash_cache;
pub mod policy;
pub mod proto;
pub mod server;
pub mod watch;

pub use client::{
    DaemonAvailability, DaemonStatus, SubmitOptions, WatchClient, cancel_action, ensure,
    ensure_auto, ensure_auto_with_env, hash_files, is_connection_error, is_intel_fallback_error,
    is_running, query_intel, query_intel_with_env, status, stop, submit, submit_outcome,
    submit_with_read_patch, watch_register,
};
pub use policy::{
    DaemonPolicy, auto_start_policy, auto_start_policy_with, is_ci, is_ci_with, should_auto_start,
};
pub use proto::{
    CAP_WATCH_V1, CAP_WRITE_PATCH_V1, Frame, FrameError, MAX_FRAME, MAX_HASH_BATCH, PROTO_MAX,
    PROTO_MIN, Request, WireActionSpec, WireToolId, decode_hex, encode_hex, read_frame,
    read_frame_cancellable, write_frame,
};
#[cfg(unix)]
pub use server::socket_path;
pub use server::{endpoint, lock_path, serve, serve_in};
pub use watch::WatchServiceStats;
/// The crate's stable failure codes are constructed with [`xqua_os::Error`].
pub use xqua_os::{Error, Result};
