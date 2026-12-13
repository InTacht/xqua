#![forbid(unsafe_code)]
//! The optional xqua daemon: a unix-socket scheduler front end.
//!
//! Liveness is an exclusive OS file lock on `<home>/run/xquad.lock`, never a
//! pid file; probes only try it shared, and daemons race for the separate
//! `<home>/run/xquad.instance.lock`, so a probe is never taken for a daemon. The socket is `<home>/run/xquad.sock` (0600 in a 0700 run dir).
//! Only the lock owner removes a stale socket.
//!
//! On non-unix platforms the daemon is unavailable and every entry point
//! returns `daemon.unsupported`; Windows is unverified on this host.

#[cfg(unix)]
mod client;
#[cfg(unix)]
mod proto;
#[cfg(unix)]
mod server;

#[cfg(not(unix))]
mod fallback;

#[cfg(unix)]
pub use client::{
    DaemonStatus, ensure, is_connection_error, is_running, status, stop, submit,
    submit_with_read_patch,
};
#[cfg(not(unix))]
pub use fallback::*;
#[cfg(unix)]
pub use proto::{
    Frame, FrameError, MAX_FRAME, PROTO_MAX, PROTO_MIN, Request, WireActionSpec, WireToolId,
    decode_hex, encode_hex, read_frame, write_frame,
};
#[cfg(unix)]
pub use server::{lock_path, serve, serve_in, socket_path};
/// The crate's stable failure codes are constructed with [`xqua_os::Error`].
pub use xqua_os::{Error, Result};
