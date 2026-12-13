//! Non-unix stubs. The daemon protocol is implemented on unix only; macOS and
//! Windows are unverified on the build host.

use std::path::Path;

use xqua_build::{ActionSpec, ResultRecord, Stream};
use xqua_home::Home;
use xqua_os::{Error, Result};

/// Liveness state on a platform without the daemon.
#[derive(Clone, Debug, Default)]
pub struct DaemonStatus {
    /// Always false.
    pub running: bool,
    /// Empty.
    pub daemon_id: String,
    /// Zero.
    pub pid: u32,
    /// Zero.
    pub running_jobs: u32,
    /// Zero.
    pub queued: u32,
    /// Zero.
    pub max_jobs: u32,
}

/// The daemon is never running where it is not implemented.
pub fn is_running(_home: &Home) -> bool {
    false
}

/// The daemon cannot be started on this platform.
pub fn ensure(_home: &Home) -> Result<()> {
    Err(unsupported())
}

/// Always reports not running.
pub fn status(_home: &Home) -> Result<DaemonStatus> {
    Ok(DaemonStatus::default())
}

/// Nothing to stop.
pub fn stop(_home: &Home) -> Result<()> {
    Ok(())
}

/// Submission is unavailable.
#[allow(clippy::too_many_arguments)]
pub fn submit(
    _home: &Home,
    _spec: &ActionSpec,
    _workdir: &Path,
    _session: &str,
    _checkout: &str,
    _no_cache: bool,
    _sink: &mut dyn FnMut(Stream, &[u8]),
    _sandbox: Option<&xqua_os::SandboxPolicy>,
) -> Result<ResultRecord> {
    Err(unsupported())
}

/// Submission with explicit `read_patch` override is unavailable.
#[allow(clippy::too_many_arguments)]
pub fn submit_with_read_patch(
    _home: &Home,
    _spec: &ActionSpec,
    _workdir: &Path,
    _session: &str,
    _checkout: &str,
    _no_cache: bool,
    _sink: &mut dyn FnMut(Stream, &[u8]),
    _sandbox: Option<&xqua_os::SandboxPolicy>,
    _read_patch: Option<xqua_os::ReadPatchMode>,
) -> Result<ResultRecord> {
    Err(unsupported())
}

/// The daemon cannot serve on this platform.
pub fn serve() -> i32 {
    eprintln!("xquad: daemon.unsupported: the daemon runs on Unix only");
    xqua_os::EXIT_OPERATIONAL
}

/// Never a connection error on a platform without a daemon.
pub fn is_connection_error(_error: &Error) -> bool {
    false
}

fn unsupported() -> Error {
    Error::operational("daemon.unsupported", "the daemon runs on Unix only")
}
