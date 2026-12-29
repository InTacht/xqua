//! The daemon client: policy-aware ensure, status, stop, cancel, and submit.

use std::{
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use xqua_build::{ActionSpec, CancelToken, Outcome, RUN_CANCELLED, ResultRecord, Stream};
use xqua_home::Home;
use xqua_os::{
    DetachedChild, Error, LocalIpcStream, LockMode, ReadPatchMode, Result, SandboxPolicy,
};

use crate::{
    access,
    policy::{DaemonPolicy, auto_start_policy_with},
    proto::{
        CAP_INTEL_V1, CAP_WATCH_V1, FrameError, MAX_HASH_BATCH, PROTO_MIN, WireActionSpec,
        read_frame, read_frame_cancellable, required_capability_for, write_frame,
    },
    server::{endpoint, lock_path},
    watch::WatchServiceStats,
};

/// The daemon's liveness and queue state.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DaemonStatus {
    /// True when the liveness lock is held.
    pub running: bool,
    /// Changes on every start.
    pub daemon_id: String,
    /// Daemon process version (`CARGO_PKG_VERSION`).
    pub version: String,
    /// Local IPC transport label (`unix-socket` or `named-pipe`).
    pub transport: String,
    /// Daemon process id.
    pub pid: u32,
    /// Running jobs.
    pub running_jobs: u32,
    /// Queued jobs.
    pub queued: u32,
    /// Job budget.
    pub max_jobs: u32,
    /// Configured idle timeout in seconds (`0` disables idle exit).
    pub idle_timeout_secs: u64,
    /// Seconds since the daemon was last active.
    pub idle_secs: u64,
    /// In-flight warm intel RPCs.
    pub active_intel: u32,
    /// Warm intel cache counters. Default when the daemon omits `intel`.
    pub intel: xqua_intel::WarmIntelStats,
    /// Watch service and warm hash cache counters when reported by the daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_watch: Option<WatchServiceStats>,
}

/// Outcome of policy-aware daemon readiness negotiation in [`ensure_auto`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaemonAvailability {
    /// Daemon is running with a matching version and ready for submissions.
    Ready,
    /// Policy forbade auto-start and no daemon is currently running.
    NotRunning,
    /// Disabled by `XQUA_NO_DAEMON` or `XQUA_DAEMON=0`.
    DisabledByEnv(&'static str),
    /// A different daemon version is actively running jobs; run locally.
    BusyVersionMismatch {
        /// Version string reported by the running daemon.
        running_version: String,
        /// Current CLI/library version.
        current_version: String,
    },
    /// Spawning or connecting failed; caller should fall back locally.
    SpawnFallback(String),
}

/// Submission options for [`submit_outcome`].
pub struct SubmitOptions<'a> {
    /// Absolute action root directory.
    pub workdir: &'a Path,
    /// Requesting session id.
    pub session: &'a str,
    /// Checkout label.
    pub checkout: &'a str,
    /// Ignore cached results.
    pub no_cache: bool,
    /// Optional sandbox policy override.
    pub sandbox: Option<&'a SandboxPolicy>,
    /// Optional `read_patch` mode override.
    pub read_patch: Option<ReadPatchMode>,
    /// Optional cancellation token checked during submission.
    pub cancel: Option<&'a CancelToken>,
}

struct WelcomeInfo {
    daemon_id: String,
    daemon_version: Option<String>,
    transport: String,
    idle_timeout_secs: u64,
    capabilities: Vec<String>,
}

impl WelcomeInfo {
    fn has_capability(&self, cap: &str) -> bool {
        self.capabilities.iter().any(|item| item == cap)
    }
}

enum VersionCheck {
    Matches,
    BusyMismatch { running_version: String },
    StoppedOld,
    Failed(String),
}

/// True when a daemon holds the liveness lock. Never trusts a pid file and
/// performs zero writes when `run/xquad.lock` does not exist.
pub fn is_running(home: &Home) -> bool {
    let lock = lock_path(home);
    if !lock.exists() {
        return false;
    }
    match xqua_os::try_lock(&lock, LockMode::Shared) {
        Ok(Some(file)) => {
            drop(file);
            false
        }
        Ok(None) => true,
        Err(_) => false,
    }
}

fn connect(home: &Home) -> Result<(LocalIpcStream, WelcomeInfo)> {
    let ep = endpoint(home)?;
    let mut stream = LocalIpcStream::connect(&ep).map_err(|error| {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            Error::operational(
                "daemon.peer_mismatch",
                format!("peer ownership mismatch on {}: {error}", ep.display_addr()),
            )
        } else {
            Error::operational(
                "daemon.connection",
                format!("could not connect to {}: {error}", ep.display_addr()),
            )
        }
    })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| Error::from_io("daemon.timeout", e))?;
    // Read after the connection exists: the daemon writes its secret before it
    // listens. Daemons before 0.10.2 have none and ignore the field.
    let hello = json!({
        "type": "hello",
        "v": 1,
        "client_version": env!("CARGO_PKG_VERSION"),
        "proto": PROTO_MIN,
        "access": access::read(home),
    });
    write_frame(&mut stream, &hello).map_err(connection)?;
    let welcome = read_frame(&mut stream).map_err(|_| connection_err("no welcome frame"))?;
    if welcome.get("type").and_then(Value::as_str) == Some("error") {
        return Err(frame_error(&welcome));
    }
    if welcome.get("type").and_then(Value::as_str) != Some("welcome") {
        return Err(connection_err("the first reply was not welcome"));
    }
    let min = welcome
        .get("proto_min")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let max = welcome
        .get("proto_max")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    if !(min..=max).contains(&PROTO_MIN) {
        return Err(Error::operational(
            "daemon.incompatible_protocol",
            format!("daemon supports {min}..={max}"),
        ));
    }
    let daemon_id = welcome
        .get("daemon_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let daemon_version = welcome
        .get("daemon_version")
        .and_then(Value::as_str)
        .map(str::to_string);
    let transport = welcome
        .get("transport")
        .and_then(Value::as_str)
        .unwrap_or_else(|| ep.transport_label())
        .to_string();
    let idle_timeout_secs = welcome
        .get("idle_timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let capabilities = welcome
        .get("capabilities")
        .and_then(Value::as_array)
        .map(|caps| {
            caps.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    Ok((
        stream,
        WelcomeInfo {
            daemon_id,
            daemon_version,
            transport,
            idle_timeout_secs,
            capabilities,
        },
    ))
}

/// Make sure a daemon is running, spawning `xquad` detached if needed, then
/// wait up to two seconds for it to accept a connection.
pub fn ensure(home: &Home) -> Result<()> {
    ensure_with(home, || spawn_daemon(home).map(Some))
}

pub(crate) fn ensure_with(
    home: &Home,
    mut spawn_fn: impl FnMut() -> Result<Option<DetachedChild>>,
) -> Result<()> {
    access::check_home(home)?;
    match connect(home) {
        Ok((mut stream, welcome)) => {
            if adopt_running_daemon(home, &mut stream, &welcome)? {
                return Ok(());
            }
        }
        Err(err)
            if matches!(
                err.code.as_str(),
                "daemon.peer_mismatch"
                    | "daemon.socket_path_too_long"
                    | "daemon.incompatible_protocol"
            ) =>
        {
            return Err(err);
        }
        Err(_) => {}
    }
    let mut spawned = false;
    let mut child: Option<DetachedChild> = None;
    if !is_running(home) {
        child = spawn_fn()?;
        spawned = true;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match connect(home) {
            Ok((mut stream, welcome)) => {
                if adopt_running_daemon(home, &mut stream, &welcome)? {
                    return Ok(());
                }
            }
            Err(err)
                if matches!(
                    err.code.as_str(),
                    "daemon.peer_mismatch"
                        | "daemon.socket_path_too_long"
                        | "daemon.incompatible_protocol"
                ) =>
            {
                return Err(err);
            }
            Err(_) => {}
        }
        if let Some(ref mut c) = child
            && let Ok(Some(exit)) = c.try_wait()
        {
            if !exit.success() {
                return Err(Error::operational(
                    "daemon.spawn",
                    format!("xquad exited early with status {exit}"),
                ));
            }
            child = None;
        }
        if !spawned && !is_running(home) {
            child = spawn_fn()?;
            spawned = true;
        }
        if Instant::now() >= deadline {
            return Err(Error::operational(
                "daemon.unreachable",
                "xquad did not accept a connection within 2 s",
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Ensure a daemon is ready according to environment/CI/config policy and
/// handle version adoption safely.
pub fn ensure_auto(home: &Home, config: &xqua_home::Config) -> DaemonAvailability {
    ensure_auto_with(
        home,
        config,
        |name| std::env::var(name).ok(),
        || spawn_daemon(home).map(Some),
    )
}

#[doc(hidden)]
pub fn ensure_auto_with_env(
    home: &Home,
    config: &xqua_home::Config,
    get_env: impl Fn(&str) -> Option<String>,
) -> DaemonAvailability {
    ensure_auto_with(home, config, get_env, || spawn_daemon(home).map(Some))
}

pub(crate) fn ensure_auto_with(
    home: &Home,
    config: &xqua_home::Config,
    get_env: impl Fn(&str) -> Option<String>,
    mut spawn_fn: impl FnMut() -> Result<Option<DetachedChild>>,
) -> DaemonAvailability {
    match auto_start_policy_with(config, get_env) {
        DaemonPolicy::DisabledByEnv { reason } => DaemonAvailability::DisabledByEnv(reason),
        _ if xqua_os::home_exposed(home.root()) => DaemonAvailability::NotRunning,
        DaemonPolicy::ConnectOnly { .. } => {
            if !is_running(home) {
                return DaemonAvailability::NotRunning;
            }
            match connect(home) {
                Ok((mut stream, welcome)) => {
                    match negotiate_version(home, &mut stream, &welcome, false, CAP_INTEL_V1) {
                        VersionCheck::Matches => DaemonAvailability::Ready,
                        VersionCheck::BusyMismatch { running_version } => {
                            DaemonAvailability::BusyVersionMismatch {
                                running_version,
                                current_version: env!("CARGO_PKG_VERSION").to_string(),
                            }
                        }
                        VersionCheck::StoppedOld => DaemonAvailability::NotRunning,
                        VersionCheck::Failed(msg) => DaemonAvailability::SpawnFallback(msg),
                    }
                }
                Err(err) => {
                    DaemonAvailability::SpawnFallback(format!("{}: {}", err.code, err.message))
                }
            }
        }
        DaemonPolicy::AutoStart => {
            match connect(home) {
                Ok((mut stream, welcome)) => {
                    match negotiate_version(home, &mut stream, &welcome, true, CAP_INTEL_V1) {
                        VersionCheck::Matches => return DaemonAvailability::Ready,
                        VersionCheck::BusyMismatch { running_version } => {
                            return DaemonAvailability::BusyVersionMismatch {
                                running_version,
                                current_version: env!("CARGO_PKG_VERSION").to_string(),
                            };
                        }
                        VersionCheck::StoppedOld => {}
                        VersionCheck::Failed(msg) => return DaemonAvailability::SpawnFallback(msg),
                    }
                }
                Err(err) if is_fatal_auto_connect_error(&err) => {
                    return DaemonAvailability::SpawnFallback(format!(
                        "{}: {}",
                        err.code, err.message
                    ));
                }
                Err(_) => {}
            }

            let mut spawned = false;
            let mut child: Option<DetachedChild> = None;
            if !is_running(home) {
                match spawn_fn() {
                    Ok(c) => {
                        child = c;
                        spawned = true;
                    }
                    Err(err) => {
                        return DaemonAvailability::SpawnFallback(format!(
                            "{}: {}",
                            err.code, err.message
                        ));
                    }
                }
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match connect(home) {
                    Ok((mut stream, welcome)) => {
                        match negotiate_version(home, &mut stream, &welcome, true, CAP_INTEL_V1) {
                            VersionCheck::Matches => return DaemonAvailability::Ready,
                            VersionCheck::BusyMismatch { running_version } => {
                                return DaemonAvailability::BusyVersionMismatch {
                                    running_version,
                                    current_version: env!("CARGO_PKG_VERSION").to_string(),
                                };
                            }
                            VersionCheck::StoppedOld => {}
                            VersionCheck::Failed(msg) => {
                                return DaemonAvailability::SpawnFallback(msg);
                            }
                        }
                    }
                    Err(err) if is_fatal_auto_connect_error(&err) => {
                        return DaemonAvailability::SpawnFallback(format!(
                            "{}: {}",
                            err.code, err.message
                        ));
                    }
                    Err(_) => {}
                }
                if let Some(ref mut c) = child
                    && let Ok(Some(exit)) = c.try_wait()
                {
                    if !exit.success() {
                        return DaemonAvailability::SpawnFallback(format!(
                            "daemon.spawn: xquad exited early with status {exit}"
                        ));
                    }
                    child = None;
                }
                if !spawned && !is_running(home) {
                    match spawn_fn() {
                        Ok(c) => {
                            child = c;
                            spawned = true;
                        }
                        Err(err) => {
                            return DaemonAvailability::SpawnFallback(format!(
                                "{}: {}",
                                err.code, err.message
                            ));
                        }
                    }
                }
                if Instant::now() >= deadline {
                    return DaemonAvailability::SpawnFallback(
                        "daemon.unreachable: xquad did not accept a connection within 2 s"
                            .to_string(),
                    );
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn is_fatal_auto_connect_error(err: &Error) -> bool {
    matches!(
        err.code.as_str(),
        "daemon.socket_path_too_long"
            | "daemon.pipe_squatted"
            | "daemon.peer_mismatch"
            | "daemon.incompatible_protocol"
    )
}

fn adopt_running_daemon(
    home: &Home,
    stream: &mut LocalIpcStream,
    welcome: &WelcomeInfo,
) -> Result<bool> {
    match negotiate_version(home, stream, welcome, true, CAP_INTEL_V1) {
        VersionCheck::Matches => Ok(true),
        VersionCheck::StoppedOld => Ok(false),
        VersionCheck::BusyMismatch { running_version } => Err(Error::operational(
            "daemon.version_mismatch",
            format!("running daemon {running_version} is busy"),
        )),
        VersionCheck::Failed(message) => Err(Error::operational("daemon.connection", message)),
    }
}

/// A running daemon is compatible only when its version matches and it
/// advertises `required`. Without `adopt` this never writes to the stream.
fn negotiate_version(
    home: &Home,
    stream: &mut LocalIpcStream,
    welcome: &WelcomeInfo,
    adopt: bool,
    required: &str,
) -> VersionCheck {
    let current = env!("CARGO_PKG_VERSION");
    let compatible =
        welcome.has_capability(required) && welcome.daemon_version.as_deref() == Some(current);
    if compatible {
        return VersionCheck::Matches;
    }
    if !adopt {
        let running_version = welcome
            .daemon_version
            .clone()
            .unwrap_or_else(|| "pre-0.5.0".to_string());
        return VersionCheck::BusyMismatch { running_version };
    }
    match welcome.daemon_version.as_deref() {
        Some(running_version) => {
            if write_frame(stream, &json!({"type": "shutdown", "if_idle": true})).is_err() {
                if !is_running(home) {
                    return VersionCheck::StoppedOld;
                }
                return VersionCheck::Failed(
                    "daemon.connection: failed to send idle shutdown".to_string(),
                );
            }
            let reply = match read_frame(stream) {
                Ok(frame) => frame,
                Err(_) => {
                    if !is_running(home) {
                        return VersionCheck::StoppedOld;
                    }
                    return VersionCheck::Failed(
                        "daemon.connection: no shutdown reply".to_string(),
                    );
                }
            };
            if reply.get("type").and_then(Value::as_str) == Some("error") {
                let err = frame_error(&reply);
                return VersionCheck::Failed(format!("{}: {}", err.code, err.message));
            }
            let stopped = reply
                .get("stopped")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if !stopped {
                return VersionCheck::BusyMismatch {
                    running_version: running_version.to_string(),
                };
            }
            wait_for_lock_release(home)
        }
        None => {
            // Pre-v0.5.0 daemons ignore `if_idle`, so inspect status first and
            // only request shutdown when running == 0 && queued == 0.
            if write_frame(stream, &json!({"type": "status"})).is_err() {
                if !is_running(home) {
                    return VersionCheck::StoppedOld;
                }
                return VersionCheck::Failed(
                    "daemon.connection: failed to query pre-v0.5.0 daemon status".to_string(),
                );
            }
            let status_reply = match read_frame(stream) {
                Ok(frame) => frame,
                Err(_) => {
                    if !is_running(home) {
                        return VersionCheck::StoppedOld;
                    }
                    return VersionCheck::Failed(
                        "daemon.connection: no status reply from pre-v0.5.0 daemon".to_string(),
                    );
                }
            };
            if status_reply.get("type").and_then(Value::as_str) == Some("error") {
                let err = frame_error(&status_reply);
                return VersionCheck::Failed(format!("{}: {}", err.code, err.message));
            }
            let running = status_reply
                .get("running")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let queued = status_reply
                .get("queued")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if running > 0 || queued > 0 {
                return VersionCheck::BusyMismatch {
                    running_version: "pre-0.5.0".to_string(),
                };
            }
            let _ = write_frame(stream, &json!({"type": "shutdown"}));
            let _ = read_frame(stream);
            wait_for_lock_release(home)
        }
    }
}

fn wait_for_lock_release(home: &Home) -> VersionCheck {
    let deadline = Instant::now() + Duration::from_secs(2);
    while is_running(home) {
        if Instant::now() >= deadline {
            return VersionCheck::Failed(
                "daemon.stop_timeout: the daemon did not release its lock within 2 s".to_string(),
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    VersionCheck::StoppedOld
}

/// Report the daemon status. A free liveness lock reports `running = false`.
pub fn status(home: &Home) -> Result<DaemonStatus> {
    if !is_running(home) {
        return Ok(DaemonStatus::default());
    }
    // An idle-reaping or shutting-down daemon drops its listener before
    // releasing `xquad.lock` (<= 500ms connection drain, longer on a busy
    // machine), and a starting one takes the lock before it listens. Try again
    // until the lock is free or the daemon answers, before reporting
    // `daemon.connection`.
    let deadline = Instant::now() + Duration::from_secs(3);
    let (mut stream, welcome) = loop {
        match connect(home) {
            Ok(pair) => break pair,
            Err(err) if is_connection_error(&err) => {
                if !is_running(home) {
                    return Ok(DaemonStatus::default());
                }
                if Instant::now() >= deadline {
                    return Err(err);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => return Err(err),
        }
    };
    if let Err(err) = write_frame(&mut stream, &json!({"type": "status"})).map_err(operational) {
        if !is_running(home) {
            return Ok(DaemonStatus::default());
        }
        return Err(err);
    }
    let frame = match read_frame(&mut stream).map_err(|_| connection_err("no status frame")) {
        Ok(frame) => frame,
        Err(err) => {
            if !is_running(home) {
                return Ok(DaemonStatus::default());
            }
            return Err(err);
        }
    };
    if frame.get("type").and_then(Value::as_str) == Some("error") {
        return Err(frame_error(&frame));
    }
    let version = frame
        .get("daemon_version")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or(welcome.daemon_version)
        .unwrap_or_default();
    let transport = frame
        .get("transport")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or(welcome.transport);
    let idle_timeout_secs = frame
        .get("idle_timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(welcome.idle_timeout_secs);
    let intel = frame
        .get("intel")
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default();
    let active_watch = frame
        .get("watch")
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok());
    Ok(DaemonStatus {
        running: true,
        daemon_id: welcome.daemon_id,
        version,
        transport,
        pid: frame.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32,
        running_jobs: frame.get("running").and_then(Value::as_u64).unwrap_or(0) as u32,
        queued: frame.get("queued").and_then(Value::as_u64).unwrap_or(0) as u32,
        max_jobs: frame.get("max_jobs").and_then(Value::as_u64).unwrap_or(0) as u32,
        idle_timeout_secs,
        idle_secs: frame.get("idle_secs").and_then(Value::as_u64).unwrap_or(0),
        active_intel: frame
            .get("active_intel")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32,
        intel,
        active_watch,
    })
}

/// Ask the daemon to shut down and wait for its lock to be released.
pub fn stop(home: &Home) -> Result<()> {
    if !is_running(home) {
        return Ok(());
    }
    if let Ok((mut stream, _)) = connect(home) {
        let _ = write_frame(&mut stream, &json!({"type": "shutdown"}));
        let _ = read_frame(&mut stream);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while is_running(home) {
        if Instant::now() >= deadline {
            return Err(Error::operational(
                "daemon.stop_timeout",
                "the daemon did not release its lock within 2 s",
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

/// Request cancellation of an in-flight or queued action by key.
pub fn cancel_action(home: &Home, key: &str) -> Result<()> {
    let (mut stream, _) = connect(home)?;
    write_frame(&mut stream, &json!({"type": "cancel_action", "key": key})).map_err(connection)?;
    let reply = read_frame(&mut stream).map_err(|_| connection_err("no cancel reply"))?;
    if reply.get("type").and_then(Value::as_str) == Some("error") {
        return Err(frame_error(&reply));
    }
    Ok(())
}

fn submit_frame(spec: &ActionSpec, opts: &SubmitOptions<'_>) -> Value {
    let wire = WireActionSpec::from(spec);
    let mut frame = json!({
        "type": "submit_action",
        "spec": wire,
        "workdir": opts.workdir.to_string_lossy(),
        "session": opts.session,
        "checkout": opts.checkout,
        "no_cache": opts.no_cache,
    });
    if let Some(policy) = opts.sandbox {
        frame["sandbox"] = crate::proto::sandbox_value(policy);
    }
    if let Some(mode) = opts.read_patch {
        frame["read_patch"] = Value::String(mode.as_str().to_string());
    }
    frame
}

/// Submit one action and stream its output through `sink` until the result,
/// preserving replay vs execution outcome and supporting [`CancelToken`].
pub fn submit_outcome(
    home: &Home,
    spec: &ActionSpec,
    opts: &SubmitOptions<'_>,
    sink: &mut dyn FnMut(Stream, &[u8]),
) -> Result<Outcome> {
    if opts.cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(Error::operational(
            RUN_CANCELLED,
            "action cancelled before submission",
        ));
    }
    // Nothing was submitted yet, so a refusal lets the caller run the action.
    let (mut stream, _) = connect(home).map_err(|error| match error.code.as_str() {
        "daemon.peer_mismatch" => connection_err(&error.message),
        _ => error,
    })?;
    let read_timeout = if opts.cancel.is_some() {
        Duration::from_millis(50)
    } else {
        Duration::from_secs(3600)
    };
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(|e| Error::from_io("daemon.timeout", e))?;
    write_frame(&mut stream, &submit_frame(spec, opts)).map_err(connection)?;

    let mut action_key: Option<String> = None;
    let mut cancel_sent_at: Option<Instant> = None;

    loop {
        if let Some(started) = cancel_sent_at
            && started.elapsed() >= Duration::from_secs(3)
        {
            return Err(Error::operational(
                RUN_CANCELLED,
                "action cancelled; daemon did not deliver result within 3 s",
            ));
        }

        let reply = match opts.cancel {
            Some(token) => read_frame_cancellable(&mut stream, || {
                if let Some(started) = cancel_sent_at {
                    if started.elapsed() >= Duration::from_secs(3) {
                        return Err(Error::operational(RUN_CANCELLED, "cancel drain timed out"));
                    }
                    return Ok(());
                }
                if token.is_cancelled() {
                    if let Some(key) = action_key.as_deref() {
                        cancel_sent_at = Some(Instant::now());
                        let _ = cancel_action(home, key);
                        return Ok(());
                    }
                    return Err(Error::operational(RUN_CANCELLED, "action cancelled"));
                }
                Ok(())
            }),
            None => read_frame(&mut stream),
        };

        let reply = match reply {
            Ok(frame) => frame,
            Err(FrameError::Cancelled) => {
                return Err(Error::operational(RUN_CANCELLED, "action cancelled"));
            }
            Err(_) => return Err(connection_err("the daemon closed")),
        };

        match reply.get("type").and_then(Value::as_str) {
            Some("queued") | Some("attached") => {
                if action_key.is_none() {
                    action_key = reply.get("key").and_then(Value::as_str).map(str::to_string);
                }
                if cancel_sent_at.is_none()
                    && opts.cancel.is_some_and(CancelToken::is_cancelled)
                    && let Some(key) = action_key.as_deref()
                {
                    cancel_sent_at = Some(Instant::now());
                    let _ = cancel_action(home, key);
                }
            }
            Some("stdout") => {
                if let Some(bytes) = chunk_bytes(&reply) {
                    sink(Stream::Stdout, &bytes);
                }
            }
            Some("stderr") => {
                if let Some(bytes) = chunk_bytes(&reply) {
                    sink(Stream::Stderr, &bytes);
                }
            }
            Some("result") => {
                let record = reply.get("record").cloned().ok_or_else(|| {
                    Error::operational("daemon.protocol", "result frame has no record")
                })?;
                let record: ResultRecord = serde_json::from_value(record)
                    .map_err(|e| Error::operational("daemon.protocol", e.to_string()))?;
                let replayed = reply
                    .get("replayed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                return Ok(if replayed && record.outcome.is_replayable() {
                    Outcome::Replayed(record)
                } else {
                    Outcome::Executed(record)
                });
            }
            Some("error") => return Err(frame_error(&reply)),
            Some(_) => {}
            None => {
                return Err(Error::operational("daemon.protocol", "a frame had no type"));
            }
        }
    }
}

/// Submit one action and stream its output through `sink` until the result.
#[allow(clippy::too_many_arguments)]
pub fn submit(
    home: &Home,
    spec: &ActionSpec,
    workdir: &Path,
    session: &str,
    checkout: &str,
    no_cache: bool,
    sink: &mut dyn FnMut(Stream, &[u8]),
    sandbox: Option<&SandboxPolicy>,
) -> Result<ResultRecord> {
    submit_with_read_patch(
        home, spec, workdir, session, checkout, no_cache, sink, sandbox, None,
    )
}

/// Submit one action with an optional `read_patch` mode override and stream its
/// output through `sink` until the result.
#[allow(clippy::too_many_arguments)]
pub fn submit_with_read_patch(
    home: &Home,
    spec: &ActionSpec,
    workdir: &Path,
    session: &str,
    checkout: &str,
    no_cache: bool,
    sink: &mut dyn FnMut(Stream, &[u8]),
    sandbox: Option<&SandboxPolicy>,
    read_patch: Option<ReadPatchMode>,
) -> Result<ResultRecord> {
    let opts = SubmitOptions {
        workdir,
        session,
        checkout,
        no_cache,
        sandbox,
        read_patch,
        cancel: None,
    };
    match submit_outcome(home, spec, &opts, sink)? {
        Outcome::Replayed(record)
        | Outcome::RemoteReplayed { record, .. }
        | Outcome::Executed(record) => Ok(record),
    }
}

fn spawn_daemon(home: &Home) -> Result<DetachedChild> {
    let (binary, args) = daemon_command_spec().ok_or_else(|| {
        Error::operational(
            "daemon.missing_binary",
            "could not resolve xquad or xqua executable path",
        )
    })?;
    let itself = xqua_os::self_exe().startup_path() == Some(binary.as_path());
    let mut command = if itself {
        xqua_os::self_command().map_err(|e| Error::from_io("daemon.spawn", e))?
    } else {
        Command::new(&binary)
    };
    command.args(args).env("XQUA_HOME", home.root());
    xqua_os::spawn_detached(&mut command).map_err(|e| {
        Error::operational(
            "daemon.spawn",
            format!("could not start {}: {e}", binary.display()),
        )
    })
}

fn daemon_command_spec() -> Option<(PathBuf, &'static [&'static str])> {
    if let Some(path) = std::env::var_os("XQUA_XQUAD") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some((path, &[]));
        }
    }
    let current = xqua_os::self_exe().startup_path()?.to_path_buf();
    // Linux names a binary that is already gone at the start `xqua (deleted)`.
    let is_xqua_cli = current
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|stem| stem.trim_end_matches(" (deleted)"))
        .is_some_and(|stem| stem.eq_ignore_ascii_case("xqua"));
    if is_xqua_cli {
        return Some((current, &["--xqua-internal-daemon"]));
    }
    if let Some(dir) = current.parent() {
        #[cfg(windows)]
        let names = ["xquad.exe", "xquad"];
        #[cfg(not(windows))]
        let names = ["xquad", "xquad.exe"];
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some((candidate, &[]));
            }
        }
    }
    Some((current, &["--xqua-internal-daemon"]))
}

/// Decode a raw output frame. The daemon sends hex so that invalid UTF-8 and
/// multi-byte characters split across reads arrive byte for byte.
fn chunk_bytes(frame: &Value) -> Option<Vec<u8>> {
    let text = frame.get("data_hex").and_then(Value::as_str)?;
    crate::proto::decode_hex(text)
}

fn frame_error(frame: &Value) -> Error {
    let code = frame
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("daemon.error");
    let message = frame
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("daemon error");
    let exit = frame
        .get("exit")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(xqua_os::EXIT_OPERATIONAL);
    Error::new(code, exit, message)
}

fn connection(error: std::io::Error) -> Error {
    connection_err(&error.to_string())
}

fn connection_err(message: &str) -> Error {
    Error::operational("daemon.connection", message)
}

fn operational(error: std::io::Error) -> Error {
    Error::operational("daemon.connection", error.to_string())
}

/// True when an error means the daemon connection failed and a local fallback
/// is allowed.
pub fn is_connection_error(error: &Error) -> bool {
    error.code == "daemon.connection" || error.code == "daemon.unreachable"
}

/// Persistent local-IPC client for daemon watch registration and batched warm
/// file hashing (`CAP_WATCH_V1`).
pub struct WatchClient {
    stream: LocalIpcStream,
}

impl WatchClient {
    /// Connect to a running daemon and verify it advertises [`CAP_WATCH_V1`].
    pub fn connect(home: &Home) -> Result<Self> {
        let (stream, welcome) = connect(home)?;
        if !welcome.has_capability(CAP_WATCH_V1) {
            return Err(Error::operational(
                "daemon.incompatible_protocol",
                "daemon does not advertise watch_v1 capability",
            ));
        }
        Ok(Self { stream })
    }

    /// Register `workdir` with the daemon watch service.
    pub fn register(&mut self, workdir: &Path) -> Result<WatchServiceStats> {
        let frame = json!({
            "type": "watch_register",
            "workdir": workdir.to_string_lossy(),
        });
        write_frame(&mut self.stream, &frame).map_err(connection)?;
        let reply = read_watch_reply(&mut self.stream)?;
        if reply.get("type").and_then(Value::as_str) != Some("watch_registered") {
            return Err(connection_err("unexpected watch_register reply"));
        }
        let stats = reply
            .get("watch")
            .cloned()
            .ok_or_else(|| connection_err("watch_registered missing watch stats"))?;
        serde_json::from_value(stats).map_err(|_| connection_err("invalid watch stats"))
    }

    /// Hash `paths` for `workdir` via the daemon warm hash cache, chunking
    /// requests larger than [`MAX_HASH_BATCH`].
    pub fn hash_files(&mut self, workdir: &Path, paths: &[PathBuf]) -> Result<Vec<Option<String>>> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let workdir_str = workdir.to_string_lossy().into_owned();
        let mut out = Vec::with_capacity(paths.len());
        for chunk in paths.chunks(MAX_HASH_BATCH) {
            let chunk_paths: Vec<String> = chunk
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let frame = json!({
                "type": "watch_hash_files",
                "workdir": workdir_str,
                "paths": chunk_paths,
            });
            write_frame(&mut self.stream, &frame).map_err(connection)?;
            let reply = read_watch_reply(&mut self.stream)?;
            if reply.get("type").and_then(Value::as_str) != Some("watch_hashes") {
                return Err(connection_err("unexpected watch_hash_files reply"));
            }
            let hashes_val = reply
                .get("hashes")
                .cloned()
                .ok_or_else(|| connection_err("watch_hashes missing hashes"))?;
            let batch: Vec<Option<String>> = serde_json::from_value(hashes_val)
                .map_err(|_| connection_err("invalid watch_hashes payload"))?;
            if batch.len() != chunk.len() {
                return Err(connection_err("watch_hashes length mismatch"));
            }
            out.extend(batch);
        }
        Ok(out)
    }
}

fn read_watch_reply(stream: &mut LocalIpcStream) -> Result<Value> {
    let reply = read_frame(stream).map_err(|err| match err {
        FrameError::TooLarge => {
            Error::operational("daemon.frame_too_large", "watch reply exceeds 8 MiB")
        }
        FrameError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::TimedOut => {
            Error::operational("daemon.timeout", "timed out waiting for watch reply")
        }
        FrameError::Eof | FrameError::Io(_) | FrameError::Invalid | FrameError::Cancelled => {
            connection_err("invalid or closed watch reply")
        }
    })?;
    if reply.get("type").and_then(Value::as_str) == Some("error") {
        return Err(frame_error(&reply));
    }
    Ok(reply)
}

/// Connect to a running daemon and register `workdir` for watching.
pub fn watch_register(home: &Home, workdir: &Path) -> Result<WatchServiceStats> {
    WatchClient::connect(home)?.register(workdir)
}

/// Connect to a running daemon and hash `paths` for `workdir` in bounded batches.
pub fn hash_files(home: &Home, workdir: &Path, paths: &[PathBuf]) -> Result<Vec<Option<String>>> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    WatchClient::connect(home)?.hash_files(workdir, paths)
}

/// True when an intel RPC failure should fall back to in-process `xqua-intel`.
pub fn is_intel_fallback_error(error: &Error) -> bool {
    matches!(
        error.code.as_str(),
        "daemon.connection"
            | "daemon.unreachable"
            | "daemon.frame_too_large"
            | "daemon.unknown_frame"
            | "daemon.intel_busy"
            | "daemon.shutting_down"
    )
}

/// Query a compatible warm daemon. `Ok(None)` means the caller should run
/// in-process `xqua-intel`. Domain errors are returned verbatim.
///
/// A compatible daemon is used on the same stream that completed the
/// handshake and advertises [`required_capability_for`] `req`. `ConnectOnly`
/// (`allow_auto_start == false`, CI, or `[daemon].enabled = false`) never sends
/// `shutdown { if_idle: true }`, so a running daemon lacking the capability
/// yields `Ok(None)`.
pub fn query_intel(
    home: &Home,
    config: &xqua_home::Config,
    allow_auto_start: bool,
    req: &xqua_intel::IntelRpcRequest,
) -> Result<Option<xqua_intel::IntelRpcResponse>> {
    query_intel_with(
        home,
        config,
        allow_auto_start,
        req,
        |name| std::env::var(name).ok(),
        || spawn_daemon(home).map(Some),
    )
}

#[doc(hidden)]
pub fn query_intel_with_env(
    home: &Home,
    config: &xqua_home::Config,
    allow_auto_start: bool,
    req: &xqua_intel::IntelRpcRequest,
    get_env: impl Fn(&str) -> Option<String>,
) -> Result<Option<xqua_intel::IntelRpcResponse>> {
    query_intel_with(home, config, allow_auto_start, req, get_env, || {
        spawn_daemon(home).map(Some)
    })
}

fn query_intel_with(
    home: &Home,
    config: &xqua_home::Config,
    allow_auto_start: bool,
    req: &xqua_intel::IntelRpcRequest,
    get_env: impl Fn(&str) -> Option<String>,
    spawn_fn: impl FnMut() -> Result<Option<DetachedChild>>,
) -> Result<Option<xqua_intel::IntelRpcResponse>> {
    let required = required_capability_for(req);
    let Some(mut stream) =
        open_intel_stream(home, config, allow_auto_start, required, get_env, spawn_fn)?
    else {
        return Ok(None);
    };
    if stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .is_err()
    {
        return Ok(None);
    }
    let frame = json!({"type": "intel_query", "request": req});
    // `InvalidData` is the over-8-MiB request cap. `BrokenPipe` and every other
    // write error are connection failures. All of them fall back in-process.
    if write_frame(&mut stream, &frame).is_err() {
        return Ok(None);
    }
    let reply = match read_frame(&mut stream) {
        Ok(frame) => frame,
        Err(
            FrameError::TooLarge
            | FrameError::Eof
            | FrameError::Io(_)
            | FrameError::Invalid
            | FrameError::Cancelled,
        ) => return Ok(None),
    };
    match reply.get("type").and_then(Value::as_str) {
        Some("intel_result") => {
            let Some(value) = reply.get("response").cloned() else {
                return Ok(None);
            };
            match serde_json::from_value(value) {
                Ok(response) => Ok(Some(response)),
                Err(_) => Ok(None),
            }
        }
        Some("error") => {
            let err = frame_error(&reply);
            if is_intel_fallback_error(&err) {
                Ok(None)
            } else {
                Err(err)
            }
        }
        _ => Ok(None),
    }
}

enum StreamAttempt {
    Ready(LocalIpcStream),
    GiveUp,
    Replace,
}

fn open_intel_stream(
    home: &Home,
    config: &xqua_home::Config,
    allow_auto_start: bool,
    required: &str,
    get_env: impl Fn(&str) -> Option<String>,
    mut spawn_fn: impl FnMut() -> Result<Option<DetachedChild>>,
) -> Result<Option<LocalIpcStream>> {
    let policy = auto_start_policy_with(config, get_env);
    if matches!(policy, DaemonPolicy::DisabledByEnv { .. }) || xqua_os::home_exposed(home.root()) {
        return Ok(None);
    }
    let adopt = allow_auto_start && matches!(policy, DaemonPolicy::AutoStart);
    match classify_stream(home, adopt, required) {
        StreamAttempt::Ready(stream) => return Ok(Some(stream)),
        StreamAttempt::GiveUp => return Ok(None),
        StreamAttempt::Replace => {}
    }
    if !adopt {
        return Ok(None);
    }
    let mut spawned = false;
    let mut child: Option<DetachedChild> = None;
    if !is_running(home) {
        match spawn_fn() {
            Ok(proc) => {
                child = proc;
                spawned = true;
            }
            Err(_) => return Ok(None),
        }
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match classify_stream(home, true, required) {
            StreamAttempt::Ready(stream) => return Ok(Some(stream)),
            StreamAttempt::GiveUp => return Ok(None),
            StreamAttempt::Replace => {}
        }
        if let Some(ref mut running) = child
            && let Ok(Some(exit)) = running.try_wait()
        {
            if !exit.success() {
                return Ok(None);
            }
            child = None;
        }
        if !spawned && !is_running(home) {
            match spawn_fn() {
                Ok(proc) => {
                    child = proc;
                    spawned = true;
                }
                Err(_) => return Ok(None),
            }
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn classify_stream(home: &Home, adopt: bool, required: &str) -> StreamAttempt {
    if !adopt && !is_running(home) {
        return StreamAttempt::GiveUp;
    }
    match connect(home) {
        Ok((mut stream, welcome)) => {
            match negotiate_version(home, &mut stream, &welcome, adopt, required) {
                VersionCheck::Matches => StreamAttempt::Ready(stream),
                VersionCheck::BusyMismatch { .. } | VersionCheck::Failed(_) => {
                    StreamAttempt::GiveUp
                }
                VersionCheck::StoppedOld => StreamAttempt::Replace,
            }
        }
        Err(err) if is_fatal_auto_connect_error(&err) => StreamAttempt::GiveUp,
        Err(_) => {
            if adopt {
                StreamAttempt::Replace
            } else {
                StreamAttempt::GiveUp
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread,
    };

    use xqua_home::MapEnv;
    use xqua_os::{Host, LocalIpcListener};

    use super::*;

    fn test_home(tag: &str) -> (PathBuf, Home) {
        let dir = xqua_test_support::scratch(&format!("client-unit-{tag}"));
        let home_dir = dir.join("home");
        std::fs::create_dir_all(&home_dir).expect("home dir");
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let host = Host::real();
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure(&host).expect("ensure");
        (dir, home)
    }

    fn spawn_mock_daemon(
        home: &Home,
        welcome: Value,
        status_running: u64,
        status_queued: u64,
        stopped_on_shutdown: bool,
    ) -> (Arc<AtomicBool>, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let ep = endpoint(home).expect("ep");
        #[cfg(unix)]
        if let xqua_os::IpcEndpoint::UnixSocket(ref p) = ep {
            let _ = std::fs::remove_file(p);
        }
        let mut listener = LocalIpcListener::bind(&ep).expect("bind");
        let lock = xqua_os::try_lock(&lock_path(home), LockMode::Exclusive)
            .expect("try_lock")
            .expect("lock free");
        let saw_shutdown = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let saw_shutdown_clone = Arc::clone(&saw_shutdown);
        let stop_clone = Arc::clone(&stop_flag);

        let handle = thread::spawn(move || {
            let _lock = lock;
            while !stop_clone.load(Ordering::SeqCst) {
                match listener.accept_timeout(Duration::from_millis(20)) {
                    Ok(Some(mut stream)) => {
                        let _hello = read_frame(&mut stream).expect("hello");
                        write_frame(&mut stream, &welcome).expect("welcome");
                        while let Ok(req) = read_frame(&mut stream) {
                            match req.get("type").and_then(Value::as_str) {
                                Some("status") => {
                                    let _ = write_frame(
                                        &mut stream,
                                        &json!({
                                            "type": "status",
                                            "daemon_id": "mock",
                                            "pid": 1,
                                            "running": status_running,
                                            "queued": status_queued,
                                            "max_jobs": 4
                                        }),
                                    );
                                }
                                Some("shutdown") => {
                                    saw_shutdown_clone.store(true, Ordering::SeqCst);
                                    let _ = write_frame(
                                        &mut stream,
                                        &json!({
                                            "type": "status",
                                            "daemon_id": "mock",
                                            "pid": 1,
                                            "running": status_running,
                                            "queued": status_queued,
                                            "max_jobs": 4,
                                            "stopped": stopped_on_shutdown
                                        }),
                                    );
                                    if stopped_on_shutdown {
                                        stop_clone.store(true, Ordering::SeqCst);
                                        break;
                                    }
                                }
                                _ => break,
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
            drop(listener);
            drop(_lock);
        });
        (saw_shutdown, stop_flag, handle)
    }

    #[test]
    fn test_is_running_zero_write_when_lock_absent() {
        let dir = xqua_test_support::scratch("client-zero-write");
        let home_dir = dir.join("home");
        std::fs::create_dir_all(home_dir.join("run")).expect("run");
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let host = Host::real();
        let home = Home::resolve(&env, &host).expect("resolve");
        assert!(!lock_path(&home).exists());
        assert!(!is_running(&home));
        assert!(
            !lock_path(&home).exists(),
            "is_running must not create lock"
        );
    }

    /// Actions with path grants never reach the daemon, so its request has no place
    /// for them.
    #[test]
    fn test_submit_frame_has_no_path_grants() {
        let spec = ActionSpec {
            tool: xqua_build::ToolId {
                invoked: "true".into(),
                tool_path: "/bin/true".into(),
                file_hash: String::new(),
                version_hash: String::new(),
            },
            argv: vec!["true".into()],
            cwd: xqua_build::RelPath::parse(".").unwrap(),
            inputs: Default::default(),
            env: Default::default(),
            host: String::new(),
            target: String::new(),
            outputs: Vec::new(),
        };
        let policy = xqua_os::SandboxPolicy::default();
        let opts = SubmitOptions {
            workdir: Path::new("/w"),
            session: "s",
            checkout: "c",
            no_cache: false,
            sandbox: Some(&policy),
            read_patch: Some(xqua_os::ReadPatchMode::Auto),
            cancel: None,
        };
        let frame = submit_frame(&spec, &opts);
        let keys = |value: &Value| {
            value
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            keys(&frame),
            [
                "checkout",
                "no_cache",
                "read_patch",
                "sandbox",
                "session",
                "spec",
                "type",
                "workdir"
            ]
        );
        assert_eq!(
            keys(&frame["sandbox"]),
            [
                "mode",
                "network",
                "optional_ro_paths",
                "own_loopback",
                "own_pty",
                "ro_paths",
                "rw_files",
                "rw_paths"
            ]
        );
        assert_eq!(
            keys(&frame["spec"]),
            [
                "argv", "cwd", "env", "host", "inputs", "outputs", "target", "tool"
            ]
        );
    }

    #[test]
    fn test_frame_error_preserves_exit_code() {
        let f = json!({"type": "error", "code": "cas.corrupt", "message": "bad", "exit": 4});
        let err = frame_error(&f);
        assert_eq!(err.code, "cas.corrupt");
        assert_eq!(err.message, "bad");
        assert_eq!(err.exit, 4);

        let legacy = json!({"type": "error", "code": "daemon.action_failed", "message": "boom"});
        let legacy_err = frame_error(&legacy);
        assert_eq!(legacy_err.exit, xqua_os::EXIT_OPERATIONAL);
        assert!(!is_connection_error(&Error::operational(
            "daemon.peer_mismatch",
            "mismatch"
        )));
    }

    #[test]
    fn test_status_waits_for_a_slow_teardown() {
        let (_dir, home) = test_home("status-slow-teardown");
        // The lock is held and nothing listens, as in a daemon that ends on a
        // busy machine.
        let lock = xqua_os::try_lock(&lock_path(&home), LockMode::Exclusive)
            .expect("lock")
            .expect("free");
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(1000));
            drop(lock);
        });
        let status = status(&home).expect("status");
        releaser.join().expect("releaser");
        assert!(!status.running);
    }

    #[test]
    fn test_status_answers_as_soon_as_a_starting_daemon_listens() {
        let (_dir, home) = test_home("status-slow-start");
        // The lock is held before anything listens, as in a starting daemon.
        let _lock = xqua_os::try_lock(&lock_path(&home), LockMode::Exclusive)
            .expect("lock")
            .expect("free");
        let h = home.clone();
        let server = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            let ep = endpoint(&h).expect("ep");
            let mut listener = LocalIpcListener::bind(&ep).expect("bind");
            let mut stream = listener
                .accept_timeout(Duration::from_secs(10))
                .expect("accept")
                .expect("a client");
            let _ = read_frame(&mut stream);
            let _ = write_frame(
                &mut stream,
                &json!({
                    "type": "welcome",
                    "v": 1,
                    "daemon_id": "new",
                    "daemon_version": env!("CARGO_PKG_VERSION"),
                    "transport": ep.transport_label(),
                    "idle_timeout_secs": 900,
                    "proto_min": 1,
                    "proto_max": 1,
                    "capabilities": []
                }),
            );
            let _ = read_frame(&mut stream);
            let _ = write_frame(&mut stream, &json!({"type": "status"}));
        });
        let status = status(&home).expect("status");
        server.join().expect("server");
        assert!(status.running);
        assert_eq!(status.version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn test_ensure_races_idle_reap_teardown() {
        let (_dir, home) = test_home("ensure-idle-race");
        // Hold xquad.lock with NO listener bound, simulating an idle-reaping
        // daemon in the middle of teardown, then release it after 120ms.
        let lock = xqua_os::try_lock(&lock_path(&home), LockMode::Exclusive)
            .expect("lock")
            .expect("free");
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            drop(lock);
        });

        let spawn_count = AtomicUsize::new(0);
        let stop_new = Arc::new(AtomicBool::new(false));
        let mut srv_handle: Option<thread::JoinHandle<()>> = None;
        let home_srv = home.clone();
        let stop_srv = Arc::clone(&stop_new);
        let res = ensure_with(&home, || {
            spawn_count.fetch_add(1, Ordering::SeqCst);
            let h = home_srv.clone();
            let s = Arc::clone(&stop_srv);
            srv_handle = Some(thread::spawn(move || {
                let ep = endpoint(&h).expect("ep");
                let mut listener = LocalIpcListener::bind(&ep).expect("bind");
                let _lock = xqua_os::try_lock(&lock_path(&h), LockMode::Exclusive)
                    .expect("lock")
                    .expect("free");
                while !s.load(Ordering::SeqCst) {
                    if let Ok(Some(mut stream)) = listener.accept_timeout(Duration::from_millis(20))
                    {
                        let _ = read_frame(&mut stream);
                        let _ = write_frame(
                            &mut stream,
                            &json!({
                                "type": "welcome",
                                "v": 1,
                                "daemon_id": "new",
                                "daemon_version": env!("CARGO_PKG_VERSION"),
                                "transport": ep.transport_label(),
                                "idle_timeout_secs": 900,
                                "proto_min": 1,
                                "proto_max": 1,
                                "capabilities": ["intel_v1"]
                            }),
                        );
                    }
                }
            }));
            Ok(None)
        });
        releaser.join().expect("releaser");
        stop_new.store(true, Ordering::SeqCst);
        if let Some(h) = srv_handle {
            let _ = h.join();
        }
        assert!(res.is_ok(), "ensure failed: {res:?}");
        assert_eq!(spawn_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_ensure_auto_version_upgrade_idle_and_busy_and_legacy() {
        let cfg = xqua_home::Config {
            daemon_enabled: true,
            ..Default::default()
        };

        // 1. v0.4.0 busy -> BusyVersionMismatch, does NOT stop or spawn.
        let (_d1, h1) = test_home("ver-busy");
        let (saw_sd, stop1, j1) = spawn_mock_daemon(
            &h1,
            json!({
                "type": "welcome",
                "v": 1,
                "daemon_id": "old",
                "daemon_version": "0.4.0",
                "proto_min": 1,
                "proto_max": 1
            }),
            1,
            0,
            false,
        );
        let spawns = AtomicUsize::new(0);
        let avail = ensure_auto_with(
            &h1,
            &cfg,
            |_| None,
            || {
                spawns.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            },
        );
        stop1.store(true, Ordering::SeqCst);
        j1.join().expect("j1");
        assert!(saw_sd.load(Ordering::SeqCst));
        assert_eq!(spawns.load(Ordering::SeqCst), 0);
        assert_eq!(
            avail,
            DaemonAvailability::BusyVersionMismatch {
                running_version: "0.4.0".to_string(),
                current_version: env!("CARGO_PKG_VERSION").to_string(),
            }
        );

        // 2. pre-v0.5.0 (no daemon_version) busy -> queries status, does NOT send shutdown!
        let (_d2, h2) = test_home("ver-legacy-busy");
        let (saw_sd2, stop2, j2) = spawn_mock_daemon(
            &h2,
            json!({
                "type": "welcome",
                "v": 1,
                "daemon_id": "legacy",
                "proto_min": 1,
                "proto_max": 1
            }),
            1,
            0,
            true,
        );
        let avail2 = ensure_auto_with(&h2, &cfg, |_| None, || Ok(None));
        stop2.store(true, Ordering::SeqCst);
        j2.join().expect("j2");
        assert!(
            !saw_sd2.load(Ordering::SeqCst),
            "must NOT send shutdown to busy pre-v0.5.0 daemon"
        );
        assert_eq!(
            avail2,
            DaemonAvailability::BusyVersionMismatch {
                running_version: "pre-0.5.0".to_string(),
                current_version: env!("CARGO_PKG_VERSION").to_string(),
            }
        );

        // 3. pre-v0.5.0 idle -> queries status, sends shutdown, respawns current version.
        let (_d3, h3) = test_home("ver-legacy-idle");
        let (saw_sd3, _stop3, j3) = spawn_mock_daemon(
            &h3,
            json!({
                "type": "welcome",
                "v": 1,
                "daemon_id": "legacy-idle",
                "proto_min": 1,
                "proto_max": 1
            }),
            0,
            0,
            true,
        );
        let stop_new3 = Arc::new(AtomicBool::new(false));
        let mut h3_new: Option<thread::JoinHandle<()>> = None;
        let h3_clone = h3.clone();
        let stop_new3_c = Arc::clone(&stop_new3);
        let avail3 = ensure_auto_with(
            &h3,
            &cfg,
            |_| None,
            || {
                let h = h3_clone.clone();
                let s = Arc::clone(&stop_new3_c);
                h3_new = Some(thread::spawn(move || {
                    let (_sd, _st, j) = spawn_mock_daemon(
                        &h,
                        json!({
                            "type": "welcome",
                            "v": 1,
                            "daemon_id": "current",
                            "daemon_version": env!("CARGO_PKG_VERSION"),
                            "proto_min": 1,
                            "proto_max": 1,
                            "capabilities": ["intel_v1"]
                        }),
                        0,
                        0,
                        true,
                    );
                    while !s.load(Ordering::SeqCst) {
                        thread::sleep(Duration::from_millis(20));
                    }
                    _st.store(true, Ordering::SeqCst);
                    let _ = j.join();
                }));
                Ok(None)
            },
        );
        j3.join().expect("j3");
        stop_new3.store(true, Ordering::SeqCst);
        if let Some(j) = h3_new {
            let _ = j.join();
        }
        assert!(saw_sd3.load(Ordering::SeqCst));
        assert_eq!(avail3, DaemonAvailability::Ready);

        // 4. v0.4.0 idle -> sends shutdown { if_idle: true } and respawns.
        let (_d4, h4) = test_home("ver-040-idle");
        let (saw_sd4, _stop4, j4) = spawn_mock_daemon(
            &h4,
            json!({
                "type": "welcome",
                "v": 1,
                "daemon_id": "040-idle",
                "daemon_version": "0.4.0",
                "proto_min": 1,
                "proto_max": 1
            }),
            0,
            0,
            true,
        );
        let stop_new4 = Arc::new(AtomicBool::new(false));
        let mut h4_new: Option<thread::JoinHandle<()>> = None;
        let h4_clone = h4.clone();
        let stop_new4_c = Arc::clone(&stop_new4);
        let avail4 = ensure_auto_with(
            &h4,
            &cfg,
            |_| None,
            || {
                let h = h4_clone.clone();
                let s = Arc::clone(&stop_new4_c);
                h4_new = Some(thread::spawn(move || {
                    let (_sd, st, j) = spawn_mock_daemon(
                        &h,
                        json!({
                            "type": "welcome",
                            "v": 1,
                            "daemon_id": "current4",
                            "daemon_version": env!("CARGO_PKG_VERSION"),
                            "proto_min": 1,
                            "proto_max": 1,
                            "capabilities": ["intel_v1"]
                        }),
                        0,
                        0,
                        true,
                    );
                    while !s.load(Ordering::SeqCst) {
                        thread::sleep(Duration::from_millis(20));
                    }
                    st.store(true, Ordering::SeqCst);
                    let _ = j.join();
                }));
                Ok(None)
            },
        );
        j4.join().expect("j4");
        stop_new4.store(true, Ordering::SeqCst);
        if let Some(j) = h4_new {
            let _ = j.join();
        }
        assert!(saw_sd4.load(Ordering::SeqCst));
        assert_eq!(avail4, DaemonAvailability::Ready);
    }

    #[test]
    fn test_ensure_auto_policy_paths() {
        let (_dir, home) = test_home("auto-policy");
        let cfg = xqua_home::Config {
            daemon_enabled: true,
            ..Default::default()
        };
        assert_eq!(
            ensure_auto_with(
                &home,
                &cfg,
                |k| (k == "XQUA_NO_DAEMON").then(|| "1".to_string()),
                || panic!("must not spawn"),
            ),
            DaemonAvailability::DisabledByEnv("env:XQUA_NO_DAEMON")
        );
        assert_eq!(
            ensure_auto_with(
                &home,
                &cfg,
                |k| (k == "CI").then(|| "true".to_string()),
                || panic!("must not spawn"),
            ),
            DaemonAvailability::NotRunning
        );
        assert!(matches!(
            ensure_auto_with(
                &home,
                &cfg,
                |_| None,
                || Err(Error::operational(
                    "daemon.spawn",
                    "simulated spawn failure"
                ))
            ),
            DaemonAvailability::SpawnFallback(_)
        ));
    }

    fn index_req() -> xqua_intel::IntelRpcRequest {
        xqua_intel::IntelRpcRequest::Index {
            start_dir: PathBuf::from("/ws"),
            rev: None,
            rebuild: false,
        }
    }

    fn index_result_frame() -> Value {
        json!({
            "type": "intel_result",
            "response": {
                "op": "index",
                "report": {
                    "workspace_root": "/ws",
                    "base_commit": null,
                    "base_tree": null,
                    "index_key": null,
                    "schema": 5,
                    "parser": "1",
                    "cached": true,
                    "rebuilt_from_corrupt": false,
                    "packages": 0,
                    "files": 0,
                    "overlay_files": 0,
                    "symbols": 0,
                    "parse_errors": [],
                    "fallback_reasons": []
                }
            }
        })
    }

    #[test]
    fn test_is_intel_fallback_error_codes() {
        for code in [
            "daemon.connection",
            "daemon.unreachable",
            "daemon.frame_too_large",
            "daemon.unknown_frame",
            "daemon.intel_busy",
            "daemon.shutting_down",
        ] {
            assert!(is_intel_fallback_error(&Error::operational(code, "x")));
        }
        assert!(!is_intel_fallback_error(&Error::usage(
            "intel.bad_base_ref",
            "bad"
        )));
    }

    #[test]
    fn test_ensure_auto_pre_wave5_same_version_without_capabilities() {
        let cfg = xqua_home::Config {
            daemon_enabled: true,
            ..Default::default()
        };
        let welcome = json!({
            "type": "welcome",
            "v": 1,
            "daemon_id": "pre-wave5",
            "daemon_version": env!("CARGO_PKG_VERSION"),
            "proto_min": 1,
            "proto_max": 1
        });

        let (_d, home) = test_home("pre-wave5-busy");
        let (saw_sd, stop, join) = spawn_mock_daemon(&home, welcome.clone(), 1, 0, false);
        let avail = ensure_auto_with(&home, &cfg, |_| None, || panic!("must not spawn"));
        stop.store(true, Ordering::SeqCst);
        join.join().expect("join");
        assert!(saw_sd.load(Ordering::SeqCst));
        assert_eq!(
            avail,
            DaemonAvailability::BusyVersionMismatch {
                running_version: env!("CARGO_PKG_VERSION").to_string(),
                current_version: env!("CARGO_PKG_VERSION").to_string(),
            }
        );

        let (_d, home) = test_home("pre-wave5-idle");
        let (saw_sd, _stop, join) = spawn_mock_daemon(&home, welcome.clone(), 0, 0, true);
        let stop_new = Arc::new(AtomicBool::new(false));
        let mut replacement = None;
        let home_new = home.clone();
        let stop_new_c = Arc::clone(&stop_new);
        let avail = ensure_auto_with(
            &home,
            &cfg,
            |_| None,
            || {
                let home = home_new.clone();
                let stop = Arc::clone(&stop_new_c);
                replacement = Some(thread::spawn(move || {
                    let mut upgraded = welcome_with_intel();
                    upgraded["daemon_id"] = json!("upgraded");
                    let (_sd, stop_daemon, join) = spawn_mock_daemon(&home, upgraded, 0, 0, true);
                    while !stop.load(Ordering::SeqCst) {
                        thread::sleep(Duration::from_millis(20));
                    }
                    stop_daemon.store(true, Ordering::SeqCst);
                    let _ = join.join();
                }));
                Ok(None)
            },
        );
        join.join().expect("old");
        stop_new.store(true, Ordering::SeqCst);
        if let Some(handle) = replacement {
            handle.join().expect("replacement");
        }
        assert!(saw_sd.load(Ordering::SeqCst));
        assert_eq!(avail, DaemonAvailability::Ready);

        let (_d, home) = test_home("pre-wave5-connect-only");
        let (saw_sd, stop, join) = spawn_mock_daemon(&home, welcome, 0, 0, true);
        let avail = ensure_auto_with(
            &home,
            &cfg,
            |key| (key == "CI").then(|| "true".to_string()),
            || panic!("must not spawn"),
        );
        let req = index_req();
        let queried = query_intel_with(&home, &cfg, false, &req, |_| None, || panic!("no spawn"));
        stop.store(true, Ordering::SeqCst);
        join.join().expect("join");
        assert!(!saw_sd.load(Ordering::SeqCst));
        assert_eq!(
            avail,
            DaemonAvailability::BusyVersionMismatch {
                running_version: env!("CARGO_PKG_VERSION").to_string(),
                current_version: env!("CARGO_PKG_VERSION").to_string(),
            }
        );
        assert!(queried.expect("query").is_none());
    }

    fn welcome_with_intel() -> Value {
        json!({
            "type": "welcome",
            "v": 1,
            "daemon_id": "warm",
            "daemon_version": env!("CARGO_PKG_VERSION"),
            "proto_min": 1,
            "proto_max": 1,
            "capabilities": ["intel_v1"]
        })
    }

    struct IntelMock {
        intel_queries: Arc<AtomicUsize>,
        saw_shutdown: Arc<AtomicBool>,
        stop: Arc<AtomicBool>,
        join: Option<thread::JoinHandle<()>>,
    }

    impl Drop for IntelMock {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(join) = self.join.take() {
                join.join().expect("intel mock");
            }
        }
    }

    /// Same-version daemon advertising `capabilities` that answers every
    /// `intel_query` and refuses `shutdown { if_idle: true }` as busy.
    fn spawn_intel_mock(home: &Home, capabilities: Value) -> IntelMock {
        let ep = endpoint(home).expect("ep");
        #[cfg(unix)]
        if let xqua_os::IpcEndpoint::UnixSocket(ref path) = ep {
            let _ = std::fs::remove_file(path);
        }
        let mut listener = LocalIpcListener::bind(&ep).expect("bind");
        let lock = xqua_os::try_lock(&lock_path(home), LockMode::Exclusive)
            .expect("lock")
            .expect("free");
        let intel_queries = Arc::new(AtomicUsize::new(0));
        let saw_shutdown = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let (queries_c, shutdown_c, stop_c) = (
            Arc::clone(&intel_queries),
            Arc::clone(&saw_shutdown),
            Arc::clone(&stop),
        );
        let mut welcome = welcome_with_intel();
        welcome["capabilities"] = capabilities;
        let join = thread::spawn(move || {
            let _lock = lock;
            while !stop_c.load(Ordering::SeqCst) {
                let Ok(Some(mut stream)) = listener.accept_timeout(Duration::from_millis(20))
                else {
                    continue;
                };
                if read_frame(&mut stream).is_err() || write_frame(&mut stream, &welcome).is_err() {
                    continue;
                }
                while let Ok(req) = read_frame(&mut stream) {
                    let reply = match req.get("type").and_then(Value::as_str) {
                        Some("intel_query") => {
                            queries_c.fetch_add(1, Ordering::SeqCst);
                            if req["request"]["op"] == "failure_context" {
                                let report =
                                    xqua_intel::FailureContextReport::unavailable("mock", 2048);
                                json!({
                                    "type": "intel_result",
                                    "response": xqua_intel::IntelRpcResponse::FailureContext(report),
                                })
                            } else {
                                index_result_frame()
                            }
                        }
                        Some("shutdown") => {
                            shutdown_c.store(true, Ordering::SeqCst);
                            json!({"type": "status", "running": 1, "queued": 0, "stopped": false})
                        }
                        _ => break,
                    };
                    if write_frame(&mut stream, &reply).is_err() {
                        break;
                    }
                }
            }
        });
        IntelMock {
            intel_queries,
            saw_shutdown,
            stop,
            join: Some(join),
        }
    }

    fn failure_context_req() -> xqua_intel::IntelRpcRequest {
        xqua_intel::IntelRpcRequest::FailureContext {
            start_dir: PathBuf::from("/ws"),
            request: xqua_intel::FailureContextRequest {
                seeds: Vec::new(),
                budget_bytes: 2048,
            },
        }
    }

    #[test]
    fn test_required_capability_per_request() {
        assert_eq!(required_capability_for(&index_req()), "intel_v1");
        assert_eq!(required_capability_for(&failure_context_req()), "intel_v2");
        assert_eq!(
            crate::proto::WELCOME_CAPABILITIES,
            &["intel_v1", "intel_v2", "watch_v1", "write_patch_v1"]
        );
    }

    #[test]
    fn test_failure_context_falls_back_on_intel_v1_daemon() {
        let cfg = xqua_home::Config {
            daemon_enabled: true,
            ..Default::default()
        };
        let fc = failure_context_req();

        // ConnectOnly: never shuts down or replaces the v1 daemon, which still
        // serves Slice 1 requests on the same version.
        let (_d, home) = test_home("fc-v1-connect-only");
        let mock = spawn_intel_mock(&home, json!(["intel_v1"]));
        let none = query_intel_with(&home, &cfg, false, &fc, |_| None, || panic!("no spawn"));
        assert!(none.expect("fc connect-only").is_none());
        let index = query_intel_with(
            &home,
            &cfg,
            false,
            &index_req(),
            |_| None,
            || panic!("no spawn"),
        );
        assert!(matches!(
            index.expect("index"),
            Some(xqua_intel::IntelRpcResponse::Index(_))
        ));
        assert_eq!(mock.intel_queries.load(Ordering::SeqCst), 1);
        assert!(!mock.saw_shutdown.load(Ordering::SeqCst));
        drop(mock);

        // AutoStart against a busy v1 daemon: idle-upgrade is refused, so the
        // caller falls back in-process without spawning.
        let (_d, home) = test_home("fc-v1-busy");
        let mock = spawn_intel_mock(&home, json!(["intel_v1"]));
        let none = query_intel_with(&home, &cfg, true, &fc, |_| None, || panic!("no spawn"));
        assert!(none.expect("fc busy").is_none());
        assert_eq!(mock.intel_queries.load(Ordering::SeqCst), 0);
        assert!(mock.saw_shutdown.load(Ordering::SeqCst));
        drop(mock);

        // intel_v2 daemon serves the request on the handshake stream.
        let (_d, home) = test_home("fc-v2");
        let mock = spawn_intel_mock(&home, json!(["intel_v1", "intel_v2"]));
        let served = query_intel_with(&home, &cfg, false, &fc, |_| None, || panic!("no spawn"));
        assert!(matches!(
            served.expect("fc v2"),
            Some(xqua_intel::IntelRpcResponse::FailureContext(report))
                if report.reason_code.as_deref() == Some("mock")
        ));
        assert_eq!(mock.intel_queries.load(Ordering::SeqCst), 1);
        assert!(!mock.saw_shutdown.load(Ordering::SeqCst));
    }

    #[test]
    fn test_query_intel_one_handshake_and_fallback() {
        let (_dir, home) = test_home("query-intel");
        let ep = endpoint(&home).expect("ep");
        #[cfg(unix)]
        if let xqua_os::IpcEndpoint::UnixSocket(ref path) = ep {
            let _ = std::fs::remove_file(path);
        }
        let mut listener = LocalIpcListener::bind(&ep).expect("bind");
        let lock = xqua_os::try_lock(&lock_path(&home), LockMode::Exclusive)
            .expect("lock")
            .expect("free");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let hellos = Arc::new(AtomicUsize::new(0));
        let hellos_c = Arc::clone(&hellos);
        let mode = Arc::new(AtomicUsize::new(0));
        let mode_c = Arc::clone(&mode);
        let saw_shutdown = Arc::new(AtomicBool::new(false));
        let saw_shutdown_c = Arc::clone(&saw_shutdown);
        let join = thread::spawn(move || {
            let _lock = lock;
            let welcome = welcome_with_intel();
            while !stop_c.load(Ordering::SeqCst) {
                match listener.accept_timeout(Duration::from_millis(20)) {
                    Ok(Some(mut stream)) => {
                        hellos_c.fetch_add(1, Ordering::SeqCst);
                        if read_frame(&mut stream).is_err() {
                            continue;
                        }
                        if write_frame(&mut stream, &welcome).is_err() {
                            continue;
                        }
                        while let Ok(req) = read_frame(&mut stream) {
                            match req.get("type").and_then(Value::as_str) {
                                Some("intel_query") => {
                                    let frame = match mode_c.load(Ordering::SeqCst) {
                                        1 => json!({
                                            "type": "error",
                                            "code": "intel.bad_base_ref",
                                            "message": "bad",
                                            "exit": 1
                                        }),
                                        2 => json!({
                                            "type": "error",
                                            "code": "daemon.intel_busy",
                                            "message": "busy",
                                            "exit": 2
                                        }),
                                        _ => index_result_frame(),
                                    };
                                    if write_frame(&mut stream, &frame).is_err() {
                                        break;
                                    }
                                }
                                Some("shutdown") => {
                                    saw_shutdown_c.store(true, Ordering::SeqCst);
                                    break;
                                }
                                _ => break,
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
        });

        let cfg = xqua_home::Config {
            daemon_enabled: true,
            ..Default::default()
        };
        let req = index_req();
        let first = query_intel_with(&home, &cfg, true, &req, |_| None, || panic!("no spawn"))
            .expect("first");
        assert!(matches!(
            first,
            Some(xqua_intel::IntelRpcResponse::Index(report)) if report.cached
        ));
        assert_eq!(hellos.load(Ordering::SeqCst), 1);

        mode.store(1, Ordering::SeqCst);
        let domain = query_intel_with(&home, &cfg, true, &req, |_| None, || panic!("no spawn"))
            .expect_err("domain");
        assert_eq!(domain.code, "intel.bad_base_ref");
        assert_eq!(domain.exit, 1);
        assert_eq!(hellos.load(Ordering::SeqCst), 2);

        mode.store(2, Ordering::SeqCst);
        let busy = query_intel_with(&home, &cfg, true, &req, |_| None, || panic!("no spawn"))
            .expect("busy");
        assert!(busy.is_none());
        assert_eq!(hellos.load(Ordering::SeqCst), 3);
        assert!(!saw_shutdown.load(Ordering::SeqCst));

        let huge = xqua_intel::IntelRpcRequest::Index {
            start_dir: PathBuf::from("/ws"),
            rev: Some("x".repeat(crate::proto::MAX_FRAME + 64)),
            rebuild: false,
        };
        let oversized = query_intel_with(&home, &cfg, true, &huge, |_| None, || panic!("no spawn"))
            .expect("oversized");
        assert!(oversized.is_none());
        assert_eq!(hellos.load(Ordering::SeqCst), 4);

        stop.store(true, Ordering::SeqCst);
        join.join().expect("mock");
    }

    #[test]
    fn test_daemon_status_active_watch_serialization() {
        let default_status = DaemonStatus::default();
        let default_json = serde_json::to_value(&default_status).expect("serialize default");
        assert!(default_json.get("active_watch").is_none());
        let decoded_default: DaemonStatus =
            serde_json::from_value(default_json).expect("deserialize default");
        assert!(decoded_default.active_watch.is_none());

        let with_watch = DaemonStatus {
            running: true,
            active_watch: Some(WatchServiceStats {
                enabled: true,
                watched_roots: 2,
                max_roots: 16,
                ..Default::default()
            }),
            ..Default::default()
        };
        let encoded = serde_json::to_value(&with_watch).expect("serialize with watch");
        assert_eq!(encoded["active_watch"]["enabled"].as_bool(), Some(true));
        assert_eq!(encoded["active_watch"]["watched_roots"].as_u64(), Some(2));
        let round_trip: DaemonStatus =
            serde_json::from_value(encoded).expect("deserialize with watch");
        assert_eq!(round_trip.active_watch, with_watch.active_watch);
    }

    #[test]
    fn test_watch_client_requires_cap_and_chunks_batches() {
        let (dir, home) = test_home("watch-client");
        let ep = endpoint(&home).expect("ep");
        #[cfg(unix)]
        if let xqua_os::IpcEndpoint::UnixSocket(ref p) = ep {
            let _ = std::fs::remove_file(p);
        }
        let mut listener = LocalIpcListener::bind(&ep).expect("bind");
        let lock = xqua_os::try_lock(&lock_path(&home), LockMode::Exclusive)
            .expect("try_lock")
            .expect("lock free");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let advertise_watch = Arc::new(AtomicBool::new(false));
        let advertise_c = Arc::clone(&advertise_watch);
        let batch_sizes = Arc::new(std::sync::Mutex::new(Vec::<usize>::new()));
        let batch_sizes_c = Arc::clone(&batch_sizes);
        let join = thread::spawn(move || {
            let _lock = lock;
            while !stop_c.load(Ordering::SeqCst) {
                match listener.accept_timeout(Duration::from_millis(20)) {
                    Ok(Some(mut stream)) => {
                        if read_frame(&mut stream).is_err() {
                            continue;
                        }
                        let caps = if advertise_c.load(Ordering::SeqCst) {
                            vec![CAP_WATCH_V1]
                        } else {
                            Vec::new()
                        };
                        let welcome = json!({
                            "type": "welcome",
                            "v": 1,
                            "daemon_id": "d-watch",
                            "daemon_version": env!("CARGO_PKG_VERSION"),
                            "transport": "unix-socket",
                            "idle_timeout_secs": 900,
                            "proto_min": 1,
                            "proto_max": 1,
                            "capabilities": caps,
                        });
                        if write_frame(&mut stream, &welcome).is_err() {
                            continue;
                        }
                        while let Ok(req) = read_frame(&mut stream) {
                            match req.get("type").and_then(Value::as_str) {
                                Some("status") => {
                                    let _ = write_frame(
                                        &mut stream,
                                        &json!({
                                            "type": "status",
                                            "daemon_id": "d-watch",
                                            "watch": WatchServiceStats {
                                                enabled: true,
                                                watched_roots: 1,
                                                ..Default::default()
                                            }
                                        }),
                                    );
                                }
                                Some("watch_register") => {
                                    let _ = write_frame(
                                        &mut stream,
                                        &json!({
                                            "type": "watch_registered",
                                            "watch": WatchServiceStats {
                                                enabled: true,
                                                watched_roots: 1,
                                                ..Default::default()
                                            }
                                        }),
                                    );
                                }
                                Some("watch_hash_files") => {
                                    let paths = req["paths"].as_array().expect("paths");
                                    batch_sizes_c.lock().unwrap().push(paths.len());
                                    let hashes: Vec<Option<String>> = paths
                                        .iter()
                                        .map(|p| Some(format!("h:{}", p.as_str().unwrap_or(""))))
                                        .collect();
                                    let _ = write_frame(
                                        &mut stream,
                                        &json!({
                                            "type": "watch_hashes",
                                            "hashes": hashes,
                                        }),
                                    );
                                }
                                _ => break,
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
        });

        let err = match WatchClient::connect(&home) {
            Ok(_) => panic!("missing CAP_WATCH_V1 must fail"),
            Err(err) => err,
        };
        assert_eq!(err.code, "daemon.incompatible_protocol");

        advertise_watch.store(true, Ordering::SeqCst);
        let st = status(&home).expect("status");
        assert_eq!(st.active_watch.as_ref().map(|w| w.watched_roots), Some(1));

        let ws = dir.join("ws");
        assert!(hash_files(&home, &ws, &[]).expect("empty").is_empty());

        let mut client = WatchClient::connect(&home).expect("connect");
        let reg = client.register(&ws).expect("register");
        assert!(reg.enabled);

        let many: Vec<PathBuf> = (0..(MAX_HASH_BATCH + 10))
            .map(|i| PathBuf::from(format!("f{i}.rs")))
            .collect();
        let hashes = client.hash_files(&ws, &many).expect("chunked hash_files");
        assert_eq!(hashes.len(), MAX_HASH_BATCH + 10);
        assert_eq!(hashes[0].as_deref(), Some("h:f0.rs"));
        assert_eq!(hashes[MAX_HASH_BATCH + 9].as_deref(), Some("h:f521.rs"));
        assert_eq!(*batch_sizes.lock().unwrap(), vec![MAX_HASH_BATCH, 10]);
        drop(client);

        let reg_convenience = watch_register(&home, &ws).expect("watch_register");
        assert!(reg_convenience.enabled);

        stop.store(true, Ordering::SeqCst);
        join.join().expect("mock");
    }
}
