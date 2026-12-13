//! The daemon client: ensure, status, stop, and submit.

use std::{
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use xqua_build::{ActionSpec, ResultRecord, Stream};
use xqua_home::Home;
use xqua_os::{Error, LockMode, Result};

use crate::{
    proto::{PROTO_MIN, WireActionSpec, read_frame, write_frame},
    server::{lock_path, socket_path},
};

/// The daemon's liveness and queue state.
#[derive(Clone, Debug, Default)]
pub struct DaemonStatus {
    /// True when the liveness lock is held.
    pub running: bool,
    /// Changes on every start.
    pub daemon_id: String,
    /// Daemon process id.
    pub pid: u32,
    /// Running jobs.
    pub running_jobs: u32,
    /// Queued jobs.
    pub queued: u32,
    /// Job budget.
    pub max_jobs: u32,
}

/// True when a daemon holds the liveness lock. Never trusts a pid file.
///
/// The daemon holds the liveness lock exclusive; a probe only tries it
/// shared, so two concurrent probes never block each other and a probe is
/// never mistaken for the daemon.
pub fn is_running(home: &Home) -> bool {
    match xqua_os::try_lock(&lock_path(home), LockMode::Shared) {
        Ok(Some(file)) => {
            drop(file);
            false
        }
        Ok(None) => true,
        Err(_) => false,
    }
}

fn connect(home: &Home) -> Result<(UnixStream, String)> {
    let path = socket_path(home)?;
    let mut stream = UnixStream::connect(&path).map_err(|error| {
        Error::operational(
            "daemon.connection",
            format!("could not connect to {}: {error}", path.display()),
        )
    })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3600)))
        .map_err(|e| Error::from_io("daemon.timeout", e))?;
    let hello = json!({
        "type": "hello",
        "v": 1,
        "client_version": env!("CARGO_PKG_VERSION"),
        "proto": PROTO_MIN,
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
    Ok((stream, daemon_id))
}

/// Make sure a daemon is running, spawning `xquad` detached if needed, then
/// wait up to two seconds for it to accept a connection.
pub fn ensure(home: &Home) -> Result<()> {
    if connect(home).is_ok() {
        return Ok(());
    }
    if !is_running(home) {
        spawn_daemon()?;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if connect(home).is_ok() {
            return Ok(());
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

/// Report the daemon status. A free liveness lock reports `running = false`.
pub fn status(home: &Home) -> Result<DaemonStatus> {
    if !is_running(home) {
        return Ok(DaemonStatus::default());
    }
    let (mut stream, daemon_id) = connect(home)?;
    write_frame(&mut stream, &json!({"type": "status"})).map_err(operational)?;
    let frame = read_frame(&mut stream).map_err(|_| connection_err("no status frame"))?;
    if frame.get("type").and_then(Value::as_str) == Some("error") {
        return Err(frame_error(&frame));
    }
    Ok(DaemonStatus {
        running: true,
        daemon_id,
        pid: frame.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32,
        running_jobs: frame.get("running").and_then(Value::as_u64).unwrap_or(0) as u32,
        queued: frame.get("queued").and_then(Value::as_u64).unwrap_or(0) as u32,
        max_jobs: frame.get("max_jobs").and_then(Value::as_u64).unwrap_or(0) as u32,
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
    sandbox: Option<&xqua_os::SandboxPolicy>,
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
    sandbox: Option<&xqua_os::SandboxPolicy>,
    read_patch: Option<xqua_os::ReadPatchMode>,
) -> Result<ResultRecord> {
    let (mut stream, _) = connect(home)?;
    let wire = WireActionSpec::from(spec);
    let mut frame = json!({
        "type": "submit_action",
        "spec": wire,
        "workdir": workdir.to_string_lossy(),
        "session": session,
        "checkout": checkout,
        "no_cache": no_cache,
    });
    if let Some(policy) = sandbox {
        frame["sandbox"] = crate::proto::sandbox_value(policy);
    }
    if let Some(mode) = read_patch {
        frame["read_patch"] = Value::String(mode.as_str().to_string());
    }
    write_frame(&mut stream, &frame).map_err(connection)?;
    loop {
        let reply = read_frame(&mut stream).map_err(|_| connection_err("the daemon closed"))?;
        match reply.get("type").and_then(Value::as_str) {
            Some("queued") | Some("attached") => {}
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
                return Ok(record);
            }
            Some("error") => return Err(frame_error(&reply)),
            Some(_) => {}
            None => {
                return Err(Error::operational("daemon.protocol", "a frame had no type"));
            }
        }
    }
}

fn spawn_daemon() -> Result<()> {
    let binary = daemon_binary().ok_or_else(|| {
        Error::operational(
            "daemon.missing_binary",
            "could not find the xquad binary beside xqua",
        )
    })?;
    let mut command = Command::new(&binary);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command.spawn().map_err(|e| {
        Error::operational(
            "daemon.spawn",
            format!("could not start {}: {e}", binary.display()),
        )
    })?;
    Ok(())
}

fn daemon_binary() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("XQUA_XQUAD") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    if let Ok(current) = std::env::current_exe()
        && let Some(dir) = current.parent()
    {
        for name in ["xquad", "xquad.exe"] {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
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
    Error::operational(code, message)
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
