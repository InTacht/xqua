//! The daemon wire protocol: `u32_be` length plus UTF-8 JSON, capped at 8 MiB.
//!
//! The handshake is `hello {v, client_version, proto}` then
//! `welcome {v, daemon_id, proto_min, proto_max}`. Unknown fields are
//! tolerated; an unknown frame type is an error frame. `daemon_id` changes on
//! every start so clients resubscribe from their own event cursor.

use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    path::PathBuf,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use xqua_build::{ActionSpec, Mount, RelPath, ToolId};
use xqua_cas::TreeHash;
use xqua_os::{Error, Result};

/// Largest accepted frame body.
pub const MAX_FRAME: usize = 8 * 1024 * 1024;
/// Maximum number of file paths accepted in a single `watch_hash_files` request.
pub const MAX_HASH_BATCH: usize = 512;
/// Oldest supported protocol.
pub const PROTO_MIN: u32 = 1;
/// Newest supported protocol.
pub const PROTO_MAX: u32 = 1;
/// Warm intel RPCs from Wave 5 Slice 1 (`index`, `symbols`, `impact`,
/// `context`, `prune_test_targets`).
pub const CAP_INTEL_V1: &str = "intel_v1";
/// Adds the `failure_context` intel RPC.
pub const CAP_INTEL_V2: &str = "intel_v2";
/// Native OS file watcher and warm BLAKE3 hash cache support (Wave 6b).
pub const CAP_WATCH_V1: &str = "watch_v1";
/// Structured CAS `WritePatch` manifest support (Wave 6b).
pub const CAP_WRITE_PATCH_V1: &str = "write_patch_v1";
/// Capability tokens advertised in `welcome.capabilities`.
pub const WELCOME_CAPABILITIES: &[&str] =
    &[CAP_INTEL_V1, CAP_INTEL_V2, CAP_WATCH_V1, CAP_WRITE_PATCH_V1];

/// The `welcome.capabilities` token a daemon must advertise to serve `req`.
pub fn required_capability_for(req: &xqua_intel::IntelRpcRequest) -> &'static str {
    match req {
        xqua_intel::IntelRpcRequest::FailureContext { .. } => CAP_INTEL_V2,
        xqua_intel::IntelRpcRequest::Index { .. }
        | xqua_intel::IntelRpcRequest::Symbols { .. }
        | xqua_intel::IntelRpcRequest::Impact { .. }
        | xqua_intel::IntelRpcRequest::Context { .. }
        | xqua_intel::IntelRpcRequest::PruneTestTargets { .. } => CAP_INTEL_V1,
    }
}

/// One frame, a JSON value.
pub type Frame = Value;

/// Why a frame could not be read.
#[derive(Debug)]
pub enum FrameError {
    /// The peer closed the connection.
    Eof,
    /// The declared body length exceeds [`MAX_FRAME`].
    TooLarge,
    /// The body was not valid JSON.
    Invalid,
    /// Cancelled while polling for a frame.
    Cancelled,
    /// An I/O failure.
    Io(io::Error),
}

impl From<io::Error> for FrameError {
    fn from(value: io::Error) -> Self {
        if value.kind() == io::ErrorKind::UnexpectedEof {
            FrameError::Eof
        } else {
            FrameError::Io(value)
        }
    }
}

/// Lowercase hex encoding for raw output chunks. Hex keeps invalid UTF-8 and
/// multi-byte characters split across reads intact.
pub fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decode lowercase or uppercase hex, returning `None` on any malformed input.
pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, _) = bytes.as_chunks::<2>();
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi, lo] in pairs {
        out.push(value(hi)? << 4 | value(lo)?);
    }
    Some(out)
}

/// Write one length-prefixed JSON frame.
pub fn write_frame(stream: &mut impl Write, value: &Frame) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame body exceeds 8 MiB",
        ));
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()
}

/// Read one length-prefixed JSON frame.
pub fn read_frame(stream: &mut impl Read) -> std::result::Result<Frame, FrameError> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(|_| FrameError::Invalid)
}

fn read_exact_cancellable<R: Read>(
    stream: &mut R,
    buf: &mut [u8],
    on_poll: &mut impl FnMut() -> Result<()>,
) -> std::result::Result<(), FrameError> {
    let mut off = 0usize;
    while off < buf.len() {
        on_poll().map_err(|_| FrameError::Cancelled)?;
        match stream.read(&mut buf[off..]) {
            Ok(0) => return Err(FrameError::Eof),
            Ok(n) => off += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    Ok(())
}

/// Read one length-prefixed JSON frame while polling `on_poll` between slices
/// without discarding partial reads on `WouldBlock`/`TimedOut`/`Interrupted`.
pub fn read_frame_cancellable<R: Read>(
    stream: &mut R,
    mut on_poll: impl FnMut() -> Result<()>,
) -> std::result::Result<Frame, FrameError> {
    let mut length = [0u8; 4];
    read_exact_cancellable(stream, &mut length, &mut on_poll)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    let mut body = vec![0u8; length];
    read_exact_cancellable(stream, &mut body, &mut on_poll)?;
    serde_json::from_slice(&body).map_err(|_| FrameError::Invalid)
}

/// The wire form of a tool identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WireToolId {
    /// Invoked name.
    pub invoked: String,
    /// Resolved path.
    pub tool_path: PathBuf,
    /// File hash.
    pub file_hash: String,
    /// Version hash.
    pub version_hash: String,
}

/// The wire form of an action spec. All ids are strings so the daemon can
/// re-validate them at its boundary.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WireActionSpec {
    /// Tool identity.
    pub tool: WireToolId,
    /// Argument vector.
    pub argv: Vec<String>,
    /// Relative working directory.
    pub cwd: String,
    /// Input trees by mount.
    pub inputs: BTreeMap<String, String>,
    /// Effective environment.
    pub env: BTreeMap<String, String>,
    /// Host label.
    pub host: String,
    /// Target label.
    pub target: String,
    /// Declared outputs.
    pub outputs: Vec<String>,
}

impl WireActionSpec {
    /// Convert into a validated [`ActionSpec`].
    pub fn into_spec(self) -> Result<ActionSpec> {
        let mut inputs = BTreeMap::new();
        for (mount, tree) in self.inputs {
            inputs.insert(Mount::parse(mount)?, TreeHash::parse(tree)?);
        }
        let mut outputs = Vec::new();
        for out in self.outputs {
            outputs.push(RelPath::parse(out)?);
        }
        Ok(ActionSpec {
            tool: ToolId {
                invoked: self.tool.invoked,
                tool_path: self.tool.tool_path,
                file_hash: self.tool.file_hash,
                version_hash: self.tool.version_hash,
            },
            argv: self.argv,
            cwd: RelPath::parse(self.cwd)?,
            inputs,
            env: self.env,
            host: self.host,
            target: self.target,
            outputs,
        })
    }
}

impl From<&ActionSpec> for WireActionSpec {
    fn from(spec: &ActionSpec) -> Self {
        Self {
            tool: WireToolId {
                invoked: spec.tool.invoked.clone(),
                tool_path: spec.tool.tool_path.clone(),
                file_hash: spec.tool.file_hash.clone(),
                version_hash: spec.tool.version_hash.clone(),
            },
            argv: spec.argv.clone(),
            cwd: spec.cwd.as_str().to_string(),
            inputs: spec
                .inputs
                .iter()
                .map(|(mount, tree)| (mount.as_str().to_string(), tree.as_str().to_string()))
                .collect(),
            env: spec.env.clone(),
            host: spec.host.clone(),
            target: spec.target.clone(),
            outputs: spec
                .outputs
                .iter()
                .map(|out| out.as_str().to_string())
                .collect(),
        }
    }
}

/// A parsed request after the handshake.
#[derive(Clone, Debug)]
pub enum Request {
    /// Run an action.
    Submit {
        /// Action spec.
        spec: Box<ActionSpec>,
        /// Absolute action root.
        workdir: PathBuf,
        /// Requesting session.
        session: String,
        /// Checkout label.
        checkout: String,
        /// Ignore a cached result.
        no_cache: bool,
        /// Sandbox policy, when the client sent one.
        sandbox: Option<xqua_os::SandboxPolicy>,
        /// Input verification mode, when the client sent one.
        read_patch: Option<xqua_os::ReadPatchMode>,
    },
    /// Cancel the running action under a key.
    Cancel {
        /// Action key.
        key: String,
    },
    /// Replay events from a cursor, then follow.
    Subscribe {
        /// `v1:<seq>` cursor or none.
        since: Option<String>,
    },
    /// Report daemon status.
    Status,
    /// Stop the daemon.
    Shutdown {
        /// Stop only when idle (no running or queued jobs, intel work, or other connections).
        if_idle: bool,
    },
    /// Run one warm intel query.
    Intel(xqua_intel::IntelRpcRequest),
    /// Register a workdir with the daemon watch service.
    WatchRegister {
        /// Workdir root to watch.
        workdir: PathBuf,
    },
    /// Hash a batch of files for a workdir via the daemon warm hash cache.
    WatchHashFiles {
        /// Workdir root owning the files.
        workdir: PathBuf,
        /// File paths to hash (relative to `workdir` or absolute, capped at [`MAX_HASH_BATCH`]).
        paths: Vec<PathBuf>,
    },
    /// Query daemon watch service and warm hash cache counters.
    WatchStatus,
}

fn parse_sandbox(value: &Value) -> Result<xqua_os::SandboxPolicy> {
    let mode = value
        .get("mode")
        .and_then(Value::as_str)
        .and_then(xqua_os::SandboxMode::parse)
        .ok_or_else(|| {
            Error::usage(
                "daemon.bad_request",
                "sandbox.mode must be auto, require, or off",
            )
        })?;
    let network = value
        .get("network")
        .and_then(Value::as_bool)
        .ok_or_else(|| Error::usage("daemon.bad_request", "sandbox.network must be a boolean"))?;
    Ok(xqua_os::SandboxPolicy {
        mode,
        network,
        ro_paths: path_list(value, "ro_paths")?,
        rw_paths: path_list(value, "rw_paths")?,
        optional_ro_paths: path_list(value, "optional_ro_paths")?,
        deny_ro_paths: path_list(value, "deny_ro_paths")?,
        ro_override_paths: path_list(value, "ro_override_paths")?,
        rw_files: path_list(value, "rw_files")?,
        own_loopback: value
            .get("own_loopback")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        own_pty: value
            .get("own_pty")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        held_dirs: Vec::new(),
    })
}

fn path_list(value: &Value, key: &str) -> Result<Vec<PathBuf>> {
    let Some(list) = value.get(key) else {
        return Ok(Vec::new());
    };
    let array = list.as_array().ok_or_else(|| {
        Error::usage(
            "daemon.bad_request",
            format!("sandbox.{key} must be an array of paths"),
        )
    })?;
    array
        .iter()
        .map(|item| {
            item.as_str().map(PathBuf::from).ok_or_else(|| {
                Error::usage(
                    "daemon.bad_request",
                    format!("sandbox.{key} paths must be strings"),
                )
            })
        })
        .collect()
}

pub(crate) fn sandbox_value(policy: &xqua_os::SandboxPolicy) -> Value {
    let paths = |list: &[PathBuf]| {
        list.iter()
            .map(|path| Value::String(path.to_string_lossy().into_owned()))
            .collect::<Vec<_>>()
    };
    json!({
        "mode": policy.mode.as_str(),
        "network": policy.network,
        "own_loopback": policy.own_loopback,
        "own_pty": policy.own_pty,
        "ro_paths": paths(&policy.ro_paths),
        "rw_paths": paths(&policy.rw_paths),
        "optional_ro_paths": paths(&policy.optional_ro_paths),
        "rw_files": paths(&policy.rw_files),
    })
}

/// Parse a post-handshake request frame.
pub fn parse_request(frame: &Frame) -> Result<Request> {
    let kind = frame.get("type").and_then(Value::as_str).unwrap_or("");
    match kind {
        "submit_action" => {
            let spec_value = frame
                .get("spec")
                .cloned()
                .ok_or_else(|| Error::usage("daemon.bad_request", "submit_action needs spec"))?;
            let wire: WireActionSpec = serde_json::from_value(spec_value)
                .map_err(|e| Error::usage("daemon.bad_request", e.to_string()))?;
            let spec = wire.into_spec()?;
            let workdir = frame
                .get("workdir")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::usage("daemon.bad_request", "submit_action needs workdir"))?;
            let session = frame
                .get("session")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let checkout = frame
                .get("checkout")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let no_cache = frame
                .get("no_cache")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let sandbox = match frame.get("sandbox") {
                None | Some(Value::Null) => None,
                Some(value) => Some(parse_sandbox(value)?),
            };
            let read_patch = match frame.get("read_patch") {
                None | Some(Value::Null) => None,
                Some(Value::String(text)) => {
                    let mode = xqua_os::ReadPatchMode::parse(text).ok_or_else(|| {
                        Error::usage(
                            "daemon.bad_request",
                            "read_patch must be auto, require, or off",
                        )
                    })?;
                    Some(mode)
                }
                Some(_) => {
                    return Err(Error::usage(
                        "daemon.bad_request",
                        "read_patch must be a string",
                    ));
                }
            };
            Ok(Request::Submit {
                spec: Box::new(spec),
                workdir: PathBuf::from(workdir),
                session,
                checkout,
                no_cache,
                sandbox,
                read_patch,
            })
        }
        "cancel_action" => {
            let key = frame
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::usage("daemon.bad_request", "cancel_action needs key"))?;
            Ok(Request::Cancel {
                key: key.to_string(),
            })
        }
        "subscribe_events" => Ok(Request::Subscribe {
            since: frame
                .get("since")
                .and_then(Value::as_str)
                .map(str::to_string),
        }),
        "intel_query" => parse_intel_query(frame),
        "watch_register" => {
            let workdir = non_empty_str_field(frame, "workdir", "watch_register needs workdir")?;
            Ok(Request::WatchRegister {
                workdir: PathBuf::from(workdir),
            })
        }
        "watch_hash_files" => {
            let workdir = non_empty_str_field(frame, "workdir", "watch_hash_files needs workdir")?;
            let array = frame
                .get("paths")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    Error::usage("daemon.bad_request", "watch_hash_files needs paths")
                })?;
            if array.len() > MAX_HASH_BATCH {
                return Err(Error::usage(
                    "daemon.bad_request",
                    format!(
                        "watch_hash_files accepts at most {MAX_HASH_BATCH} paths (got {})",
                        array.len()
                    ),
                ));
            }
            let mut paths = Vec::with_capacity(array.len());
            for item in array {
                let text = item.as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
                    Error::usage(
                        "daemon.bad_request",
                        "watch_hash_files paths must be non-empty strings",
                    )
                })?;
                paths.push(PathBuf::from(text));
            }
            Ok(Request::WatchHashFiles {
                workdir: PathBuf::from(workdir),
                paths,
            })
        }
        "watch_status" => Ok(Request::WatchStatus),
        "status" => Ok(Request::Status),
        "shutdown" => {
            let if_idle = match frame.get("if_idle") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(Error::usage(
                        "daemon.bad_request",
                        "shutdown.if_idle must be a boolean",
                    ));
                }
            };
            Ok(Request::Shutdown { if_idle })
        }
        other => Err(Error::usage(
            "daemon.unknown_frame",
            format!("unknown frame type {other:?}"),
        )),
    }
}

fn non_empty_str_field<'a>(frame: &'a Frame, key: &str, msg: &str) -> Result<&'a str> {
    frame
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::usage("daemon.bad_request", msg))
}

fn parse_intel_query(frame: &Frame) -> Result<Request> {
    let value = frame
        .get("request")
        .cloned()
        .ok_or_else(|| Error::usage("daemon.bad_request", "intel_query needs request"))?;
    let request: xqua_intel::IntelRpcRequest = serde_json::from_value(value)
        .map_err(|err| Error::usage("daemon.bad_request", err.to_string()))?;
    Ok(Request::Intel(request))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_submit_frame() -> Value {
        json!({
            "type": "submit_action",
            "spec": {
                "tool": {
                    "invoked": "true",
                    "tool_path": "/usr/bin/true",
                    "file_hash": "0".repeat(64),
                    "version_hash": "0".repeat(64)
                },
                "argv": ["true"],
                "cwd": ".",
                "inputs": {},
                "env": {},
                "host": "h",
                "target": "t",
                "outputs": []
            },
            "workdir": "/tmp/ws"
        })
    }

    /// Clients of 0.11.2 do not send the key, and TCP is refused in their runs.
    #[test]
    fn test_frame_carries_own_loopback() {
        for own_loopback in [false, true] {
            let policy = xqua_os::SandboxPolicy {
                own_loopback,
                ..xqua_os::SandboxPolicy::default()
            };
            let mut frame = sandbox_value(&policy);
            assert_eq!(
                parse_sandbox(&frame).expect("frame").own_loopback,
                own_loopback
            );
            frame.as_object_mut().expect("map").remove("own_loopback");
            assert!(!parse_sandbox(&frame).expect("older frame").own_loopback);
        }
    }

    #[test]
    fn test_parse_submit_read_patch_variants() {
        let absent = parse_request(&base_submit_frame()).expect("absent");
        assert!(matches!(
            absent,
            Request::Submit {
                read_patch: None,
                ..
            }
        ));

        let mut with_null = base_submit_frame();
        with_null["read_patch"] = Value::Null;
        assert!(matches!(
            parse_request(&with_null).expect("null"),
            Request::Submit {
                read_patch: None,
                ..
            }
        ));

        for (raw, expected) in [
            ("auto", xqua_os::ReadPatchMode::Auto),
            ("require", xqua_os::ReadPatchMode::Require),
            ("off", xqua_os::ReadPatchMode::Off),
        ] {
            let mut frame = base_submit_frame();
            frame["read_patch"] = Value::String(raw.to_string());
            match parse_request(&frame).expect("valid") {
                Request::Submit { read_patch, .. } => assert_eq!(read_patch, Some(expected)),
                _ => panic!("expected Submit"),
            }
        }

        let mut bad_str = base_submit_frame();
        bad_str["read_patch"] = Value::String("bogus".to_string());
        assert_eq!(
            parse_request(&bad_str).expect_err("bad string").code,
            "daemon.bad_request"
        );

        let mut bad_type = base_submit_frame();
        bad_type["read_patch"] = json!(123);
        assert_eq!(
            parse_request(&bad_type).expect_err("bad type").code,
            "daemon.bad_request"
        );
    }

    #[test]
    fn test_parse_shutdown_if_idle() {
        assert!(matches!(
            parse_request(&json!({"type": "shutdown"})).expect("absent"),
            Request::Shutdown { if_idle: false }
        ));
        assert!(matches!(
            parse_request(&json!({"type": "shutdown", "if_idle": Value::Null})).expect("null"),
            Request::Shutdown { if_idle: false }
        ));
        assert!(matches!(
            parse_request(&json!({"type": "shutdown", "if_idle": false})).expect("false"),
            Request::Shutdown { if_idle: false }
        ));
        assert!(matches!(
            parse_request(&json!({"type": "shutdown", "if_idle": true})).expect("true"),
            Request::Shutdown { if_idle: true }
        ));
        assert_eq!(
            parse_request(&json!({"type": "shutdown", "if_idle": "yes"}))
                .expect_err("bad type")
                .code,
            "daemon.bad_request"
        );
    }

    #[test]
    fn test_parse_intel_query_round_trip() {
        let index = json!({
            "type": "intel_query",
            "request": {
                "op": "index",
                "start_dir": "/ws",
                "rev": null,
                "rebuild": true
            }
        });
        match parse_request(&index).expect("index") {
            Request::Intel(xqua_intel::IntelRpcRequest::Index {
                start_dir,
                rev,
                rebuild,
            }) => {
                assert_eq!(start_dir, PathBuf::from("/ws"));
                assert_eq!(rev, None);
                assert!(rebuild);
            }
            other => panic!("expected index, got {other:?}"),
        }

        let symbols = json!({
            "type": "intel_query",
            "request": {
                "op": "symbols",
                "start_dir": "/ws",
                "query": {
                    "query": "foo",
                    "packages": ["a"],
                    "kinds": [],
                    "file": null,
                    "language": null,
                    "public_only": false,
                    "limit": 10
                }
            }
        });
        assert!(matches!(
            parse_request(&symbols).expect("symbols"),
            Request::Intel(xqua_intel::IntelRpcRequest::Symbols { .. })
        ));

        let impact = json!({
            "type": "intel_query",
            "request": {
                "op": "impact",
                "start_dir": "/ws",
                "request": {
                    "base_ref": null,
                    "session_base_commit": "abc",
                    "files": null
                }
            }
        });
        assert!(matches!(
            parse_request(&impact).expect("impact"),
            Request::Intel(xqua_intel::IntelRpcRequest::Impact { .. })
        ));

        let context = json!({
            "type": "intel_query",
            "request": {
                "op": "context",
                "start_dir": "/ws",
                "request": {
                    "query": null,
                    "packages": [],
                    "file": null,
                    "affected": false,
                    "base_ref": null,
                    "session_base_commit": null,
                    "budget_bytes": 0,
                    "hops": 1,
                    "include_tests": false
                }
            }
        });
        assert!(matches!(
            parse_request(&context).expect("context"),
            Request::Intel(xqua_intel::IntelRpcRequest::Context { .. })
        ));

        let prune = json!({
            "type": "intel_query",
            "request": {
                "op": "prune_test_targets",
                "start_dir": "/ws",
                "request": {
                    "filters": ["foo"],
                    "exact": false,
                    "skips": [],
                    "list_only": false,
                    "unknown_flag": false,
                    "include_doctests": true,
                    "candidates": []
                }
            }
        });
        assert!(matches!(
            parse_request(&prune).expect("prune"),
            Request::Intel(xqua_intel::IntelRpcRequest::PruneTestTargets { .. })
        ));

        let failure = json!({
            "type": "intel_query",
            "request": {
                "op": "failure_context",
                "start_dir": "/ws",
                "request": {
                    "seeds": [{
                        "suite": "demo",
                        "test": "tests::adds",
                        "file": "src/lib.rs",
                        "line": 13,
                        "message": "assertion failed"
                    }],
                    "budget_bytes": 8192
                }
            }
        });
        let Request::Intel(parsed) = parse_request(&failure).expect("failure_context") else {
            panic!("expected intel request");
        };
        assert_eq!(required_capability_for(&parsed), CAP_INTEL_V2);
        assert!(matches!(
            parsed,
            xqua_intel::IntelRpcRequest::FailureContext { ref request, .. }
                if request.seeds[0].line == Some(13) && request.seeds[0].left.is_none()
        ));

        assert_eq!(
            parse_request(&json!({"type": "intel_query"}))
                .expect_err("missing request")
                .code,
            "daemon.bad_request"
        );
    }

    struct ChunkedReader {
        steps: Vec<io::Result<Vec<u8>>>,
        idx: usize,
        pos: usize,
    }

    impl Read for ChunkedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            while self.idx < self.steps.len() {
                match &self.steps[self.idx] {
                    Ok(chunk) => {
                        if self.pos >= chunk.len() {
                            self.idx += 1;
                            self.pos = 0;
                            continue;
                        }
                        let take = (chunk.len() - self.pos).min(buf.len());
                        buf[..take].copy_from_slice(&chunk[self.pos..self.pos + take]);
                        self.pos += take;
                        return Ok(take);
                    }
                    Err(e) => {
                        let kind = e.kind();
                        self.idx += 1;
                        return Err(io::Error::new(kind, "simulated"));
                    }
                }
            }
            Ok(0)
        }
    }

    #[test]
    fn test_read_frame_cancellable_preserves_partial_bytes() {
        let payload = br#"{"type":"status","ok":true}"#;
        let len_bytes = (payload.len() as u32).to_be_bytes();
        let mut reader = ChunkedReader {
            steps: vec![
                Ok(len_bytes[..2].to_vec()),
                Err(io::Error::from(io::ErrorKind::TimedOut)),
                Ok(len_bytes[2..].to_vec()),
                Err(io::Error::from(io::ErrorKind::WouldBlock)),
                Ok(payload[..7].to_vec()),
                Err(io::Error::from(io::ErrorKind::Interrupted)),
                Ok(payload[7..].to_vec()),
            ],
            idx: 0,
            pos: 0,
        };
        let mut polls = 0usize;
        let frame = read_frame_cancellable(&mut reader, || {
            polls += 1;
            Ok(())
        })
        .expect("frame");
        assert_eq!(frame["type"].as_str(), Some("status"));
        assert_eq!(frame["ok"].as_bool(), Some(true));
        assert!(polls >= 4);
    }

    #[test]
    fn test_read_frame_cancellable_returns_cancelled() {
        let mut reader = ChunkedReader {
            steps: vec![Err(io::Error::from(io::ErrorKind::TimedOut))],
            idx: 0,
            pos: 0,
        };
        let mut polls = 0usize;
        let err = read_frame_cancellable(&mut reader, || {
            polls += 1;
            if polls >= 2 {
                Err(Error::operational(xqua_build::RUN_CANCELLED, "cancelled"))
            } else {
                Ok(())
            }
        })
        .expect_err("cancelled");
        assert!(matches!(err, FrameError::Cancelled));
    }

    #[test]
    fn test_parse_watch_requests() {
        assert!(matches!(
            parse_request(&json!({"type": "watch_status"})).expect("watch_status"),
            Request::WatchStatus
        ));

        match parse_request(&json!({"type": "watch_register", "workdir": "/ws"}))
            .expect("watch_register")
        {
            Request::WatchRegister { workdir } => assert_eq!(workdir, PathBuf::from("/ws")),
            other => panic!("expected WatchRegister, got {other:?}"),
        }

        assert_eq!(
            parse_request(&json!({"type": "watch_register"}))
                .expect_err("missing workdir")
                .code,
            "daemon.bad_request"
        );
        assert_eq!(
            parse_request(&json!({"type": "watch_register", "workdir": ""}))
                .expect_err("empty workdir")
                .code,
            "daemon.bad_request"
        );

        let paths: Vec<String> = (0..MAX_HASH_BATCH).map(|i| format!("f{i}.rs")).collect();
        match parse_request(&json!({
            "type": "watch_hash_files",
            "workdir": "/ws",
            "paths": paths,
        }))
        .expect("max batch")
        {
            Request::WatchHashFiles { workdir, paths } => {
                assert_eq!(workdir, PathBuf::from("/ws"));
                assert_eq!(paths.len(), MAX_HASH_BATCH);
            }
            other => panic!("expected WatchHashFiles, got {other:?}"),
        }

        let too_many: Vec<String> = (0..=MAX_HASH_BATCH).map(|i| format!("f{i}.rs")).collect();
        let err = parse_request(&json!({
            "type": "watch_hash_files",
            "workdir": "/ws",
            "paths": too_many,
        }))
        .expect_err("over max batch");
        assert_eq!(err.code, "daemon.bad_request");
        assert_eq!(err.exit, 1);

        assert_eq!(
            parse_request(&json!({"type": "watch_hash_files", "workdir": "/ws"}))
                .expect_err("missing paths")
                .code,
            "daemon.bad_request"
        );
    }
}
