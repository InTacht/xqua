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
/// Oldest supported protocol.
pub const PROTO_MIN: u32 = 1;
/// Newest supported protocol.
pub const PROTO_MAX: u32 = 1;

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
    Shutdown,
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
        rw_files: path_list(value, "rw_files")?,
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
        "status" => Ok(Request::Status),
        "shutdown" => Ok(Request::Shutdown),
        other => Err(Error::usage(
            "daemon.unknown_frame",
            format!("unknown frame type {other:?}"),
        )),
    }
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
}
