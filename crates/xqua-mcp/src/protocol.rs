//! MCP JSON-RPC 2.0 protocol types, lifecycle state machine, and request dispatch.

use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
};

use serde_json::{Map, Value, json};

use crate::{
    catalog::{
        self, DetailLevel, PromptName, ToolName, ToolOutcome, finalize_tool_result,
        handle_discover, validate_tool_arguments,
    },
    framing::{FrameEvent, FrameReader, MAX_FRAME_BYTES, WriteOutcome, write_frame},
};

/// Supported MCP protocol versions in preference order.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

/// Default negotiated protocol version when client sends an unknown version.
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";

/// JSON-RPC 2.0 error codes.
pub const ERR_PARSE: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;
pub const ERR_INTERNAL: i64 = -32603;
pub const ERR_NOT_INITIALIZED: i64 = -32002;

const SERVER_INSTRUCTIONS: &str = "xqua offline developer toolchain. Call xqua_discover for full operation schemas and CLI equivalents. Prefer xqua_intel before whole-file reads and xqua_build with affected=true for fast test loops.";

/// Canonical JSON-RPC 2.0 request ID.
///
/// `Int(i64)` covers `i64::MIN..=i64::MAX`, `Uint(u64)` covers integers strictly
/// greater than `i64::MAX`, and `Str(String)` covers string IDs. Floats,
/// booleans, arrays, objects, and `null` are unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestId {
    Int(i64),
    Uint(u64),
    Str(String),
}

impl RequestId {
    /// Parse and canonicalize a JSON-RPC `id` field value.
    pub fn from_value(value: &Value) -> Result<Self, &'static str> {
        match value {
            Value::String(s) => Ok(Self::Str(s.clone())),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(Self::Int(i))
                } else if let Some(u) = n.as_u64() {
                    Ok(Self::Uint(u))
                } else {
                    Err("request id must be an integer or string, not a float")
                }
            }
            _ => Err("request id must be an integer or string"),
        }
    }

    /// Convert back to a JSON value preserving exact numeric/string form.
    pub fn to_value(&self) -> Value {
        match self {
            Self::Int(i) => json!(i),
            Self::Uint(u) => json!(u),
            Self::Str(s) => Value::String(s.clone()),
        }
    }
}

/// Closed MCP session lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifecycle {
    Uninitialized,
    Initialized { negotiated_version: &'static str },
}

/// Protocol-level error returned by a tool handler before producing a tool result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolCallError {
    /// Parameter error mapped to JSON-RPC `-32602`.
    InvalidParams(String),
    /// Unexpected internal error mapped to JSON-RPC `-32603`.
    Internal(String),
}

/// Reason the MCP server loop exited cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitReason {
    /// Input stream reached EOF.
    Eof,
    /// Output pipe closed (`BrokenPipe`).
    Disconnected,
    /// Termination signal requested clean shutdown (exit 130).
    Interrupted,
}

/// In-process tool dispatcher implemented by `xqua-cli`.
pub trait McpHandler {
    /// Execute one validated tool call (excluding `xqua_discover`, which is
    /// served statically by `xqua-mcp`).
    fn call_tool(
        &mut self,
        tool: ToolName,
        op: Option<&'static str>,
        detail: DetailLevel,
        arguments: &BTreeMap<String, Value>,
    ) -> Result<ToolOutcome, ToolCallError>;
}

/// Synchronous single-client MCP stdio server.
pub struct Server<'a, H> {
    handler: &'a mut H,
    lifecycle: Lifecycle,
    server_version: &'static str,
}

impl<'a, H: McpHandler> Server<'a, H> {
    /// Construct a new server in [`Lifecycle::Uninitialized`].
    pub fn new(handler: &'a mut H) -> Self {
        Self {
            handler,
            lifecycle: Lifecycle::Uninitialized,
            server_version: env!("CARGO_PKG_VERSION"),
        }
    }

    /// Current lifecycle state.
    pub fn lifecycle(&self) -> Lifecycle {
        self.lifecycle
    }

    /// Run the synchronous JSON-RPC 2.0 stdio loop until EOF, disconnect,
    /// termination signal, or unrecoverable transport I/O error.
    pub fn run<R: Read, W: Write>(
        &mut self,
        reader: R,
        mut writer: W,
        should_stop: &dyn Fn() -> bool,
    ) -> io::Result<ExitReason> {
        let mut frames = FrameReader::new(reader);
        loop {
            if should_stop() {
                return Ok(ExitReason::Interrupted);
            }
            match frames.read_frame(should_stop)? {
                FrameEvent::Eof => return Ok(ExitReason::Eof),
                FrameEvent::Interrupted => return Ok(ExitReason::Interrupted),
                FrameEvent::Oversized { bytes_discarded } => {
                    let resp = error_response(
                        None,
                        ERR_INVALID_REQUEST,
                        format!(
                            "frame exceeded {MAX_FRAME_BYTES} byte limit ({bytes_discarded} bytes discarded)"
                        ),
                    );
                    if write_frame(&mut writer, &resp)? == WriteOutcome::Disconnected {
                        return Ok(ExitReason::Disconnected);
                    }
                }
                FrameEvent::Line(bytes) => {
                    if let Some(resp) = self.handle_line(&bytes)
                        && write_frame(&mut writer, &resp)? == WriteOutcome::Disconnected
                    {
                        return Ok(ExitReason::Disconnected);
                    }
                    if should_stop() {
                        return Ok(ExitReason::Interrupted);
                    }
                }
            }
        }
    }

    /// Process one framed line and return an optional JSON-RPC response object.
    pub fn handle_line(&mut self, line: &[u8]) -> Option<Value> {
        let text = match std::str::from_utf8(line) {
            Ok(s) => s,
            Err(_) => {
                return Some(error_response(
                    None,
                    ERR_PARSE,
                    "invalid UTF-8 in JSON-RPC frame",
                ));
            }
        };

        let value: Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(err) => {
                return Some(error_response(
                    None,
                    ERR_PARSE,
                    format!("malformed JSON: {err}"),
                ));
            }
        };

        let Value::Object(map) = value else {
            return Some(error_response(
                None,
                ERR_INVALID_REQUEST,
                "JSON-RPC message must be a JSON object (batch arrays are unsupported)",
            ));
        };

        // M6: distinguish explicit `"id": null` (-32600) from absent `"id"` (notification).
        let id = if map.contains_key("id") {
            match RequestId::from_value(&map["id"]) {
                Ok(parsed) => Some(parsed),
                Err(msg) => return Some(error_response(None, ERR_INVALID_REQUEST, msg)),
            }
        } else {
            None
        };

        if map.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(error_response(
                id.as_ref(),
                ERR_INVALID_REQUEST,
                "jsonrpc field must equal \"2.0\"",
            ));
        }

        let Some(method) = map.get("method").and_then(Value::as_str) else {
            return Some(error_response(
                id.as_ref(),
                ERR_INVALID_REQUEST,
                "method field must be a string",
            ));
        };
        if method.is_empty() {
            return Some(error_response(
                id.as_ref(),
                ERR_INVALID_REQUEST,
                "method field must not be empty",
            ));
        }

        // M6: reject `notifications/*` carrying an `"id"` with -32600; ignore valid notifications silently.
        if method.starts_with("notifications/") {
            if id.is_some() {
                return Some(error_response(
                    id.as_ref(),
                    ERR_INVALID_REQUEST,
                    "notification methods must not include an id",
                ));
            }
            if method == "notifications/cancelled" {
                eprintln!("xqua mcp: received notifications/cancelled");
            }
            return None;
        }

        // M6: ignore any request-only or unknown method lacking `"id"` without mutating Lifecycle.
        let req_id = id?;

        let params = map.get("params");
        let response = match self.dispatch_request(method, params) {
            Ok(result) => ok_response(&req_id, result),
            Err((code, msg)) => error_response(Some(&req_id), code, msg),
        };
        Some(response)
    }

    fn dispatch_request(
        &mut self,
        method: &str,
        params: Option<&Value>,
    ) -> Result<Value, (i64, String)> {
        match method {
            "initialize" => self.handle_initialize(params),
            "ping" => {
                validate_empty_or_null_params(params, false)?;
                Ok(json!({}))
            }
            "tools/list" => {
                self.require_initialized()?;
                validate_empty_or_null_params(params, true)?;
                Ok(catalog::tools_list_value())
            }
            "tools/call" => {
                self.require_initialized()?;
                self.handle_tools_call(params)
            }
            "prompts/list" => {
                self.require_initialized()?;
                validate_empty_or_null_params(params, true)?;
                Ok(catalog::prompts_list_value())
            }
            "prompts/get" => {
                self.require_initialized()?;
                self.handle_prompts_get(params)
            }
            _ => Err((ERR_METHOD_NOT_FOUND, format!("method not found: {method}"))),
        }
    }

    fn require_initialized(&self) -> Result<(), (i64, String)> {
        match self.lifecycle {
            Lifecycle::Initialized { .. } => Ok(()),
            Lifecycle::Uninitialized => Err((
                ERR_NOT_INITIALIZED,
                "server not initialized; call initialize first".to_string(),
            )),
        }
    }

    fn handle_initialize(&mut self, params: Option<&Value>) -> Result<Value, (i64, String)> {
        if matches!(self.lifecycle, Lifecycle::Initialized { .. }) {
            return Err((
                ERR_INVALID_REQUEST,
                "server is already initialized".to_string(),
            ));
        }
        let Some(Value::Object(map)) = params else {
            return Err((
                ERR_INVALID_PARAMS,
                "initialize requires an object params with protocolVersion".to_string(),
            ));
        };
        let Some(client_version) = map.get("protocolVersion").and_then(Value::as_str) else {
            return Err((
                ERR_INVALID_PARAMS,
                "initialize params.protocolVersion must be a non-empty string".to_string(),
            ));
        };
        if client_version.is_empty() {
            return Err((
                ERR_INVALID_PARAMS,
                "initialize params.protocolVersion must not be empty".to_string(),
            ));
        }

        let negotiated = SUPPORTED_PROTOCOL_VERSIONS
            .iter()
            .copied()
            .find(|&v| v == client_version)
            .unwrap_or(DEFAULT_PROTOCOL_VERSION);

        self.lifecycle = Lifecycle::Initialized {
            negotiated_version: negotiated,
        };

        Ok(json!({
            "capabilities": {
                "prompts": { "listChanged": false },
                "tools": { "listChanged": false },
            },
            "instructions": SERVER_INSTRUCTIONS,
            "protocolVersion": negotiated,
            "serverInfo": {
                "name": "xqua",
                "version": self.server_version,
            },
        }))
    }

    fn handle_tools_call(&mut self, params: Option<&Value>) -> Result<Value, (i64, String)> {
        let Some(Value::Object(map)) = params else {
            return Err((
                ERR_INVALID_PARAMS,
                "tools/call requires an object params".to_string(),
            ));
        };
        let Some(name) = map.get("name").and_then(Value::as_str) else {
            return Err((
                ERR_INVALID_PARAMS,
                "tools/call requires a string params.name".to_string(),
            ));
        };
        let tool = ToolName::parse(name)
            .ok_or_else(|| (ERR_INVALID_PARAMS, format!("unknown tool: {name}")))?;

        let arguments: BTreeMap<String, Value> = match map.get("arguments") {
            None | Some(Value::Null) => BTreeMap::new(),
            Some(Value::Object(obj)) => obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            Some(_) => {
                return Err((
                    ERR_INVALID_PARAMS,
                    "tools/call params.arguments must be a JSON object".to_string(),
                ));
            }
        };

        let validated =
            validate_tool_arguments(tool, &arguments).map_err(|msg| (ERR_INVALID_PARAMS, msg))?;

        let outcome = if tool == ToolName::XquaDiscover {
            let data = handle_discover(&arguments, validated.detail)
                .map_err(|msg| (ERR_INVALID_PARAMS, msg))?;
            ToolOutcome::Ok { data }
        } else {
            match self
                .handler
                .call_tool(validated.tool, validated.op, validated.detail, &arguments)
            {
                Ok(outcome) => outcome,
                Err(ToolCallError::InvalidParams(msg)) => return Err((ERR_INVALID_PARAMS, msg)),
                Err(ToolCallError::Internal(msg)) => return Err((ERR_INTERNAL, msg)),
            }
        };

        let call_result =
            finalize_tool_result(validated.tool, validated.op, validated.detail, outcome)
                .map_err(|err| (ERR_INTERNAL, format!("failed to encode tool result: {err}")))?;
        serde_json::to_value(&call_result)
            .map_err(|err| (ERR_INTERNAL, format!("failed to encode tool result: {err}")))
    }

    fn handle_prompts_get(&self, params: Option<&Value>) -> Result<Value, (i64, String)> {
        let Some(Value::Object(map)) = params else {
            return Err((
                ERR_INVALID_PARAMS,
                "prompts/get requires an object params".to_string(),
            ));
        };
        let Some(name) = map.get("name").and_then(Value::as_str) else {
            return Err((
                ERR_INVALID_PARAMS,
                "prompts/get requires a string params.name".to_string(),
            ));
        };
        let prompt = PromptName::parse(name)
            .ok_or_else(|| (ERR_INVALID_PARAMS, format!("unknown prompt: {name}")))?;
        if let Some(args) = map.get("arguments") {
            match args {
                Value::Null => {}
                Value::Object(obj) if obj.is_empty() => {}
                _ => {
                    return Err((
                        ERR_INVALID_PARAMS,
                        format!("prompt `{name}` accepts no arguments"),
                    ));
                }
            }
        }
        Ok(catalog::prompts_get_value(prompt))
    }
}

fn validate_empty_or_null_params(
    params: Option<&Value>,
    allow_null_cursor: bool,
) -> Result<(), (i64, String)> {
    match params {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Object(map)) => {
            for (key, value) in map {
                if key == "_meta" {
                    continue;
                }
                if allow_null_cursor && key == "cursor" {
                    if !value.is_null() {
                        return Err((
                            ERR_INVALID_PARAMS,
                            "pagination cursor is not supported".to_string(),
                        ));
                    }
                    continue;
                }
                return Err((ERR_INVALID_PARAMS, format!("unexpected parameter `{key}`")));
            }
            Ok(())
        }
        Some(_) => Err((
            ERR_INVALID_PARAMS,
            "params must be omitted, null, or a JSON object".to_string(),
        )),
    }
}

fn ok_response(id: &RequestId, result: Value) -> Value {
    let mut map = Map::new();
    map.insert("id".to_string(), id.to_value());
    map.insert("jsonrpc".to_string(), Value::String("2.0".to_string()));
    map.insert("result".to_string(), result);
    Value::Object(map)
}

fn error_response(id: Option<&RequestId>, code: i64, message: impl Into<String>) -> Value {
    let mut err = Map::new();
    err.insert("code".to_string(), json!(code));
    err.insert("message".to_string(), Value::String(message.into()));
    let mut map = Map::new();
    map.insert(
        "id".to_string(),
        id.map_or(Value::Null, RequestId::to_value),
    );
    map.insert("jsonrpc".to_string(), Value::String("2.0".to_string()));
    map.insert("error".to_string(), Value::Object(err));
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    struct EchoHandler;

    impl McpHandler for EchoHandler {
        fn call_tool(
            &mut self,
            tool: ToolName,
            op: Option<&'static str>,
            _detail: DetailLevel,
            arguments: &BTreeMap<String, Value>,
        ) -> Result<ToolOutcome, ToolCallError> {
            Ok(ToolOutcome::Ok {
                data: json!({
                    "tool": tool.as_str(),
                    "op": op,
                    "args": arguments,
                }),
            })
        }
    }

    fn run_session(lines: &[&str]) -> Vec<Value> {
        let mut input = String::new();
        for line in lines {
            input.push_str(line);
            input.push('\n');
        }
        let mut handler = EchoHandler;
        let mut server = Server::new(&mut handler);
        let mut out = Vec::new();
        let exit = server
            .run(Cursor::new(input.into_bytes()), &mut out, &|| false)
            .unwrap();
        assert_eq!(exit, ExitReason::Eof);
        let text = String::from_utf8(out).unwrap();
        text.lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect()
    }

    #[test]
    fn test_handshake_and_lifecycle_guards() {
        let responses = run_session(&[
            // tools/list before initialize -> -32002
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            // ping before initialize -> {}
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            // initialize without id (notification) must NOT mutate lifecycle (M6)
            r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            // still uninitialized -> -32002
            r#"{"jsonrpc":"2.0","id":3,"method":"prompts/list"}"#,
            // real initialize negotiates version
            r#"{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            // notifications/initialized emits 0 bytes
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            // duplicate initialize -> -32600
            r#"{"jsonrpc":"2.0","id":5,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            // tools/list with null params succeeds (M6)
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/list","params":null}"#,
            // ping with {} params succeeds (M6)
            r#"{"jsonrpc":"2.0","id":7,"method":"ping","params":{}}"#,
        ]);

        assert_eq!(responses.len(), 7);
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[0]["error"]["code"], ERR_NOT_INITIALIZED);

        assert_eq!(responses[1]["id"], 2);
        assert_eq!(responses[1]["result"], json!({}));

        assert_eq!(responses[2]["id"], 3);
        assert_eq!(responses[2]["error"]["code"], ERR_NOT_INITIALIZED);

        assert_eq!(responses[3]["id"], 4);
        assert_eq!(responses[3]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(responses[3]["result"]["serverInfo"]["name"], "xqua");

        assert_eq!(responses[4]["id"], 5);
        assert_eq!(responses[4]["error"]["code"], ERR_INVALID_REQUEST);

        assert_eq!(responses[5]["id"], 6);
        assert_eq!(responses[5]["result"]["tools"].as_array().unwrap().len(), 7);

        assert_eq!(responses[6]["id"], 7);
        assert_eq!(responses[6]["result"], json!({}));
    }

    #[test]
    fn test_protocol_error_matrix() {
        let mut handler = EchoHandler;
        let mut server = Server::new(&mut handler);

        // Non-UTF-8 -> -32700
        let r = server.handle_line(&[0xff, 0xfe]).unwrap();
        assert_eq!(r["error"]["code"], ERR_PARSE);
        assert!(r["id"].is_null());

        // Malformed JSON -> -32700
        let r = server.handle_line(b"{not json").unwrap();
        assert_eq!(r["error"]["code"], ERR_PARSE);
        assert!(r["id"].is_null());

        // Batch array -> -32600
        let r = server
            .handle_line(br#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#)
            .unwrap();
        assert_eq!(r["error"]["code"], ERR_INVALID_REQUEST);

        // Wrong jsonrpc -> -32600 with preserved id
        let r = server
            .handle_line(br#"{"jsonrpc":"1.0","id":"req-1","method":"ping"}"#)
            .unwrap();
        assert_eq!(r["error"]["code"], ERR_INVALID_REQUEST);
        assert_eq!(r["id"], "req-1");

        // Float id -> -32600
        let r = server
            .handle_line(br#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#)
            .unwrap();
        assert_eq!(r["error"]["code"], ERR_INVALID_REQUEST);

        // Explicit `"id": null` -> -32600 (M6)
        let r = server
            .handle_line(br#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#)
            .unwrap();
        assert_eq!(r["error"]["code"], ERR_INVALID_REQUEST);

        // notifications/* with an id -> -32600 (M6)
        let r = server
            .handle_line(br#"{"jsonrpc":"2.0","id":9,"method":"notifications/initialized"}"#)
            .unwrap();
        assert_eq!(r["error"]["code"], ERR_INVALID_REQUEST);
        assert_eq!(r["id"], 9);

        // Unknown notification without id -> None (0 bytes)
        assert!(
            server
                .handle_line(br#"{"jsonrpc":"2.0","method":"notifications/foo"}"#)
                .is_none()
        );

        // Unknown method with id -> -32601
        let r = server
            .handle_line(br#"{"jsonrpc":"2.0","id":-1,"method":"no/such"}"#)
            .unwrap();
        assert_eq!(r["error"]["code"], ERR_METHOD_NOT_FOUND);
        assert_eq!(r["id"], -1);

        // Exact id preservation: 0, -1, u64::MAX, string
        let r0 = server
            .handle_line(br#"{"jsonrpc":"2.0","id":0,"method":"ping"}"#)
            .unwrap();
        assert_eq!(r0["id"], 0);
        let rmax = server
            .handle_line(
                format!(r#"{{"jsonrpc":"2.0","id":{},"method":"ping"}}"#, u64::MAX).as_bytes(),
            )
            .unwrap();
        assert_eq!(rmax["id"], json!(u64::MAX));

        // Initialize first for tools/prompts checks.
        let init = server
            .handle_line(
                br#"{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"unknown-ver"}}"#,
            )
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], DEFAULT_PROTOCOL_VERSION);

        // Non-null cursor -> -32602
        let bad_cursor = server
            .handle_line(
                br#"{"jsonrpc":"2.0","id":10,"method":"tools/list","params":{"cursor":"next"}}"#,
            )
            .unwrap();
        assert_eq!(bad_cursor["error"]["code"], ERR_INVALID_PARAMS);

        // Unknown tool -> -32602
        let bad_tool = server
            .handle_line(
                br#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"xqua_exec","arguments":{}}}"#,
            )
            .unwrap();
        assert_eq!(bad_tool["error"]["code"], ERR_INVALID_PARAMS);

        // Unknown op -> -32602
        let bad_op = server
            .handle_line(
                br#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"xqua_intel","arguments":{"op":"bogus"}}}"#,
            )
            .unwrap();
        assert_eq!(bad_op["error"]["code"], ERR_INVALID_PARAMS);

        // Unknown field (additionalProperties: false) -> -32602
        let extra_field = server
            .handle_line(
                br#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"xqua_workspace","arguments":{"op":"ls","sneaky":true}}}"#,
            )
            .unwrap();
        assert_eq!(extra_field["error"]["code"], ERR_INVALID_PARAMS);

        // xqua_intel limit=0 or >500 -> -32602 (M8)
        for bad_limit in [0u64, 501u64] {
            let msg = format!(
                r#"{{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{{"name":"xqua_intel","arguments":{{"op":"symbols","limit":{bad_limit}}}}}}}"#
            );
            let resp = server.handle_line(msg.as_bytes()).unwrap();
            assert_eq!(resp["error"]["code"], ERR_INVALID_PARAMS);
        }

        // Unknown prompt -> -32602
        let bad_prompt = server
            .handle_line(
                br#"{"jsonrpc":"2.0","id":15,"method":"prompts/get","params":{"name":"missing"}}"#,
            )
            .unwrap();
        assert_eq!(bad_prompt["error"]["code"], ERR_INVALID_PARAMS);
    }
}
