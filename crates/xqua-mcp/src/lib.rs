//! Thin deterministic stdio MCP protocol crate for `xqua`.
//!
//! Pure protocol framing, JSON-RPC 2.0 lifecycle state machine, static 7-tool
//! and 2-prompt catalog, `xqua_discover` progressive loader, and structural
//! byte-budget truncation with zero workspace dependencies.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod framing;
pub mod protocol;

pub use catalog::{
    COMPACT_EXCERPT_BYTES, CallToolResult, DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES,
    DEFAULT_INTEL_SYMBOLS_LIMIT, DetailLevel, FULL_EXCERPT_BYTES, MAX_COMPACT_RESULT_BYTES,
    MAX_FAILURE_CONTEXT_BUDGET_BYTES, MAX_FULL_RESULT_BYTES, MAX_INTEL_SYMBOLS_LIMIT,
    MAX_TOOLS_LIST_BYTES, MIN_FAILURE_CONTEXT_BUDGET_BYTES, PromptName, TextContent, ToolName,
    ToolOutcome, apply_budget, finalize_tool_result, truncate_utf8,
};
pub use framing::{
    FrameEvent, FrameReader, MAX_FRAME_BYTES, WriteOutcome, canonical_json_bytes,
    canonical_json_string, write_frame,
};
pub use protocol::{
    DEFAULT_PROTOCOL_VERSION, ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND, ERR_NOT_INITIALIZED, ERR_PARSE, ExitReason, Lifecycle, McpHandler,
    RequestId, SUPPORTED_PROTOCOL_VERSIONS, Server, ToolCallError,
};
