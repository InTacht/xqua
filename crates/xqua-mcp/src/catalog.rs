//! Single-source-of-truth 7-tool catalog, `xqua_discover` progressive loader,
//! static prompts, argument validation, and structural JSON byte-budgeting.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::framing::{canonical_json_bytes, canonical_json_string};

/// Maximum serialized JSON byte size for `tools/list`.
pub const MAX_TOOLS_LIST_BYTES: usize = 8_192;

/// Maximum canonical `structuredContent` byte size for `detail: "compact"`.
pub const MAX_COMPACT_RESULT_BYTES: usize = 32_768;

/// Maximum canonical `structuredContent` byte size for `detail: "full"`.
pub const MAX_FULL_RESULT_BYTES: usize = 262_144;

/// Maximum stderr/diagnostic excerpt size for `detail: "compact"`.
pub const COMPACT_EXCERPT_BYTES: usize = 8_192;

/// Maximum stderr/diagnostic excerpt size for `detail: "full"`.
pub const FULL_EXCERPT_BYTES: usize = 65_536;

/// Default `xqua_intel` `symbols` limit.
pub const DEFAULT_INTEL_SYMBOLS_LIMIT: usize = 50;

/// Maximum `xqua_intel` `symbols` limit.
pub const MAX_INTEL_SYMBOLS_LIMIT: usize = 500;

/// Default `xqua_intel` `context` byte budget.
pub const DEFAULT_INTEL_CONTEXT_BUDGET_BYTES: usize = 16_384;

/// Minimum `xqua_intel` `context` byte budget.
pub const MIN_INTEL_CONTEXT_BUDGET_BYTES: usize = 1_024;

/// Maximum `xqua_intel` `context` byte budget.
pub const MAX_INTEL_CONTEXT_BUDGET_BYTES: usize = 65_536;

/// Default `xqua_intel` `context` reference hop depth.
pub const DEFAULT_INTEL_CONTEXT_HOPS: u8 = 1;

/// Maximum `xqua_intel` `context` reference hop depth.
pub const MAX_INTEL_CONTEXT_HOPS: u8 = 2;

/// Default `xqua_build` `test` one-shot `failure_context` byte budget.
pub const DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES: usize = 8_192;

/// Minimum `xqua_build` `test` `context_budget_bytes`.
pub const MIN_FAILURE_CONTEXT_BUDGET_BYTES: usize = 1_024;

/// Maximum `xqua_build` `test` `context_budget_bytes`.
pub const MAX_FAILURE_CONTEXT_BUDGET_BYTES: usize = 32_768;

/// Output verbosity level for tool responses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DetailLevel {
    #[default]
    Compact,
    Full,
}

impl DetailLevel {
    /// Parse `"compact"` or `"full"`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "compact" => Some(Self::Compact),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    /// Canonical string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Full => "full",
        }
    }

    /// Canonical byte budget for `structuredContent`.
    pub const fn result_budget(self) -> usize {
        match self {
            Self::Compact => MAX_COMPACT_RESULT_BYTES,
            Self::Full => MAX_FULL_RESULT_BYTES,
        }
    }

    /// Excerpt cap for CAS diagnostic blobs.
    pub const fn excerpt_budget(self) -> usize {
        match self {
            Self::Compact => COMPACT_EXCERPT_BYTES,
            Self::Full => FULL_EXCERPT_BYTES,
        }
    }
}

/// Closed set of 7 MCP tools exposed by `xqua mcp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ToolName {
    XquaDiscover,
    XquaIntel,
    XquaBuild,
    XquaFmt,
    XquaSession,
    XquaGate,
    XquaWorkspace,
}

impl ToolName {
    /// All 7 tools in stable catalog order.
    pub const ALL: [Self; 7] = [
        Self::XquaDiscover,
        Self::XquaIntel,
        Self::XquaBuild,
        Self::XquaFmt,
        Self::XquaSession,
        Self::XquaGate,
        Self::XquaWorkspace,
    ];

    /// Parse an exact tool name.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "xqua_discover" => Some(Self::XquaDiscover),
            "xqua_intel" => Some(Self::XquaIntel),
            "xqua_build" => Some(Self::XquaBuild),
            "xqua_fmt" => Some(Self::XquaFmt),
            "xqua_session" => Some(Self::XquaSession),
            "xqua_gate" => Some(Self::XquaGate),
            "xqua_workspace" => Some(Self::XquaWorkspace),
            _ => None,
        }
    }

    /// Canonical tool name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XquaDiscover => "xqua_discover",
            Self::XquaIntel => "xqua_intel",
            Self::XquaBuild => "xqua_build",
            Self::XquaFmt => "xqua_fmt",
            Self::XquaSession => "xqua_session",
            Self::XquaGate => "xqua_gate",
            Self::XquaWorkspace => "xqua_workspace",
        }
    }
}

/// Closed set of 2 static prompts exposed by `xqua mcp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptName {
    XquaWorkflow,
    XquaGateChecklist,
}

impl PromptName {
    /// All static prompts in stable order.
    pub const ALL: [Self; 2] = [Self::XquaWorkflow, Self::XquaGateChecklist];

    /// Parse an exact prompt name.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "xqua_workflow" => Some(Self::XquaWorkflow),
            "xqua_gate_checklist" => Some(Self::XquaGateChecklist),
            _ => None,
        }
    }

    /// Canonical prompt name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XquaWorkflow => "xqua_workflow",
            Self::XquaGateChecklist => "xqua_gate_checklist",
        }
    }
}

#[derive(Clone, Copy)]
enum PropKind {
    Str,
    StrEnum(&'static [&'static str]),
    StrArray,
    Bool,
    IntRange { min: u64, max: u64 },
    ParamMap,
}

#[derive(Clone, Copy)]
struct PropSpec {
    name: &'static str,
    kind: PropKind,
    required: bool,
}

#[derive(Clone, Copy)]
struct OpDoc {
    op: &'static str,
    summary: &'static str,
    required_args: &'static [&'static str],
    optional_args: &'static [&'static str],
    defaults: &'static [(&'static str, &'static str)],
    notes: &'static str,
    error_codes: &'static [&'static str],
    cli: &'static str,
}

#[derive(Clone, Copy)]
struct ToolSpec {
    tool: ToolName,
    description: &'static str,
    properties: &'static [PropSpec],
    operations: &'static [OpDoc],
}

const TOOL_NAME_ENUM: &[&str] = &[
    "xqua_discover",
    "xqua_intel",
    "xqua_build",
    "xqua_fmt",
    "xqua_session",
    "xqua_gate",
    "xqua_workspace",
];
const DETAIL_ENUM: &[&str] = &["compact", "full"];
const INTEL_OP_ENUM: &[&str] = &[
    "index",
    "symbols",
    "impact",
    "context",
    "laws_check",
    "capabilities_check",
];
const BUILD_OP_ENUM: &[&str] = &[
    "check",
    "build",
    "lint",
    "clippy",
    "test",
    "fix",
    "prove",
    "prove_promote",
];
const PROVE_LANE_ENUM: &[&str] = &["all", "fuzz", "sim", "formal", "model"];
const BUILD_VIA_ENUM: &[&str] = &["native", "cargo"];
const READ_PATCH_ENUM: &[&str] = &["auto", "require", "off"];
const SESSION_OP_ENUM: &[&str] = &[
    "ls",
    "status",
    "new",
    "open",
    "snapshot",
    "snapshots",
    "restore",
    "fork",
    "stats",
    "gate",
    "land",
    "reconcile",
    "abandon",
    "recover",
    "lease_claim",
    "lease_release",
    "lease_ls",
    "queue_enter",
    "queue_step",
    "queue_leave",
    "queue_ls",
];
const SESSION_KIND_ENUM: &[&str] = &["work", "review"];
const GATE_OP_ENUM: &[&str] = &[
    "run",
    "evidence_ls",
    "evidence_show",
    "evidence_verify",
    "evidence_approve",
    "laws_eval",
];
const WORKSPACE_OP_ENUM: &[&str] = &["ls", "status", "doctor", "task_ls", "task_run"];

const DISCOVER_PROPS: &[PropSpec] = &[
    PropSpec {
        name: "tool",
        kind: PropKind::StrEnum(TOOL_NAME_ENUM),
        required: false,
    },
    PropSpec {
        name: "op",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "detail",
        kind: PropKind::StrEnum(DETAIL_ENUM),
        required: false,
    },
];

const INTEL_PROPS: &[PropSpec] = &[
    PropSpec {
        name: "op",
        kind: PropKind::StrEnum(INTEL_OP_ENUM),
        required: true,
    },
    PropSpec {
        name: "session",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "cwd",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "query",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "packages",
        kind: PropKind::StrArray,
        required: false,
    },
    PropSpec {
        name: "kinds",
        kind: PropKind::StrArray,
        required: false,
    },
    PropSpec {
        name: "file",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "profile",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "public_only",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "limit",
        kind: PropKind::IntRange {
            min: 1,
            max: MAX_INTEL_SYMBOLS_LIMIT as u64,
        },
        required: false,
    },
    PropSpec {
        name: "base",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "files",
        kind: PropKind::StrArray,
        required: false,
    },
    PropSpec {
        name: "rev",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "rebuild",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "affected",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "budget_bytes",
        kind: PropKind::IntRange {
            min: MIN_INTEL_CONTEXT_BUDGET_BYTES as u64,
            max: MAX_INTEL_CONTEXT_BUDGET_BYTES as u64,
        },
        required: false,
    },
    PropSpec {
        name: "hops",
        kind: PropKind::IntRange {
            min: 0,
            max: MAX_INTEL_CONTEXT_HOPS as u64,
        },
        required: false,
    },
    PropSpec {
        name: "include_tests",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "detail",
        kind: PropKind::StrEnum(DETAIL_ENUM),
        required: false,
    },
    PropSpec {
        name: "eco",
        kind: PropKind::StrEnum(ECO_ENUM),
        required: false,
    },
    PropSpec {
        name: "language",
        kind: PropKind::StrEnum(LANGUAGE_ENUM),
        required: false,
    },
];

const ECO_ENUM: &[&str] = &["rust", "js", "python", "go", "all"];
const LANGUAGE_ENUM: &[&str] = &["rust", "js", "ts", "py", "go"];

const BUILD_PROPS: &[PropSpec] = &[
    PropSpec {
        name: "op",
        kind: PropKind::StrEnum(BUILD_OP_ENUM),
        required: true,
    },
    PropSpec {
        name: "session",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "cwd",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "manifest_path",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "eco",
        kind: PropKind::StrEnum(ECO_ENUM),
        required: false,
    },
    PropSpec {
        name: "language",
        kind: PropKind::StrEnum(LANGUAGE_ENUM),
        required: false,
    },
    PropSpec {
        name: "packages",
        kind: PropKind::StrArray,
        required: false,
    },
    PropSpec {
        name: "exclude",
        kind: PropKind::StrArray,
        required: false,
    },
    PropSpec {
        name: "workspace",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "release",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "affected",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "base",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "lint",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "clippy",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "dry_run",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "no_run",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "no_test_cache",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "rerun_flaky",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "failure_context",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "context_budget_bytes",
        kind: PropKind::IntRange {
            min: MIN_FAILURE_CONTEXT_BUDGET_BYTES as u64,
            max: MAX_FAILURE_CONTEXT_BUDGET_BYTES as u64,
        },
        required: false,
    },
    PropSpec {
        name: "via",
        kind: PropKind::StrEnum(BUILD_VIA_ENUM),
        required: false,
    },
    PropSpec {
        name: "read_patch",
        kind: PropKind::StrEnum(READ_PATCH_ENUM),
        required: false,
    },
    PropSpec {
        name: "why_rerun",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "extra_args",
        kind: PropKind::StrArray,
        required: false,
    },
    PropSpec {
        name: "prove_lane",
        kind: PropKind::StrEnum(PROVE_LANE_ENUM),
        required: false,
    },
    PropSpec {
        name: "target",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "seed",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "require",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "crash_id",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "detail",
        kind: PropKind::StrEnum(DETAIL_ENUM),
        required: false,
    },
];

const FMT_PROPS: &[PropSpec] = &[
    PropSpec {
        name: "check",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "all",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "session",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "cwd",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "toolchain",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "detail",
        kind: PropKind::StrEnum(DETAIL_ENUM),
        required: false,
    },
    PropSpec {
        name: "eco",
        kind: PropKind::StrEnum(ECO_ENUM),
        required: false,
    },
];

const SESSION_PROPS: &[PropSpec] = &[
    PropSpec {
        name: "op",
        kind: PropKind::StrEnum(SESSION_OP_ENUM),
        required: true,
    },
    PropSpec {
        name: "id",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "workspace",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "slug",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "repos",
        kind: PropKind::StrArray,
        required: false,
    },
    PropSpec {
        name: "kind",
        kind: PropKind::StrEnum(SESSION_KIND_ENUM),
        required: false,
    },
    PropSpec {
        name: "base",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "fetch",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "snapshot_id",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "label",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "open",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "namespace",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "paths",
        kind: PropKind::StrArray,
        required: false,
    },
    PropSpec {
        name: "detail",
        kind: PropKind::StrEnum(DETAIL_ENUM),
        required: false,
    },
];

const GATE_PROPS: &[PropSpec] = &[
    PropSpec {
        name: "op",
        kind: PropKind::StrEnum(GATE_OP_ENUM),
        required: true,
    },
    PropSpec {
        name: "session",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "sign_key",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "cwd",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "gate",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "evidence_id",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "kind",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "from",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "reviewer_session",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "no_cache",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "detail",
        kind: PropKind::StrEnum(DETAIL_ENUM),
        required: false,
    },
];

const WORKSPACE_PROPS: &[PropSpec] = &[
    PropSpec {
        name: "op",
        kind: PropKind::StrEnum(WORKSPACE_OP_ENUM),
        required: true,
    },
    PropSpec {
        name: "task",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "params",
        kind: PropKind::ParamMap,
        required: false,
    },
    PropSpec {
        name: "dry_run",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "no_cache",
        kind: PropKind::Bool,
        required: false,
    },
    PropSpec {
        name: "session",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "cwd",
        kind: PropKind::Str,
        required: false,
    },
    PropSpec {
        name: "jobs",
        kind: PropKind::IntRange { min: 1, max: 256 },
        required: false,
    },
    PropSpec {
        name: "read_patch",
        kind: PropKind::StrEnum(READ_PATCH_ENUM),
        required: false,
    },
    PropSpec {
        name: "detail",
        kind: PropKind::StrEnum(DETAIL_ENUM),
        required: false,
    },
];

const DISCOVER_OPS: &[OpDoc] = &[OpDoc {
    op: "discover",
    summary: "Load full parameter docs, defaults, error codes, and CLI templates for one tool or operation.",
    required_args: &[],
    optional_args: &["tool", "op", "detail"],
    defaults: &[("detail", "compact")],
    notes: "Pass op only when tool is also provided; pure read-only static metadata.",
    error_codes: &["-32602"],
    cli: "xqua --help",
}];

const INTEL_OPS: &[OpDoc] = &[
    OpDoc {
        op: "index",
        summary: "Build or refresh the offline base commit symbol index plus live worktree overlay.",
        required_args: &["op"],
        optional_args: &["session", "cwd", "rev", "rebuild", "detail"],
        defaults: &[("rebuild", "false"), ("detail", "compact")],
        notes: "Read-only repository access; takes intel locks 31/32 only.",
        error_codes: &["run.cwd_outside_session", "intel.cwd", "manifest.not_found"],
        cli: "xqua intel index [--in <SESSION>] [--rev <REF>] [--rebuild] --json",
    },
    OpDoc {
        op: "symbols",
        summary: "Query Rust symbols across the indexed workspace plus dirty overlay.",
        required_args: &["op"],
        optional_args: &[
            "session",
            "cwd",
            "query",
            "packages",
            "kinds",
            "file",
            "public_only",
            "limit",
            "detail",
        ],
        defaults: &[
            ("public_only", "false"),
            ("limit", "50"),
            ("detail", "compact"),
        ],
        notes: "limit must be in 1..=500; prefer before whole-file reads.",
        error_codes: &["run.cwd_outside_session", "intel.bad_kind"],
        cli: "xqua intel symbols [QUERY] [--in <SESSION>] [-p <PKG>] [--kind <KIND>] [--file <PATH>] [--public] [--limit <N>] --json",
    },
    OpDoc {
        op: "impact",
        summary: "Compute affected packages, test targets, and conservative widening reasons.",
        required_args: &["op"],
        optional_args: &["session", "cwd", "base", "files", "detail"],
        defaults: &[("detail", "compact")],
        notes: "base and files are mutually exclusive.",
        error_codes: &["intel.conflicting_args", "run.cwd_outside_session"],
        cli: "xqua intel impact [--in <SESSION>] [--base <REF> | --files <PATH>...] --json",
    },
    OpDoc {
        op: "context",
        summary: "Pack a byte-budgeted symbol context slice with optional dependency and caller cones.",
        required_args: &["op"],
        optional_args: &[
            "session",
            "cwd",
            "query",
            "packages",
            "file",
            "affected",
            "base",
            "budget_bytes",
            "hops",
            "include_tests",
            "detail",
        ],
        defaults: &[
            ("affected", "false"),
            ("budget_bytes", "16384"),
            ("hops", "1"),
            ("include_tests", "false"),
            ("detail", "compact"),
        ],
        notes: "Requires at least one of query, file, packages, or affected=true; base requires affected=true; budget_bytes in 1024..=65536; hops in 0..=2.",
        error_codes: &[
            "intel.missing_selector",
            "intel.base_requires_affected",
            "intel.bad_hops",
            "intel.bad_path",
            "intel.workspace_too_large",
            "run.cwd_outside_session",
        ],
        cli: "xqua intel context [QUERY] [--in <SESSION>] [-p <PKG>] [--file <PATH>] [--affected] [--base <REF>] [--budget-bytes <N>] [--hops <0..=2>] [--include-tests] --json",
    },
    OpDoc {
        op: "laws_check",
        summary: "Verify read-only [laws] paths, check-mutation sentinel, and unsafe/FFI taint.",
        required_args: &["op"],
        optional_args: &["session", "cwd", "base", "detail"],
        defaults: &[("detail", "compact")],
        notes: "Fails closed when [laws] paths are modified or taint/check_mutation = deny.",
        error_codes: &[
            "laws.law_modified",
            "laws.check_mutated",
            "laws.taint_denied",
            "land.scope_changed",
        ],
        cli: "xqua laws check [--in <SESSION>] [--base <REF>] --json",
    },
    OpDoc {
        op: "capabilities_check",
        summary: "Scan Rust/TS/JS/Python/Go workspace files against declared [capabilities.profiles].",
        required_args: &["op"],
        optional_args: &["session", "cwd", "profile", "detail"],
        defaults: &[("detail", "compact")],
        notes: "Checks every matching profile rule independently; fails closed when enforce = deny.",
        error_codes: &[
            "capabilities.violation",
            "workspace.unknown_capability_profile",
        ],
        cli: "xqua capabilities check [--in <SESSION>] [--profile <NAME>] --json",
    },
];

const BUILD_OPS: &[OpDoc] = &[
    OpDoc {
        op: "check",
        summary: "Typecheck crates via the native engine or --via cargo, optionally scoped with affected=true.",
        required_args: &["op"],
        optional_args: &[
            "session",
            "cwd",
            "manifest_path",
            "packages",
            "exclude",
            "workspace",
            "release",
            "affected",
            "base",
            "via",
            "read_patch",
            "why_rerun",
            "extra_args",
            "detail",
        ],
        defaults: &[
            ("via", "native"),
            ("affected", "false"),
            ("detail", "compact"),
        ],
        notes: "Inherits config.build_sandbox with network=false; exclude requires workspace=true; base requires affected=true; reserved flags in extra_args before -- return -32602.",
        error_codes: &[
            "build.exclude_requires_workspace",
            "build.no_packages_selected",
            "intel.base_requires_affected",
            "conformance.unsupported",
            "run.cwd_outside_session",
        ],
        cli: "xqua check [--in <SESSION>] [--via cargo] [--affected] [--base <REF>] [-p <PKG>] [--workspace] [--exclude <PKG>] [--release] --json",
    },
    OpDoc {
        op: "build",
        summary: "Compile crates via the native engine or --via cargo, reporting uplifted root artifacts.",
        required_args: &["op"],
        optional_args: &[
            "session",
            "cwd",
            "manifest_path",
            "packages",
            "exclude",
            "workspace",
            "release",
            "via",
            "read_patch",
            "why_rerun",
            "extra_args",
            "detail",
        ],
        defaults: &[("via", "native"), ("detail", "compact")],
        notes: "Inherits config.build_sandbox with network=false; native builds return uplifted `artifacts` (bin, cdylib, staticlib); exclude requires workspace=true; affected is refused.",
        error_codes: &[
            "build.exclude_requires_workspace",
            "build.no_packages_selected",
            "intel.unsupported_affected_subcommand",
            "conformance.unsupported",
            "run.cwd_outside_session",
        ],
        cli: "xqua build [--in <SESSION>] [--via cargo] [-p <PKG>] [--workspace] [--exclude <PKG>] [--release] --json",
    },
    OpDoc {
        op: "lint",
        summary: "Lint crates via native clippy-driver or --via cargo, optionally scoped with affected=true.",
        required_args: &["op"],
        optional_args: &[
            "session",
            "cwd",
            "manifest_path",
            "packages",
            "exclude",
            "workspace",
            "release",
            "affected",
            "base",
            "via",
            "read_patch",
            "why_rerun",
            "extra_args",
            "detail",
        ],
        defaults: &[
            ("via", "native"),
            ("affected", "false"),
            ("detail", "compact"),
        ],
        notes: "Canonical linter op (`clippy` is a backward-compatible alias). Inherits config.build_sandbox with network=false; exclude requires workspace=true; base requires affected=true.",
        error_codes: &[
            "build.exclude_requires_workspace",
            "build.no_packages_selected",
            "intel.base_requires_affected",
            "conformance.unsupported",
            "run.cwd_outside_session",
        ],
        cli: "xqua lint [--in <SESSION>] [--via cargo] [--affected] [--base <REF>] [-p <PKG>] [--workspace] [--exclude <PKG>] [--release] --json",
    },
    OpDoc {
        op: "clippy",
        summary: "Alias for `lint`: lint crates via native clippy-driver or --via cargo, optionally scoped with affected=true.",
        required_args: &["op"],
        optional_args: &[
            "session",
            "cwd",
            "manifest_path",
            "packages",
            "exclude",
            "workspace",
            "release",
            "affected",
            "base",
            "via",
            "read_patch",
            "why_rerun",
            "extra_args",
            "detail",
        ],
        defaults: &[
            ("via", "native"),
            ("affected", "false"),
            ("detail", "compact"),
        ],
        notes: "Backward-compatible alias for `lint`. Inherits config.build_sandbox with network=false; exclude requires workspace=true; base requires affected=true.",
        error_codes: &[
            "build.exclude_requires_workspace",
            "build.no_packages_selected",
            "intel.base_requires_affected",
            "conformance.unsupported",
            "run.cwd_outside_session",
        ],
        cli: "xqua clippy [--in <SESSION>] [--via cargo] [--affected] [--base <REF>] [-p <PKG>] [--workspace] [--exclude <PKG>] [--release] --json",
    },
    OpDoc {
        op: "test",
        summary: "Run tests via the native engine or --via cargo, optionally scoped with affected=true; failing runs attach a byte-budgeted failure_context.",
        required_args: &["op"],
        optional_args: &[
            "session",
            "cwd",
            "manifest_path",
            "eco",
            "language",
            "packages",
            "exclude",
            "workspace",
            "release",
            "affected",
            "base",
            "no_run",
            "no_test_cache",
            "rerun_flaky",
            "failure_context",
            "context_budget_bytes",
            "via",
            "read_patch",
            "why_rerun",
            "extra_args",
            "detail",
        ],
        defaults: &[
            ("via", "native"),
            ("affected", "false"),
            ("no_run", "false"),
            ("no_test_cache", "false"),
            ("rerun_flaky", "false"),
            ("failure_context", "true"),
            ("context_budget_bytes", "8192"),
            ("detail", "compact"),
        ],
        notes: "exclude requires workspace=true; base requires affected=true; reserved flags in extra_args before -- return -32602. On exit != 0 with test failures, data.failure_context packs each failing test body plus 1-hop callee signatures within context_budget_bytes (1024..=32768); intel errors degrade to status=unavailable and never change the test exit. failure_context and context_budget_bytes are test-only.",
        error_codes: &[
            "build.exclude_requires_workspace",
            "build.no_packages_selected",
            "intel.base_requires_affected",
            "conformance.unsupported",
            "run.cwd_outside_session",
            "test.bad_context_budget",
            "test.unsupported_context_flag",
        ],
        cli: "xqua test [--in <SESSION>] [--via cargo] [--affected] [--base <REF>] [-p <PKG>] [--workspace] [--exclude <PKG>] [--no-run] [--no-test-cache] [--rerun-flaky] [--no-failure-context] [--context-budget-bytes <N>] --json",
    },
    OpDoc {
        op: "fix",
        summary: "Transactionally apply MachineApplicable compiler or linter fixes (Rust, JS/TS, Python, Go) with automatic error-regression rollback.",
        required_args: &["op"],
        optional_args: &[
            "session",
            "cwd",
            "manifest_path",
            "eco",
            "language",
            "packages",
            "exclude",
            "workspace",
            "affected",
            "base",
            "lint",
            "clippy",
            "dry_run",
            "detail",
        ],
        defaults: &[
            ("affected", "false"),
            ("lint", "false"),
            ("clippy", "false"),
            ("dry_run", "false"),
            ("detail", "compact"),
        ],
        notes: "Native engine only (--via cargo refused); `clippy` is an alias for `lint`; exclude requires workspace=true; eco selects rust|js|python|go|all (rustc/clippy, oxlint/biome, ruff, gofmt) and Rust-only selectors fail with eco.unsupported_flag on js|python|go; one workspace-wide transaction enforces [scope].protected globs and rolls back every ecosystem atomically on error increase.",
        error_codes: &[
            "build.exclude_requires_workspace",
            "build.no_packages_selected",
            "eco.unsupported_flag",
            "fix.rolled_back",
            "fix.apply_failed",
            "fix.rollback_failed",
            "fix.snapshot_budget_exceeded",
            "intel.base_requires_affected",
            "conformance.unsupported",
            "run.cwd_outside_session",
        ],
        cli: "xqua fix [--in <SESSION>] --machine-applicable [--eco <auto|rust|js|python|go|all>] [--lint] [--dry-run] [--affected] [--base <REF>] [-p <PKG>] [--workspace] [--exclude <PKG>] --json",
    },
    OpDoc {
        op: "prove",
        summary: "Run fuzz, deterministic simulation (DST), or pinned Lean 4 / Rust formal verification lanes.",
        required_args: &["op"],
        optional_args: &[
            "session",
            "cwd",
            "manifest_path",
            "packages",
            "exclude",
            "workspace",
            "affected",
            "base",
            "read_patch",
            "prove_lane",
            "target",
            "seed",
            "require",
            "detail",
        ],
        defaults: &[
            ("prove_lane", "all"),
            ("affected", "false"),
            ("require", "false"),
            ("detail", "compact"),
        ],
        notes: "Executes declared [prove] lanes under sandbox isolation with network=false; full logs and payloads go to CAS.",
        error_codes: &[
            "prove.no_targets",
            "prove.unknown_target",
            "prove.fuzz_crash",
            "prove.dst_failed",
            "prove.nondeterminism_detected",
            "prove.formal_failed",
            "prove.lean_unpinned",
            "prove.lean_toolchain_mismatch",
            "prove.lean_sorry_detected",
            "prove.lean_untracked_axiom",
            "prove.unverified_required",
            "intel.base_requires_affected",
            "run.cwd_outside_session",
        ],
        cli: "xqua prove [fuzz|sim|formal] [--in <SESSION>] [--target <NAME>] [--seed <SEED>] [--affected] [--base <REF>] [--require] --json",
    },
    OpDoc {
        op: "prove_promote",
        summary: "Promote a CAS fuzz crash artifact into a deterministic #[test] regression file.",
        required_args: &["op", "crash_id"],
        optional_args: &["session", "cwd", "target", "detail"],
        defaults: &[("detail", "compact")],
        notes: "Enforces symlink containment and [scope].protected globs before writing files.",
        error_codes: &[
            "prove.crash_not_found",
            "prove.crash_ambiguous",
            "prove.promote_protected_path",
            "prove.promote_exists",
            "prove.symlink_refused",
            "run.cwd_outside_session",
        ],
        cli: "xqua prove promote <CRASH_ID> [--in <SESSION>] [--target <NAME>] --json",
    },
];

const FMT_OPS: &[OpDoc] = &[OpDoc {
    op: "fmt",
    summary: "Check or apply Rust formatting via rustfmt with Landlock isolation.",
    required_args: &[],
    optional_args: &[
        "check",
        "all",
        "session",
        "cwd",
        "toolchain",
        "eco",
        "detail",
    ],
    defaults: &[("check", "true"), ("all", "false"), ("detail", "compact")],
    notes: "Read-only by default (check=true); workspace root must stay inside active session worktree.",
    error_codes: &[
        "fmt.workspace_outside_session",
        "fmt.bad_toolchain",
        "toolchain.component_missing",
    ],
    cli: "xqua fmt [--in <SESSION>] [--eco <rust|js|python|go|all>] [--check] [--all] [--toolchain <SPEC>] --json",
}];

const SESSION_OPS: &[OpDoc] = &[
    OpDoc {
        op: "ls",
        summary: "List sessions including pending-new and alloc-only orphans.",
        required_args: &["op"],
        optional_args: &["namespace", "detail"],
        defaults: &[("detail", "compact")],
        notes: "Read-only listing; namespace filters rows. A pinned server lists only its namespace.",
        error_codes: &[
            "session.corrupt",
            "session.bad_namespace",
            "session.namespace_denied",
        ],
        cli: "xqua session ls [--namespace <NS>] --json",
    },
    OpDoc {
        op: "status",
        summary: "Inspect one session, its worktrees, dirtiness, and pending transitions.",
        required_args: &["op", "id"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Requires id.",
        error_codes: &["session.not_found", "session.bad_id"],
        cli: "xqua session status <ID> --json",
    },
    OpDoc {
        op: "new",
        summary: "Create a work or review session.",
        required_args: &["op", "slug"],
        optional_args: &["workspace", "repos", "kind", "base", "namespace", "detail"],
        defaults: &[
            ("kind", "work"),
            ("namespace", "default"),
            ("detail", "compact"),
        ],
        notes: "Work sessions require workspace. A namespace pin is the default namespace; a session pin denies new.",
        error_codes: &[
            "session.bad_kind",
            "session.bad_namespace",
            "session.namespace_denied",
            "workspace.not_found",
        ],
        cli: "xqua session new --slug <SLUG> [--workspace <WS>] [--repo <LABEL>] [--kind work|review] [--base <REF>] [--namespace <NS>] --json",
    },
    OpDoc {
        op: "open",
        summary: "Transition a session from created to active.",
        required_args: &["op", "id"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Enforces session state transition table.",
        error_codes: &["session.not_found", "session.bad_state"],
        cli: "xqua session open <ID> --json",
    },
    OpDoc {
        op: "snapshot",
        summary: "Capture an O(1) CAS checkpoint of dirty, added, untracked, and deleted files across session worktrees.",
        required_args: &["op", "id"],
        optional_args: &["snapshot_id", "label", "detail"],
        defaults: &[("detail", "compact")],
        notes: "Valid on Work sessions in created, active, or gated state; pins git refs and CAS trees.",
        error_codes: &[
            "session.not_found",
            "session.invalid_transition",
            "session.snapshot_exists",
            "session.bad_snapshot_id",
            "session.bad_snapshot_label",
        ],
        cli: "xqua session snapshot <ID> [--id <SNAP_ID>] [--label <LABEL>] --json",
    },
    OpDoc {
        op: "snapshots",
        summary: "List committed snapshots for a session.",
        required_args: &["op", "id"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Read-only listing; works on terminal sessions.",
        error_codes: &[
            "session.not_found",
            "session.bad_id",
            "session.snapshot_corrupt",
        ],
        cli: "xqua session snapshots <ID> --json",
    },
    OpDoc {
        op: "restore",
        summary: "Restore an active work session worktree to a committed snapshot while preserving gitignored caches.",
        required_args: &["op", "id", "snapshot_id"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Requires Active Work session; pre-flights CAS and git commits before mutating disk.",
        error_codes: &[
            "session.not_found",
            "session.invalid_transition",
            "session.snapshot_not_found",
            "session.snapshot_corrupt",
            "queue.enqueued",
        ],
        cli: "xqua session restore <ID> <SNAP_ID> --json",
    },
    OpDoc {
        op: "fork",
        summary: "Fork a session (from live worktree or snapshot) preserving original workspace base pins.",
        required_args: &["op", "id", "slug"],
        optional_args: &["snapshot_id", "open", "detail"],
        defaults: &[("open", "false"), ("detail", "compact")],
        notes: "Zero mutations to parent session; shares ~/.xqua/build/shared/ caches across forks.",
        error_codes: &[
            "session.not_found",
            "session.invalid_transition",
            "session.snapshot_not_found",
            "session.bad_slug",
        ],
        cli: "xqua session fork <ID> --slug <SLUG> [--from-snapshot <SNAP_ID>] [--open] --json",
    },
    OpDoc {
        op: "stats",
        summary: "Compute read-only integer telemetry for a session.",
        required_args: &["op", "id"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Zero writes and zero ranked locks; cache_hit_rate_ppm is integer parts-per-million.",
        error_codes: &["session.not_found", "session.bad_id", "journal.corrupt"],
        cli: "xqua session stats <ID> --json",
    },
    OpDoc {
        op: "gate",
        summary: "Transition an active session to gated after verifying required gates and scope policy.",
        required_args: &["op", "id"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Enforces [scope] protected_globs, high_risk_globs approval rules, and path leases.",
        error_codes: &[
            "session.missing_gate",
            "session.protected_path",
            "session.lease_violation",
            "lease.registry_corrupt",
        ],
        cli: "xqua session gate <ID> --json",
    },
    OpDoc {
        op: "land",
        summary: "Fast-forward land a gated session.",
        required_args: &["op", "id"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Requires session in gated state; rechecks path leases and releases its own. An enqueued session lands only through queue_step.",
        error_codes: &[
            "session.bad_state",
            "session.non_ff",
            "session.lease_violation",
            "lease.registry_corrupt",
            "queue.enqueued",
            "land.base_not_landed",
        ],
        cli: "xqua session land <ID> --json",
    },
    OpDoc {
        op: "reconcile",
        summary: "Verify a gated commit or tree reached the workspace pin and mark landed.",
        required_args: &["op", "id"],
        optional_args: &["fetch", "detail"],
        defaults: &[("fetch", "false"), ("detail", "compact")],
        notes: "Set fetch=true to fetch primary source first.",
        error_codes: &["session.bad_state", "session.not_reconciled"],
        cli: "xqua session reconcile <ID> [--fetch] --json",
    },
    OpDoc {
        op: "abandon",
        summary: "Abandon a session and clean up its worktrees.",
        required_args: &["op", "id"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Irreversible session cleanup; removes any queue entry.",
        error_codes: &["session.not_found", "session.bad_state", "queue.busy"],
        cli: "xqua session abandon <ID> --json",
    },
    OpDoc {
        op: "recover",
        summary: "Resume a pending session transition or clear a settled pending marker.",
        required_args: &["op", "id"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Recovers interrupted session transitions.",
        error_codes: &["session.not_found"],
        cli: "xqua session recover <ID> --json",
    },
    OpDoc {
        op: "lease_claim",
        summary: "Claim repo-relative path leases (a/b.rs, a/b/**, or **) for a work session in one repo.",
        required_args: &["op", "id", "paths"],
        optional_args: &["repos", "detail"],
        defaults: &[("detail", "compact")],
        notes: "All or nothing: overlap with another live session fails and writes nothing. repos holds at most one repo_id or label, required for multi-repo sessions. Leases live until release, land, or abandon.",
        error_codes: &[
            "lease.bad_path",
            "lease.repo_required",
            "lease.unknown_repo",
            "lease.session_state",
            "lease.session_busy",
            "lease.conflict",
            "lease.landing_in_flight",
            "lease.cap_exceeded",
            "lease.registry_corrupt",
            "queue.enqueued",
            "session.namespace_denied",
        ],
        cli: "xqua session lease claim <ID> --path <P>... [--repo <SEL>] --json",
    },
    OpDoc {
        op: "lease_release",
        summary: "Release path leases held by a session.",
        required_args: &["op", "id"],
        optional_args: &["paths", "repos", "detail"],
        defaults: &[("detail", "compact")],
        notes: "Without paths and repos releases everything the session holds. Paths match held spellings exactly; others are reported in not_held.",
        error_codes: &[
            "lease.bad_path",
            "lease.unknown_repo",
            "lease.registry_corrupt",
            "queue.enqueued",
            "session.namespace_denied",
        ],
        cli: "xqua session lease release <ID> [--path <P>...] [--repo <SEL>] --json",
    },
    OpDoc {
        op: "lease_ls",
        summary: "List path leases, optionally filtered by namespace, repo, or session id.",
        required_args: &["op"],
        optional_args: &["namespace", "repos", "id", "detail"],
        defaults: &[("detail", "compact")],
        notes: "Lock-free read; stale marks entries whose holder is terminal or missing. A pinned server lists only its namespace.",
        error_codes: &[
            "lease.registry_corrupt",
            "session.bad_namespace",
            "session.namespace_denied",
        ],
        cli: "xqua session lease ls [--namespace <NS>] [--repo <REPO_ID>] [--session <ID>] --json",
    },
    OpDoc {
        op: "queue_enter",
        summary: "Enter a gated work session (1..=16 repos) into its (repo_id, pin) merge queue lane(s).",
        required_args: &["op", "id"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Idempotent for a live entry; an ejected tombstone re-enters at the back. Multi-repo groups take a ticket under rank 74. Lanes are shared across namespaces.",
        error_codes: &[
            "queue.multi_repo_unsupported",
            "queue.group_too_large",
            "queue.bad_state",
            "queue.full",
            "land.pin_not_branch",
            "lease.registry_corrupt",
            "session.namespace_denied",
        ],
        cli: "xqua session queue enter <ID> --json",
    },
    OpDoc {
        op: "queue_step",
        summary: "Drive one queue step: rebase onto the speculative base, run required gates, wait for approvals, or land at the lane head.",
        required_args: &["op", "id"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Never waits. Multi-repo groups wait to head every active lane (no speculation) and run gates per worktree in ascending repo_id order. A ready lane head is helped to land when all its active lanes are ready. An eject returns its reason as the error code.",
        error_codes: &[
            "queue.not_enqueued",
            "queue.busy",
            "queue.overlap",
            "queue.group_inconsistent",
            "queue.rebase_conflict",
            "queue.rebase_unverified",
            "queue.session_moved",
            "queue.gate_failed",
            "run.cancelled",
            "queue.wait_timeout",
            "queue.bad_wait",
            "land.base_not_landed",
            "land.queue_policy_changed",
            "grant.not_allowed",
            "grant.consent_invalid",
            "grant.consent_untrusted",
            "grant.unverifiable",
            "repo.hooks_path_exists",
            "lease.registry_corrupt",
            "session.namespace_denied",
        ],
        cli: "xqua session queue step <ID> [--wait <DUR>] --json",
    },
    OpDoc {
        op: "queue_leave",
        summary: "Remove a session's queue entry or ejected tombstone.",
        required_args: &["op", "id"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Fails queue.busy while another caller drives the entry; the session record is unchanged.",
        error_codes: &[
            "queue.not_enqueued",
            "queue.busy",
            "lease.registry_corrupt",
            "session.namespace_denied",
        ],
        cli: "xqua session queue leave <ID> --json",
    },
    OpDoc {
        op: "queue_ls",
        summary: "List merge queue entries, optionally filtered by namespace or repo.",
        required_args: &["op"],
        optional_args: &["namespace", "repos", "detail"],
        defaults: &[("detail", "compact")],
        notes: "Lock-free read; position counts live entries ahead in the lane, stale marks entries whose holder is terminal or missing. A pinned server lists only its namespace.",
        error_codes: &[
            "lease.registry_corrupt",
            "session.bad_namespace",
            "session.namespace_denied",
        ],
        cli: "xqua session queue ls [--repo <REPO_ID>] [--namespace <NS>] --json",
    },
];

const GATE_OPS: &[OpDoc] = &[
    OpDoc {
        op: "run",
        summary: "Execute a workspace-declared gate by name and seal action + gate evidence.",
        required_args: &["op", "session", "gate"],
        optional_args: &["cwd", "no_cache", "detail"],
        defaults: &[("no_cache", "false"), ("detail", "compact")],
        notes: "Loads exact argv from xqua.toml; refuses undeclared gates, dirty trees, and --affected.",
        error_codes: &[
            "gate.work_session",
            "gate.undeclared",
            "grant.not_allowed",
            "grant.consent_invalid",
            "grant.consent_untrusted",
            "grant.unverifiable",
            "gate.dirty_worktree",
            "gate.affected_forbidden",
            "gate.tree_mismatch",
            "gate.head_changed",
        ],
        cli: "xqua run --in <SESSION> --gate <GATE> [--no-cache] --json -- <DECLARED_ARGV...>",
    },
    OpDoc {
        op: "evidence_ls",
        summary: "List chain-present evidence records.",
        required_args: &["op"],
        optional_args: &["session", "kind", "detail"],
        defaults: &[("detail", "compact")],
        notes: "Optionally filter by session and/or kind.",
        error_codes: &["evidence.corrupt"],
        cli: "xqua evidence ls [--session <SESSION>] [--kind <KIND>] --json",
    },
    OpDoc {
        op: "evidence_show",
        summary: "Show one chain-present evidence record.",
        required_args: &["op", "evidence_id"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Requires evidence_id.",
        error_codes: &["evidence.not_found"],
        cli: "xqua evidence show <EVIDENCE_ID> --json",
    },
    OpDoc {
        op: "evidence_verify",
        summary: "Verify the evidence hash chain.",
        required_args: &["op"],
        optional_args: &["from", "detail"],
        defaults: &[("detail", "compact")],
        notes: "Optionally start checking presence from record id.",
        error_codes: &["evidence.not_found", "evidence.corrupt"],
        cli: "xqua evidence verify [--from <EVIDENCE_ID>] --json",
    },
    OpDoc {
        op: "evidence_approve",
        summary: "Approve a passing gate evidence record from a distinct review session.",
        required_args: &["op", "evidence_id", "reviewer_session"],
        optional_args: &["sign_key", "detail"],
        defaults: &[("detail", "compact")],
        notes: "Enforces separation of duty; self-approval fails with evidence.self_approval. Pass sign_key (16-hex key id) when [gates.signing].required = true.",
        error_codes: &[
            "evidence.not_found",
            "evidence.not_a_gate",
            "evidence.self_approval",
            "evidence.review_required",
            "key.bad_id",
            "key.not_found",
            "key.insecure_perms",
            "key.corrupt",
        ],
        cli: "xqua evidence approve <EVIDENCE_ID> --session <REVIEWER_SESSION> [--sign-key <KEY_ID>] --json",
    },
    OpDoc {
        op: "laws_eval",
        summary: "Run [laws.autoresearch].metric_cmd in a sandbox and keep or discard by metric delta.",
        required_args: &["op"],
        optional_args: &["session", "cwd", "detail"],
        defaults: &[("detail", "compact")],
        notes: "Runs metric_cmd inside OS sandbox and records keep/discard verdict.",
        error_codes: &[
            "laws.no_autoresearch",
            "laws.law_modified",
            "laws.metric_cmd_failed",
        ],
        cli: "xqua laws eval [--in <SESSION>] --compare-best --json",
    },
];

const WORKSPACE_OPS: &[OpDoc] = &[
    OpDoc {
        op: "ls",
        summary: "List registered workspaces.",
        required_args: &["op"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Read-only inspection.",
        error_codes: &["workspace.corrupt"],
        cli: "xqua workspace ls --json",
    },
    OpDoc {
        op: "status",
        summary: "Report workspace pins, tips, checkouts, sessions, and dirtiness.",
        required_args: &["op"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Read-only inspection.",
        error_codes: &["workspace.corrupt"],
        cli: "xqua workspace status --json",
    },
    OpDoc {
        op: "doctor",
        summary: "Run home health checks without writing outside the xqua home.",
        required_args: &["op"],
        optional_args: &["detail"],
        defaults: &[("detail", "compact")],
        notes: "Checks permissions, locks, CAS, journal, and copy fallback against server cwd.",
        error_codes: &["home.invalid", "lock.timeout"],
        cli: "xqua doctor --json",
    },
    OpDoc {
        op: "task_ls",
        summary: "List typed tasks declared in xqua.toml.",
        required_args: &["op"],
        optional_args: &["session", "cwd", "detail"],
        defaults: &[("detail", "compact")],
        notes: "Read-only inspection of [[tasks]] in the active session or workspace xqua.toml.",
        error_codes: &[
            "workspace.no_workspace",
            "workspace.invalid_schema",
            "run.cwd_outside_session",
        ],
        cli: "xqua task ls [--in <SESSION>] --json",
    },
    OpDoc {
        op: "task_run",
        summary: "Run a typed task and its dependency waves (WAIT barriers).",
        required_args: &["op", "task"],
        optional_args: &[
            "params",
            "dry_run",
            "no_cache",
            "session",
            "cwd",
            "jobs",
            "read_patch",
            "detail",
        ],
        defaults: &[
            ("dry_run", "false"),
            ("no_cache", "false"),
            ("detail", "compact"),
        ],
        notes: "jobs in 1..=256; secrets come from caller env only, are redacted from excerpts, and never hit CAS.",
        error_codes: &[
            "workspace.no_workspace",
            "task.unknown_task",
            "task.bad_param",
            "task.missing_param",
            "task.unknown_param",
            "task.missing_secret",
            "task.protected_output",
            "grant.not_allowed",
            "grant.consent_invalid",
            "grant.consent_untrusted",
            "grant.unverifiable",
            "run.cwd_outside_session",
        ],
        cli: "xqua task run <NAME> [--in <SESSION>] [--param <K=V>...] [--dry-run] [--no-cache] [-j <N>] --json",
    },
];

const OPERATION_TABLE: &[ToolSpec] = &[
    ToolSpec {
        tool: ToolName::XquaDiscover,
        description: "Load full parameter docs, error codes, and CLI equivalents for any xqua tool or op.",
        properties: DISCOVER_PROPS,
        operations: DISCOVER_OPS,
    },
    ToolSpec {
        tool: ToolName::XquaIntel,
        description: "Offline Rust symbol index, symbol search, and affected-target impact analysis.",
        properties: INTEL_PROPS,
        operations: INTEL_OPS,
    },
    ToolSpec {
        tool: ToolName::XquaBuild,
        description: "Run native or --via cargo check, build, lint, clippy, test, fix, prove, or prove_promote (with optional affected=true).",
        properties: BUILD_PROPS,
        operations: BUILD_OPS,
    },
    ToolSpec {
        tool: ToolName::XquaFmt,
        description: "Check or apply Rust formatting via rustfmt (check=true read-only by default).",
        properties: FMT_PROPS,
        operations: FMT_OPS,
    },
    ToolSpec {
        tool: ToolName::XquaSession,
        description: "Manage xqua sessions, path leases, and merge queues: ls, status, new, open, snapshot, snapshots, restore, fork, stats, gate, land, reconcile, abandon, recover, lease_*, queue_*.",
        properties: SESSION_PROPS,
        operations: SESSION_OPS,
    },
    ToolSpec {
        tool: ToolName::XquaGate,
        description: "Run workspace-declared gates and inspect, verify, or approve sealed evidence.",
        properties: GATE_PROPS,
        operations: GATE_OPS,
    },
    ToolSpec {
        tool: ToolName::XquaWorkspace,
        description: "Inspect registered workspaces, status, doctor health checks, and list or run typed tasks.",
        properties: WORKSPACE_PROPS,
        operations: WORKSPACE_OPS,
    },
];

fn spec_for(tool: ToolName) -> &'static ToolSpec {
    OPERATION_TABLE
        .iter()
        .find(|spec| spec.tool == tool)
        .expect("all ToolName variants exist in OPERATION_TABLE")
}

fn prop_schema(prop: &PropSpec) -> Value {
    let mut obj = Map::new();
    match prop.kind {
        PropKind::Str => {
            obj.insert("type".to_string(), json!("string"));
        }
        PropKind::StrEnum(values) => {
            obj.insert("type".to_string(), json!("string"));
            obj.insert("enum".to_string(), json!(values));
        }
        PropKind::StrArray => {
            obj.insert("type".to_string(), json!("array"));
            obj.insert("items".to_string(), json!({"type": "string"}));
        }
        PropKind::Bool => {
            obj.insert("type".to_string(), json!("boolean"));
        }
        PropKind::IntRange { min, max } => {
            obj.insert("type".to_string(), json!("integer"));
            obj.insert("minimum".to_string(), json!(min));
            obj.insert("maximum".to_string(), json!(max));
        }
        PropKind::ParamMap => {
            obj.insert("type".to_string(), json!("object"));
        }
    }
    Value::Object(obj)
}

/// Deterministic `tools/list` result payload (`<= MAX_TOOLS_LIST_BYTES`).
pub fn tools_list_value() -> Value {
    let tools: Vec<Value> = OPERATION_TABLE
        .iter()
        .map(|spec| {
            let mut props = Map::new();
            let mut required = Vec::new();
            for prop in spec.properties {
                props.insert(prop.name.to_string(), prop_schema(prop));
                if prop.required {
                    required.push(Value::String(prop.name.to_string()));
                }
            }
            json!({
                "description": spec.description,
                "inputSchema": {
                    "additionalProperties": false,
                    "properties": Value::Object(props),
                    "required": required,
                    "type": "object",
                },
                "name": spec.tool.as_str(),
            })
        })
        .collect();
    json!({ "tools": tools })
}

/// Deterministic `prompts/list` result payload.
pub fn prompts_list_value() -> Value {
    json!({
        "prompts": [
            {
                "arguments": [],
                "description": "Concise 5-step agent workflow using xqua_workspace, xqua_intel, xqua_build, xqua_gate, and xqua_session.",
                "name": PromptName::XquaWorkflow.as_str(),
            },
            {
                "arguments": [],
                "description": "Pre-landing checklist covering clean worktrees, full declared gates, and review separation of duty.",
                "name": PromptName::XquaGateChecklist.as_str(),
            },
        ]
    })
}

/// Deterministic `prompts/get` result payload for a validated [`PromptName`].
pub fn prompts_get_value(prompt: PromptName) -> Value {
    match prompt {
        PromptName::XquaWorkflow => json!({
            "description": "Concise 5-step agent workflow for offline Rust development with xqua.",
            "messages": [
                {
                    "content": {
                        "text": "Follow this 5-step xqua workflow:\n1. Inspect context with xqua_workspace (op=status) and xqua_session (op=ls or status).\n2. Explore symbols and impact with xqua_intel (op=symbols, op=impact) before reading whole files.\n3. Edit source files inside the active session worktree.\n4. Verify fast with xqua_build (op=check) and xqua_build (op=test, affected=true), plus xqua_fmt (check=true).\n5. Commit changes, run full declared gates via xqua_gate (op=run), then transition via xqua_session (op=gate and op=land).",
                        "type": "text",
                    },
                    "role": "user",
                }
            ],
        }),
        PromptName::XquaGateChecklist => json!({
            "description": "Pre-landing gate and separation-of-duty checklist.",
            "messages": [
                {
                    "content": {
                        "text": "Before transitioning a work session to gated or landed:\n1. Ensure the session worktree is clean and matches committed HEAD (no untracked or modified tracked files).\n2. Run every required declared gate in xqua.toml via xqua_gate (op=run) without --affected.\n3. Verify evidence chain integrity via xqua_gate (op=evidence_verify).\n4. Check xqua_session (op=status) for extra_approval_required (high-risk paths); if required, obtain approval from a separate review session via xqua_gate (op=evidence_approve).\n5. Confirm no protected_globs were violated, then run xqua_session (op=gate) and xqua_session (op=land).",
                        "type": "text",
                    },
                    "role": "user",
                }
            ],
        }),
    }
}

/// Validated metadata extracted from a `tools/call` arguments object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCall {
    pub tool: ToolName,
    pub op: Option<&'static str>,
    pub detail: DetailLevel,
}

fn contains_nul(value: &Value) -> bool {
    match value {
        Value::String(s) => s.as_bytes().contains(&0),
        Value::Array(items) => items.iter().any(contains_nul),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.as_bytes().contains(&0) || contains_nul(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Validate `arguments` against `tool`'s closed schema (`additionalProperties: false`).
/// Returns a descriptive error string (mapped to JSON-RPC `-32602`) on failure.
pub fn validate_tool_arguments(
    tool: ToolName,
    args: &BTreeMap<String, Value>,
) -> Result<ValidatedCall, String> {
    let spec = spec_for(tool);

    for (key, value) in args {
        if key.as_bytes().contains(&0) || contains_nul(value) {
            return Err("arguments must not contain NUL bytes".to_string());
        }
        let Some(prop) = spec.properties.iter().find(|p| p.name == key.as_str()) else {
            return Err(format!(
                "unknown argument `{key}` for tool `{}`",
                tool.as_str()
            ));
        };
        validate_prop(prop, value)?;
    }

    for prop in spec.properties {
        if prop.required && !args.contains_key(prop.name) {
            return Err(format!(
                "missing required argument `{}` for tool `{}`",
                prop.name,
                tool.as_str()
            ));
        }
    }

    let detail = match args.get("detail") {
        None => DetailLevel::Compact,
        Some(Value::String(s)) => DetailLevel::parse(s)
            .ok_or_else(|| format!("invalid detail level `{s}`; expected compact or full"))?,
        Some(_) => return Err("`detail` must be a string".to_string()),
    };

    let (op, op_doc) = if let Some(Value::String(op_str)) = args.get("op") {
        if tool == ToolName::XquaDiscover {
            let Some(Value::String(target_tool_str)) = args.get("tool") else {
                return Err("`op` requires `tool` on xqua_discover".to_string());
            };
            let target_tool = ToolName::parse(target_tool_str)
                .ok_or_else(|| format!("unknown tool `{target_tool_str}`"))?;
            let target_spec = spec_for(target_tool);
            let found = target_spec
                .operations
                .iter()
                .find(|entry| entry.op == op_str.as_str())
                .ok_or_else(|| {
                    format!("unknown op `{op_str}` for tool `{}`", target_tool.as_str())
                })?;
            (Some(found.op), Some(found))
        } else {
            let found = spec
                .operations
                .iter()
                .find(|entry| entry.op == op_str.as_str())
                .ok_or_else(|| format!("unknown op `{op_str}` for tool `{}`", tool.as_str()))?;
            (Some(found.op), Some(found))
        }
    } else {
        (None, None)
    };

    if tool == ToolName::XquaSession
        && let Some(doc) = op_doc
    {
        for req in doc.required_args {
            if !args.contains_key(*req) {
                return Err(format!(
                    "missing required argument `{req}` for `xqua_session` op `{}`",
                    doc.op
                ));
            }
        }
        for key in args.keys() {
            if !doc.required_args.contains(&key.as_str())
                && !doc.optional_args.contains(&key.as_str())
            {
                return Err(format!(
                    "argument `{key}` is not supported for `xqua_session` op `{}`",
                    doc.op
                ));
            }
        }
    }

    if args.contains_key("read_patch") {
        if tool == ToolName::XquaBuild && op == Some("fix") {
            return Err("`read_patch` is not supported for `xqua_build` op `fix`".to_string());
        }
        if tool == ToolName::XquaWorkspace && op != Some("task_run") {
            return Err(
                "`read_patch` is only supported for `xqua_workspace` op `task_run`".to_string(),
            );
        }
    }

    if args.contains_key("why_rerun") && tool == ToolName::XquaBuild && op == Some("fix") {
        return Err("`why_rerun` is not supported for `xqua_build` op `fix`".to_string());
    }

    if args.contains_key("no_test_cache") && tool == ToolName::XquaBuild && op != Some("test") {
        return Err("`no_test_cache` is only supported for `xqua_build` op `test`".to_string());
    }

    if args.contains_key("rerun_flaky") && tool == ToolName::XquaBuild && op != Some("test") {
        return Err("`rerun_flaky` is only supported for `xqua_build` op `test`".to_string());
    }

    if tool == ToolName::XquaBuild && op != Some("test") {
        for key in ["failure_context", "context_budget_bytes"] {
            if args.contains_key(key) {
                return Err(format!(
                    "test.unsupported_context_flag: `{key}` is only supported for `xqua_build` op `test`"
                ));
            }
        }
    }

    if tool == ToolName::XquaBuild {
        let disallowed: &[&str] = match op {
            Some("prove") => &[
                "crash_id",
                "why_rerun",
                "extra_args",
                "no_run",
                "release",
                "via",
                "lint",
                "clippy",
                "dry_run",
                "no_test_cache",
                "rerun_flaky",
            ],
            Some("prove_promote") => &[
                "why_rerun",
                "extra_args",
                "no_run",
                "release",
                "via",
                "lint",
                "clippy",
                "dry_run",
                "no_test_cache",
                "rerun_flaky",
                "prove_lane",
                "seed",
                "require",
                "packages",
                "exclude",
                "workspace",
                "all_targets",
                "affected",
                "base",
            ],
            _ => &["prove_lane", "seed", "require", "crash_id", "target"],
        };
        for key in disallowed {
            if args.contains_key(*key) {
                return Err(format!(
                    "argument `{key}` is not supported for `xqua_build` op `{}`",
                    op.unwrap_or("")
                ));
            }
        }
    }

    Ok(ValidatedCall { tool, op, detail })
}

fn validate_prop(prop: &PropSpec, value: &Value) -> Result<(), String> {
    match prop.kind {
        PropKind::Str => {
            if !value.is_string() {
                return Err(format!("argument `{}` must be a string", prop.name));
            }
        }
        PropKind::StrEnum(allowed) => {
            let Some(s) = value.as_str() else {
                return Err(format!("argument `{}` must be a string", prop.name));
            };
            if !allowed.contains(&s) {
                return Err(format!(
                    "invalid value `{s}` for `{}`; allowed: {}",
                    prop.name,
                    allowed.join(", ")
                ));
            }
        }
        PropKind::StrArray => {
            let Some(items) = value.as_array() else {
                return Err(format!(
                    "argument `{}` must be an array of strings",
                    prop.name
                ));
            };
            if !items.iter().all(Value::is_string) {
                return Err(format!("every element of `{}` must be a string", prop.name));
            }
        }
        PropKind::Bool => {
            if !value.is_boolean() {
                return Err(format!("argument `{}` must be a boolean", prop.name));
            }
        }
        PropKind::IntRange { min, max } => {
            let Some(n) = value.as_u64() else {
                return Err(format!(
                    "argument `{}` must be an integer in {min}..={max}",
                    prop.name
                ));
            };
            if n < min || n > max {
                return Err(format!(
                    "argument `{}` value {n} is out of range ({min}..={max})",
                    prop.name
                ));
            }
        }
        PropKind::ParamMap => {
            let Some(map) = value.as_object() else {
                return Err(format!("argument `{}` must be an object", prop.name));
            };
            for (k, v) in map {
                let valid = match v {
                    Value::String(_) | Value::Bool(_) => true,
                    Value::Number(n) => n.as_i64().is_some(),
                    Value::Null | Value::Array(_) | Value::Object(_) => false,
                };
                if !valid {
                    return Err(format!(
                        "argument `{}` entry `{k}` must be a string, boolean, or signed 64-bit integer",
                        prop.name
                    ));
                }
            }
        }
    }
    Ok(())
}

fn render_op_doc(entry: &OpDoc, detail: DetailLevel) -> Value {
    let mut defaults = Map::new();
    for (k, v) in entry.defaults {
        defaults.insert((*k).to_string(), json!(v));
    }
    match detail {
        DetailLevel::Compact => json!({
            "cli": entry.cli,
            "defaults": Value::Object(defaults),
            "op": entry.op,
            "optional_args": entry.optional_args,
            "required_args": entry.required_args,
            "summary": entry.summary,
        }),
        DetailLevel::Full => json!({
            "cli": entry.cli,
            "defaults": Value::Object(defaults),
            "error_codes": entry.error_codes,
            "notes": entry.notes,
            "op": entry.op,
            "optional_args": entry.optional_args,
            "required_args": entry.required_args,
            "summary": entry.summary,
        }),
    }
}

/// Serve pure read-only progressive discovery from `OPERATION_TABLE`.
pub fn handle_discover(
    args: &BTreeMap<String, Value>,
    detail: DetailLevel,
) -> Result<Value, String> {
    let tool_filter = match args.get("tool") {
        Some(Value::String(name)) => {
            Some(ToolName::parse(name).ok_or_else(|| format!("unknown tool `{name}`"))?)
        }
        Some(_) => return Err("`tool` must be a string".to_string()),
        None => None,
    };
    let op_filter = match args.get("op") {
        Some(Value::String(op)) => Some(op.as_str()),
        Some(_) => return Err("`op` must be a string".to_string()),
        None => None,
    };

    if op_filter.is_some() && tool_filter.is_none() {
        return Err("`op` requires `tool` on xqua_discover".to_string());
    }

    match (tool_filter, op_filter) {
        (None, None) => {
            let tools: Vec<Value> = OPERATION_TABLE
                .iter()
                .map(|spec| {
                    let ops: Vec<&str> = spec.operations.iter().map(|o| o.op).collect();
                    json!({
                        "description": spec.description,
                        "name": spec.tool.as_str(),
                        "ops": ops,
                    })
                })
                .collect();
            Ok(json!({ "tools": tools }))
        }
        (Some(tool), None) => {
            let spec = spec_for(tool);
            let ops: Vec<Value> = spec
                .operations
                .iter()
                .map(|o| render_op_doc(o, detail))
                .collect();
            Ok(json!({
                "description": spec.description,
                "operations": ops,
                "tool": spec.tool.as_str(),
            }))
        }
        (Some(tool), Some(op_name)) => {
            let spec = spec_for(tool);
            let entry = spec
                .operations
                .iter()
                .find(|o| o.op == op_name)
                .ok_or_else(|| format!("unknown op `{op_name}` for tool `{}`", tool.as_str()))?;
            Ok(json!({
                "operation": render_op_doc(entry, DetailLevel::Full),
                "tool": spec.tool.as_str(),
            }))
        }
        (None, Some(_)) => unreachable!(),
    }
}

/// One text content item inside an MCP `tools/call` result.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct TextContent {
    pub text: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
}

/// Wire shape of an MCP `tools/call` result.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct CallToolResult {
    pub content: Vec<TextContent>,
    #[serde(rename = "isError")]
    pub is_error: bool,
    #[serde(rename = "structuredContent")]
    pub structured_content: BTreeMap<String, Value>,
}

/// Semantic outcome returned by a tool dispatcher before budgeting.
#[derive(Clone, Debug)]
pub enum ToolOutcome {
    /// Successful tool execution (`isError: false`, `ok: true`).
    Ok { data: Value },
    /// Command returned a non-zero exit code (`isError: true`, `ok: false`).
    NonZeroExit { exit: i32, data: Value },
    /// Structured `xqua_os::Error` failure (`isError: true`, `ok: false`).
    Error {
        code: String,
        message: String,
        exit: i32,
        detail: BTreeMap<String, Vec<String>>,
    },
}

/// Truncate `text` to at most `max_bytes` on a UTF-8 char boundary.
/// Returns `(prefix, omitted_bytes)`.
pub fn truncate_utf8(text: &str, max_bytes: usize) -> (&str, usize) {
    if text.len() <= max_bytes {
        return (text, 0);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], text.len() - end)
}

/// Build a canonical, structurally budgeted [`CallToolResult`] whose
/// `structuredContent` canonical encoding and `content[0].text` are both valid
/// canonical JSON strictly `<= detail.result_budget()`.
pub fn finalize_tool_result(
    tool: ToolName,
    op: Option<&'static str>,
    detail: DetailLevel,
    outcome: ToolOutcome,
) -> Result<CallToolResult, serde_json::Error> {
    let budget = detail.result_budget();
    let (is_error, mut structured) = build_structured_base(tool, op, detail, outcome);
    apply_budget(&mut structured, budget)?;
    let text = canonical_json_string(&Value::Object(
        structured
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    ))?;
    Ok(CallToolResult {
        content: vec![TextContent { text, kind: "text" }],
        is_error,
        structured_content: structured,
    })
}

fn build_structured_base(
    tool: ToolName,
    op: Option<&'static str>,
    detail: DetailLevel,
    outcome: ToolOutcome,
) -> (bool, BTreeMap<String, Value>) {
    let mut map = BTreeMap::new();
    map.insert("detail".to_string(), json!(detail.as_str()));
    map.insert("tool".to_string(), json!(tool.as_str()));
    map.insert("truncated".to_string(), json!(false));
    if let Some(op_name) = op {
        map.insert("op".to_string(), json!(op_name));
    }
    match outcome {
        ToolOutcome::Ok { data } => {
            map.insert("ok".to_string(), json!(true));
            map.insert("data".to_string(), data);
            (false, map)
        }
        ToolOutcome::NonZeroExit { exit, data } => {
            map.insert("ok".to_string(), json!(false));
            map.insert("exit".to_string(), json!(exit));
            map.insert("data".to_string(), data);
            (true, map)
        }
        ToolOutcome::Error {
            code,
            message,
            exit,
            detail: err_detail,
        } => {
            let mut detail_obj = Map::new();
            for (k, v) in err_detail {
                detail_obj.insert(k, Value::Array(v.into_iter().map(Value::String).collect()));
            }
            map.insert("ok".to_string(), json!(false));
            map.insert(
                "error".to_string(),
                json!({
                    "code": code,
                    "detail": Value::Object(detail_obj),
                    "exit": exit,
                    "message": message,
                }),
            );
            (true, map)
        }
    }
}

fn structured_len(map: &BTreeMap<String, Value>) -> Result<usize, serde_json::Error> {
    let obj: Map<String, Value> = map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    Ok(canonical_json_bytes(&Value::Object(obj))?.len())
}

/// Structurally trim `structured` in place so its canonical JSON byte length
/// never exceeds `budget`, preserving valid JSON in both `structuredContent`
/// and `content[0].text`.
pub fn apply_budget(
    structured: &mut BTreeMap<String, Value>,
    budget: usize,
) -> Result<(), serde_json::Error> {
    let original_total = structured_len(structured)?;
    if original_total <= budget {
        return Ok(());
    }

    let original_data_bytes = structured
        .get("data")
        .map(canonical_json_bytes)
        .transpose()?
        .map(|b| b.len());

    structured.insert("truncated".to_string(), json!(true));
    // Reserve space for `omitted_bytes` with a conservative placeholder.
    structured.insert("omitted_bytes".to_string(), json!(original_total));

    // Stage 1: omit large `data.receipt` (and polyglot `data.<eco>.receipt`) first.
    if let Some(Value::Object(data_map)) = structured.get_mut("data") {
        omit_receipt(data_map)?;
        for eco in POLYGLOT_ECO_KEYS {
            if let Some(Value::Object(eco_map)) = data_map.get_mut(eco) {
                omit_receipt(eco_map)?;
            }
        }
    }
    if finish_if_within(structured, budget, original_total)? {
        return Ok(());
    }

    // Stage 2a: structurally trim large string fields inside `data` on UTF-8 boundaries.
    if structured.get("data").is_some_and(Value::is_object) {
        let mut string_keys: Vec<(String, usize)> = structured
            .get("data")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.len())))
                    .collect()
            })
            .unwrap_or_default();
        string_keys.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        for (key, _) in string_keys {
            let current = structured_len(structured)?;
            if current <= budget {
                break;
            }
            let excess = current - budget;
            if let Some(Value::Object(data_map)) = structured.get_mut("data")
                && let Some(Value::String(s)) = data_map.get_mut(&key)
                && s.len() > 64
            {
                let target = s.len().saturating_sub(excess.saturating_add(64));
                let (prefix, _) = truncate_utf8(s, target);
                *s = prefix.to_string();
            }
            if finish_if_within(structured, budget, original_total)? {
                return Ok(());
            }
        }

        // Stage 2a-fc: trim `failure_context.frames`, then omit `failure_context`,
        // so diagnostics and tests outlive one-shot failure context.
        trim_failure_context(structured, budget)?;
        if finish_if_within(structured, budget, original_total)? {
            return Ok(());
        }

        // Stage 2b: structurally trim large array fields inside `data` (top-level
        // arrays and `data.diagnostics.items`) via binary search, largest first.
        let mut array_paths: Vec<(ArrayPath, usize)> = structured
            .get("data")
            .and_then(Value::as_object)
            .map(|m| {
                let mut paths: Vec<(ArrayPath, usize)> = m
                    .iter()
                    .filter(|(_, v)| v.is_array())
                    .map(|(k, v)| {
                        (
                            ArrayPath {
                                key: k.clone(),
                                nested: None,
                            },
                            array_weight(v),
                        )
                    })
                    .collect();
                if let Some(items) = m.get("diagnostics").and_then(|d| d.get("items"))
                    && items.is_array()
                {
                    let path = ArrayPath {
                        key: "diagnostics".to_string(),
                        nested: Some("items"),
                    };
                    paths.push((path, array_weight(items)));
                }
                paths
            })
            .unwrap_or_default();
        array_paths.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        for (path, _) in array_paths {
            if structured_len(structured)? <= budget {
                break;
            }
            let full_items = match path.get(structured) {
                Some(arr) if !arr.is_empty() => arr.clone(),
                _ => continue,
            };
            // An array that cannot fit even when empty stays empty while later
            // arrays are trimmed.
            if fit_prefix(structured, budget, full_items.len(), |s, n| {
                path.set(s, full_items[..n].to_vec());
            })? && finish_if_within(structured, budget, original_total)?
            {
                return Ok(());
            }
        }
    }

    // Stage 3: deterministic final fallback (M7).
    if structured.contains_key("data") {
        let omitted = original_data_bytes.unwrap_or(original_total);
        structured.insert(
            "data".to_string(),
            json!({
                "omitted": true,
                "omitted_bytes": omitted,
            }),
        );
        structured.insert("omitted_bytes".to_string(), json!(omitted));
        return Ok(());
    }

    // Error payload fallback: clear detail map and truncate error.message on UTF-8 boundary.
    if let Some(Value::Object(err_map)) = structured.get_mut("error") {
        err_map.insert("detail".to_string(), json!({}));
    }
    if finish_if_within(structured, budget, original_total)? {
        return Ok(());
    }
    if let Some(orig_msg) = structured
        .get("error")
        .and_then(Value::as_object)
        .and_then(|m| m.get("message"))
        .and_then(Value::as_str)
        .map(str::to_string)
    {
        let mut lo = 0usize;
        let mut hi = orig_msg.len();
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            let (prefix, _) = truncate_utf8(&orig_msg, mid);
            if let Some(Value::Object(err_map)) = structured.get_mut("error") {
                err_map.insert("message".to_string(), Value::String(prefix.to_string()));
            }
            if structured_len(structured)? <= budget {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        let (prefix, _) = truncate_utf8(&orig_msg, lo);
        if let Some(Value::Object(err_map)) = structured.get_mut("error") {
            err_map.insert("message".to_string(), Value::String(prefix.to_string()));
        }
        let final_len = structured_len(structured)?;
        structured.insert(
            "omitted_bytes".to_string(),
            json!(original_total.saturating_sub(final_len)),
        );
    }
    Ok(())
}

/// Per-ecosystem summary keys of a polyglot `xqua_build` result.
const POLYGLOT_ECO_KEYS: [&str; 4] = ["rust", "js", "python", "go"];

fn omit_receipt(map: &mut Map<String, Value>) -> Result<(), serde_json::Error> {
    if let Some(receipt) = map.get("receipt") {
        let receipt_bytes = canonical_json_bytes(receipt)?.len();
        map.insert(
            "receipt".to_string(),
            json!({ "omitted": true, "omitted_bytes": receipt_bytes }),
        );
    }
    Ok(())
}

/// Location of a trimmable array: `data.<key>` or `data.<key>.<nested>`.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct ArrayPath {
    key: String,
    nested: Option<&'static str>,
}

impl ArrayPath {
    fn get<'a>(&self, structured: &'a BTreeMap<String, Value>) -> Option<&'a Vec<Value>> {
        let top = structured.get("data")?.get(&self.key)?;
        match self.nested {
            Some(inner) => top.get(inner)?.as_array(),
            None => top.as_array(),
        }
    }

    fn set(&self, structured: &mut BTreeMap<String, Value>, items: Vec<Value>) {
        let Some(Value::Object(data_map)) = structured.get_mut("data") else {
            return;
        };
        match self.nested {
            Some(inner) => {
                if let Some(Value::Object(obj)) = data_map.get_mut(&self.key) {
                    obj.insert(inner.to_string(), Value::Array(items));
                }
            }
            None => {
                data_map.insert(self.key.clone(), Value::Array(items));
            }
        }
    }
}

fn array_weight(value: &Value) -> usize {
    let len = value.as_array().map_or(0, Vec::len);
    canonical_json_bytes(value).map(|b| b.len()).unwrap_or(0) + len
}

/// Leave `apply(structured, n)` in place for the largest `n <= len` that fits
/// `budget`. Returns `false`, leaving `apply(structured, 0)` in place, when even
/// an empty prefix overflows.
fn fit_prefix(
    structured: &mut BTreeMap<String, Value>,
    budget: usize,
    len: usize,
    mut apply: impl FnMut(&mut BTreeMap<String, Value>, usize),
) -> Result<bool, serde_json::Error> {
    apply(structured, 0);
    if structured_len(structured)? > budget {
        return Ok(false);
    }
    let mut lo = 0usize;
    let mut hi = len;
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        apply(structured, mid);
        if structured_len(structured)? <= budget {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    apply(structured, lo);
    Ok(true)
}

fn frames_used_bytes(frames: &[Value]) -> u64 {
    let content = |v: &Value| {
        v.get("content")
            .and_then(Value::as_str)
            .map_or(0, |text| text.len() as u64)
    };
    frames
        .iter()
        .map(|frame| {
            let callees = frame
                .get("callees")
                .and_then(Value::as_array)
                .map_or(0, |list| list.iter().map(content).sum());
            content(frame) + callees
        })
        .sum()
}

/// Trim `data.failure_context.frames` to the longest fitting prefix (marking the
/// report truncated, recomputing `used_bytes`, and adding dropped frames onto
/// `omitted_failures`); if the result still overflows, replace the whole
/// `failure_context` with `{ "omitted": true }`.
fn trim_failure_context(
    structured: &mut BTreeMap<String, Value>,
    budget: usize,
) -> Result<(), serde_json::Error> {
    let Some(Value::Object(fc)) = structured
        .get("data")
        .and_then(|d| d.get("failure_context"))
    else {
        return Ok(());
    };
    if fc.get("omitted").is_some() || structured_len(structured)? <= budget {
        return Ok(());
    }
    let frames = fc
        .get("frames")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !frames.is_empty() {
        let base_omitted = fc
            .get("omitted_failures")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let fits = fit_prefix(structured, budget, frames.len(), |s, n| {
            if let Some(Value::Object(data_map)) = s.get_mut("data")
                && let Some(Value::Object(fc)) = data_map.get_mut("failure_context")
            {
                let kept = &frames[..n];
                fc.insert("frames".to_string(), Value::Array(kept.to_vec()));
                fc.insert("truncated".to_string(), json!(true));
                fc.insert("used_bytes".to_string(), json!(frames_used_bytes(kept)));
                fc.insert(
                    "omitted_failures".to_string(),
                    json!(base_omitted + (frames.len() - n) as u64),
                );
            }
        })?;
        if fits {
            return Ok(());
        }
    }
    if let Some(Value::Object(data_map)) = structured.get_mut("data") {
        data_map.insert("failure_context".to_string(), json!({ "omitted": true }));
    }
    Ok(())
}

fn finish_if_within(
    structured: &mut BTreeMap<String, Value>,
    budget: usize,
    original_total: usize,
) -> Result<bool, serde_json::Error> {
    let current = structured_len(structured)?;
    if current > budget {
        return Ok(false);
    }
    let omitted = original_total.saturating_sub(current).max(1);
    structured.insert("omitted_bytes".to_string(), json!(omitted));
    if structured_len(structured)? > budget {
        structured.insert("omitted_bytes".to_string(), json!(original_total));
        return Ok(false);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN_TOOLS_LIST_BYTES: &str = concat!(
        r#"{"tools":[{"description":"Load full parameter docs, error codes, and CLI equivalents for any xqua tool or op.","inputSchema":{"additionalProperties":false,"properties":{"detail":{"enum":["compact","full"],"type":"string"},"op":{"type":"string"},"tool":{"enum":["xqua_discover","xqua_intel","xqua_build","xqua_fmt","xqua_session","xqua_gate","xqua_workspace"],"type":"string"}},"required":[],"type":"object"},"name":"xqua_discover"},"#,
        r#"{"description":"Offline Rust symbol index, symbol search, and affected-target impact analysis.","inputSchema":{"additionalProperties":false,"properties":{"affected":{"type":"boolean"},"base":{"type":"string"},"budget_bytes":{"maximum":65536,"minimum":1024,"type":"integer"},"cwd":{"type":"string"},"detail":{"enum":["compact","full"],"type":"string"},"eco":{"enum":["rust","js","python","go","all"],"type":"string"},"file":{"type":"string"},"files":{"items":{"type":"string"},"type":"array"},"hops":{"maximum":2,"minimum":0,"type":"integer"},"include_tests":{"type":"boolean"},"kinds":{"items":{"type":"string"},"type":"array"},"language":{"enum":["rust","js","ts","py","go"],"type":"string"},"limit":{"maximum":500,"minimum":1,"type":"integer"},"op":{"enum":["index","symbols","impact","context","laws_check","capabilities_check"],"type":"string"},"packages":{"items":{"type":"string"},"type":"array"},"profile":{"type":"string"},"public_only":{"type":"boolean"},"query":{"type":"string"},"rebuild":{"type":"boolean"},"rev":{"type":"string"},"session":{"type":"string"}},"required":["op"],"type":"object"},"name":"xqua_intel"},"#,
        r#"{"description":"Run native or --via cargo check, build, lint, clippy, test, fix, prove, or prove_promote (with optional affected=true).","inputSchema":{"additionalProperties":false,"properties":{"affected":{"type":"boolean"},"base":{"type":"string"},"clippy":{"type":"boolean"},"context_budget_bytes":{"maximum":32768,"minimum":1024,"type":"integer"},"crash_id":{"type":"string"},"cwd":{"type":"string"},"detail":{"enum":["compact","full"],"type":"string"},"dry_run":{"type":"boolean"},"eco":{"enum":["rust","js","python","go","all"],"type":"string"},"exclude":{"items":{"type":"string"},"type":"array"},"extra_args":{"items":{"type":"string"},"type":"array"},"failure_context":{"type":"boolean"},"language":{"enum":["rust","js","ts","py","go"],"type":"string"},"lint":{"type":"boolean"},"manifest_path":{"type":"string"},"no_run":{"type":"boolean"},"no_test_cache":{"type":"boolean"},"op":{"enum":["check","build","lint","clippy","test","fix","prove","prove_promote"],"type":"string"},"packages":{"items":{"type":"string"},"type":"array"},"prove_lane":{"enum":["all","fuzz","sim","formal","model"],"type":"string"},"read_patch":{"enum":["auto","require","off"],"type":"string"},"release":{"type":"boolean"},"require":{"type":"boolean"},"rerun_flaky":{"type":"boolean"},"seed":{"type":"string"},"session":{"type":"string"},"target":{"type":"string"},"via":{"enum":["native","cargo"],"type":"string"},"why_rerun":{"type":"boolean"},"workspace":{"type":"boolean"}},"required":["op"],"type":"object"},"name":"xqua_build"},"#,
        r#"{"description":"Check or apply Rust formatting via rustfmt (check=true read-only by default).","inputSchema":{"additionalProperties":false,"properties":{"all":{"type":"boolean"},"check":{"type":"boolean"},"cwd":{"type":"string"},"detail":{"enum":["compact","full"],"type":"string"},"eco":{"enum":["rust","js","python","go","all"],"type":"string"},"session":{"type":"string"},"toolchain":{"type":"string"}},"required":[],"type":"object"},"name":"xqua_fmt"},"#,
        r#"{"description":"Manage xqua sessions, path leases, and merge queues: ls, status, new, open, snapshot, snapshots, restore, fork, stats, gate, land, reconcile, abandon, recover, lease_*, queue_*.","inputSchema":{"additionalProperties":false,"properties":{"base":{"type":"string"},"detail":{"enum":["compact","full"],"type":"string"},"fetch":{"type":"boolean"},"id":{"type":"string"},"kind":{"enum":["work","review"],"type":"string"},"label":{"type":"string"},"namespace":{"type":"string"},"op":{"enum":["ls","status","new","open","snapshot","snapshots","restore","fork","stats","gate","land","reconcile","abandon","recover","lease_claim","lease_release","lease_ls","queue_enter","queue_step","queue_leave","queue_ls"],"type":"string"},"open":{"type":"boolean"},"paths":{"items":{"type":"string"},"type":"array"},"repos":{"items":{"type":"string"},"type":"array"},"slug":{"type":"string"},"snapshot_id":{"type":"string"},"workspace":{"type":"string"}},"required":["op"],"type":"object"},"name":"xqua_session"},"#,
        r#"{"description":"Run workspace-declared gates and inspect, verify, or approve sealed evidence.","inputSchema":{"additionalProperties":false,"properties":{"cwd":{"type":"string"},"detail":{"enum":["compact","full"],"type":"string"},"evidence_id":{"type":"string"},"from":{"type":"string"},"gate":{"type":"string"},"kind":{"type":"string"},"no_cache":{"type":"boolean"},"op":{"enum":["run","evidence_ls","evidence_show","evidence_verify","evidence_approve","laws_eval"],"type":"string"},"reviewer_session":{"type":"string"},"session":{"type":"string"},"sign_key":{"type":"string"}},"required":["op"],"type":"object"},"name":"xqua_gate"},"#,
        r#"{"description":"Inspect registered workspaces, status, doctor health checks, and list or run typed tasks.","inputSchema":{"additionalProperties":false,"properties":{"cwd":{"type":"string"},"detail":{"enum":["compact","full"],"type":"string"},"dry_run":{"type":"boolean"},"jobs":{"maximum":256,"minimum":1,"type":"integer"},"no_cache":{"type":"boolean"},"op":{"enum":["ls","status","doctor","task_ls","task_run"],"type":"string"},"params":{"type":"object"},"read_patch":{"enum":["auto","require","off"],"type":"string"},"session":{"type":"string"},"task":{"type":"string"}},"required":["op"],"type":"object"},"name":"xqua_workspace"}]}"#,
    );

    #[test]
    fn test_tools_list_byte_stability_and_budget() {
        let first = canonical_json_string(&tools_list_value()).unwrap();
        let second = canonical_json_string(&tools_list_value()).unwrap();
        assert_eq!(first, second);
        assert!(
            first.len() <= MAX_TOOLS_LIST_BYTES,
            "tools/list size {} exceeded {}",
            first.len(),
            MAX_TOOLS_LIST_BYTES
        );
        let parsed: Value = serde_json::from_str(&first).unwrap();
        assert_eq!(parsed["tools"].as_array().unwrap().len(), 7);
        assert_eq!(first, GOLDEN_TOOLS_LIST_BYTES);
    }

    #[test]
    fn test_prompts_and_discover_byte_stability() {
        let p1 = canonical_json_string(&prompts_list_value()).unwrap();
        let p2 = canonical_json_string(&prompts_list_value()).unwrap();
        assert_eq!(p1, p2);
        for prompt in PromptName::ALL {
            let g1 = canonical_json_string(&prompts_get_value(prompt)).unwrap();
            let g2 = canonical_json_string(&prompts_get_value(prompt)).unwrap();
            assert_eq!(g1, g2);
        }

        let empty = BTreeMap::new();
        let d1 =
            canonical_json_string(&handle_discover(&empty, DetailLevel::Compact).unwrap()).unwrap();
        let d2 =
            canonical_json_string(&handle_discover(&empty, DetailLevel::Compact).unwrap()).unwrap();
        assert_eq!(d1, d2);

        // M8: op without tool returns error (-32602).
        let mut bad = BTreeMap::new();
        bad.insert("op".to_string(), json!("symbols"));
        assert!(validate_tool_arguments(ToolName::XquaDiscover, &bad).is_err());
        assert!(handle_discover(&bad, DetailLevel::Compact).is_err());
    }

    #[test]
    fn test_budget_truncation_utf8_safe() {
        // Multi-byte UTF-8 string exceeding MAX_COMPACT_RESULT_BYTES.
        let huge_utf8 = "\u{1F680}\u{00E9}".repeat(10_000);
        let result = finalize_tool_result(
            ToolName::XquaBuild,
            Some("check"),
            DetailLevel::Compact,
            ToolOutcome::NonZeroExit {
                exit: 101,
                data: json!({
                    "stderr_excerpt": huge_utf8,
                    "exit": 101,
                }),
            },
        )
        .unwrap();

        assert!(result.is_error);
        assert_eq!(result.structured_content["truncated"], json!(true));
        assert!(result.structured_content["omitted_bytes"].as_u64().unwrap() > 0);
        assert!(
            result.content[0].text.len() <= MAX_COMPACT_RESULT_BYTES,
            "content length {} exceeded compact budget",
            result.content[0].text.len()
        );
        // Both structuredContent and content[0].text are valid canonical JSON.
        let parsed: Value = serde_json::from_str(&result.content[0].text).unwrap();
        assert_eq!(parsed["ok"], json!(false));
        assert_eq!(parsed["tool"], json!("xqua_build"));
        assert_eq!(parsed["detail"], json!("compact"));
        assert_eq!(parsed["truncated"], json!(true));

        // Nested un-trimmable object hits deterministic M7 final fallback.
        let huge_nested = json!({
            "nested": {
                "blob": "x".repeat(40_000)
            }
        });
        let fallback = finalize_tool_result(
            ToolName::XquaWorkspace,
            Some("status"),
            DetailLevel::Compact,
            ToolOutcome::Ok { data: huge_nested },
        )
        .unwrap();
        assert_eq!(fallback.structured_content["truncated"], json!(true));
        assert_eq!(fallback.structured_content["data"]["omitted"], json!(true));
        assert!(fallback.content[0].text.len() <= MAX_COMPACT_RESULT_BYTES);
        let _: Value = serde_json::from_str(&fallback.content[0].text).unwrap();
    }

    #[test]
    fn test_intel_context_and_build_affected_validation() {
        // Valid context arguments at min/max bounds pass validation.
        for (budget, hops) in [
            (MIN_INTEL_CONTEXT_BUDGET_BYTES, 0),
            (
                DEFAULT_INTEL_CONTEXT_BUDGET_BYTES,
                DEFAULT_INTEL_CONTEXT_HOPS,
            ),
            (MAX_INTEL_CONTEXT_BUDGET_BYTES, MAX_INTEL_CONTEXT_HOPS),
        ] {
            let mut args = BTreeMap::new();
            args.insert("op".to_string(), json!("context"));
            args.insert("affected".to_string(), json!(true));
            args.insert("budget_bytes".to_string(), json!(budget));
            args.insert("hops".to_string(), json!(hops));
            args.insert("include_tests".to_string(), json!(true));
            let call = validate_tool_arguments(ToolName::XquaIntel, &args).unwrap();
            assert_eq!(call.op, Some("context"));
        }

        // Out-of-range budget_bytes and hops are rejected.
        for (key, bad_val) in [
            ("budget_bytes", json!(MIN_INTEL_CONTEXT_BUDGET_BYTES - 1)),
            ("budget_bytes", json!(MAX_INTEL_CONTEXT_BUDGET_BYTES + 1)),
            ("budget_bytes", json!(-1)),
            ("hops", json!(MAX_INTEL_CONTEXT_HOPS + 1)),
            ("hops", json!(-1)),
            ("affected", json!("true")),
            ("include_tests", json!(1)),
        ] {
            let mut args = BTreeMap::new();
            args.insert("op".to_string(), json!("context"));
            args.insert(key.to_string(), bad_val);
            assert!(validate_tool_arguments(ToolName::XquaIntel, &args).is_err());
        }

        // Discovery docs reflect context, check/clippy affected, and build error code.
        let mut disc = BTreeMap::new();
        disc.insert("tool".to_string(), json!("xqua_intel"));
        disc.insert("op".to_string(), json!("context"));
        let ctx_doc = handle_discover(&disc, DetailLevel::Full).unwrap();
        assert_eq!(ctx_doc["operation"]["op"], json!("context"));
        assert!(
            ctx_doc["operation"]["optional_args"]
                .as_array()
                .unwrap()
                .contains(&json!("budget_bytes"))
        );

        disc.insert("tool".to_string(), json!("xqua_build"));
        disc.insert("op".to_string(), json!("build"));
        let build_doc = handle_discover(&disc, DetailLevel::Full).unwrap();
        assert!(
            build_doc["operation"]["error_codes"]
                .as_array()
                .unwrap()
                .contains(&json!("intel.unsupported_affected_subcommand"))
        );
        for op in ["check", "lint", "clippy"] {
            disc.insert("op".to_string(), json!(op));
            let op_doc = handle_discover(&disc, DetailLevel::Full).unwrap();
            assert!(
                op_doc["operation"]["optional_args"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("affected"))
            );
            assert!(
                op_doc["operation"]["error_codes"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("intel.base_requires_affected"))
            );
        }
    }

    #[test]
    fn test_build_fix_catalog_and_validation() {
        let mut args = BTreeMap::new();
        args.insert("op".to_string(), json!("fix"));
        args.insert("lint".to_string(), json!(true));
        args.insert("clippy".to_string(), json!(true));
        args.insert("dry_run".to_string(), json!(true));
        args.insert("workspace".to_string(), json!(true));
        args.insert("exclude".to_string(), json!(["skipped"]));
        let call = validate_tool_arguments(ToolName::XquaBuild, &args).unwrap();
        assert_eq!(call.op, Some("fix"));

        for (bad_key, bad_val) in [
            ("lint", json!("true")),
            ("clippy", json!("true")),
            ("dry_run", json!(1)),
            ("exclude", json!("skipped")),
        ] {
            let mut bad = BTreeMap::new();
            bad.insert("op".to_string(), json!("fix"));
            bad.insert(bad_key.to_string(), bad_val);
            assert!(validate_tool_arguments(ToolName::XquaBuild, &bad).is_err());
        }

        let mut disc = BTreeMap::new();
        disc.insert("tool".to_string(), json!("xqua_build"));
        disc.insert("op".to_string(), json!("fix"));
        let doc = handle_discover(&disc, DetailLevel::Full).unwrap();
        assert_eq!(doc["operation"]["op"], json!("fix"));
        assert!(
            doc["operation"]["optional_args"]
                .as_array()
                .unwrap()
                .contains(&json!("lint"))
        );
        assert!(
            doc["operation"]["optional_args"]
                .as_array()
                .unwrap()
                .contains(&json!("exclude"))
        );
        assert!(
            doc["operation"]["optional_args"]
                .as_array()
                .unwrap()
                .contains(&json!("clippy"))
        );
        assert!(
            doc["operation"]["optional_args"]
                .as_array()
                .unwrap()
                .contains(&json!("dry_run"))
        );
        assert!(
            doc["operation"]["error_codes"]
                .as_array()
                .unwrap()
                .contains(&json!("fix.rolled_back"))
        );
    }

    #[test]
    fn test_workspace_task_catalog_and_param_map() {
        let mut valid = BTreeMap::new();
        valid.insert("op".to_string(), json!("task_run"));
        valid.insert("task".to_string(), json!("build"));
        valid.insert(
            "params".to_string(),
            json!({
                "str_val": "dev",
                "bool_val": true,
                "zero": 0,
                "neg": -42,
                "max_i64": i64::MAX,
                "min_i64": i64::MIN,
            }),
        );
        valid.insert("dry_run".to_string(), json!(true));
        valid.insert("no_cache".to_string(), json!(false));
        valid.insert("session".to_string(), json!("s1"));
        valid.insert("cwd".to_string(), json!("sub"));
        valid.insert("jobs".to_string(), json!(256));
        let call = validate_tool_arguments(ToolName::XquaWorkspace, &valid).unwrap();
        assert_eq!(call.op, Some("task_run"));

        let mut empty_params = BTreeMap::new();
        empty_params.insert("op".to_string(), json!("task_run"));
        empty_params.insert("task".to_string(), json!("build"));
        empty_params.insert("params".to_string(), json!({}));
        empty_params.insert("jobs".to_string(), json!(1));
        assert!(validate_tool_arguments(ToolName::XquaWorkspace, &empty_params).is_ok());

        let mut task_ls = BTreeMap::new();
        task_ls.insert("op".to_string(), json!("task_ls"));
        task_ls.insert("session".to_string(), json!("s1"));
        task_ls.insert("cwd".to_string(), json!("sub"));
        let ls_call = validate_tool_arguments(ToolName::XquaWorkspace, &task_ls).unwrap();
        assert_eq!(ls_call.op, Some("task_ls"));

        for bad_params in [
            json!("a=b"),
            json!(["a"]),
            json!(123),
            json!(null),
            json!(true),
            json!({"f": 1.5}),
            json!({"f": 1.0}),
            json!({"n": null}),
            json!({"a": ["x"]}),
            json!({"o": {"nested": "v"}}),
            json!({"u": u64::MAX}),
            json!({"bad\0key": "v"}),
            json!({"k": "bad\0val"}),
        ] {
            let mut bad = BTreeMap::new();
            bad.insert("op".to_string(), json!("task_run"));
            bad.insert("task".to_string(), json!("build"));
            bad.insert("params".to_string(), bad_params);
            assert!(validate_tool_arguments(ToolName::XquaWorkspace, &bad).is_err());
        }

        for bad_jobs in [json!(0), json!(257), json!(-1), json!("4")] {
            let mut bad = BTreeMap::new();
            bad.insert("op".to_string(), json!("task_run"));
            bad.insert("task".to_string(), json!("build"));
            bad.insert("jobs".to_string(), bad_jobs);
            assert!(validate_tool_arguments(ToolName::XquaWorkspace, &bad).is_err());
        }

        let mut disc = BTreeMap::new();
        disc.insert("tool".to_string(), json!("xqua_workspace"));
        for op in ["task_ls", "task_run"] {
            disc.insert("op".to_string(), json!(op));
            let doc = handle_discover(&disc, DetailLevel::Full).unwrap();
            assert_eq!(doc["operation"]["op"], json!(op));
        }
    }

    #[test]
    fn test_gate_sign_key_catalog_and_validation() {
        let mut valid = BTreeMap::new();
        valid.insert("op".to_string(), json!("evidence_approve"));
        valid.insert("evidence_id".to_string(), json!("ev-123"));
        valid.insert("reviewer_session".to_string(), json!("rev-1"));
        valid.insert("sign_key".to_string(), json!("0123456789abcdef"));
        let call = validate_tool_arguments(ToolName::XquaGate, &valid).unwrap();
        assert_eq!(call.op, Some("evidence_approve"));

        for bad_sign_key in [
            json!(123),
            json!(true),
            json!(null),
            json!(["k"]),
            json!("bad\0key"),
        ] {
            let mut bad = BTreeMap::new();
            bad.insert("op".to_string(), json!("evidence_approve"));
            bad.insert("evidence_id".to_string(), json!("ev-123"));
            bad.insert("reviewer_session".to_string(), json!("rev-1"));
            bad.insert("sign_key".to_string(), bad_sign_key);
            assert!(validate_tool_arguments(ToolName::XquaGate, &bad).is_err());
        }

        let mut disc = BTreeMap::new();
        disc.insert("tool".to_string(), json!("xqua_gate"));
        disc.insert("op".to_string(), json!("evidence_approve"));
        let doc = handle_discover(&disc, DetailLevel::Full).unwrap();
        let op_doc = &doc["operation"];
        assert_eq!(op_doc["op"], json!("evidence_approve"));
        assert!(
            op_doc["optional_args"]
                .as_array()
                .unwrap()
                .contains(&json!("sign_key"))
        );
        for code in [
            "key.bad_id",
            "key.not_found",
            "key.insecure_perms",
            "key.corrupt",
        ] {
            assert!(
                op_doc["error_codes"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(code))
            );
        }
        assert!(op_doc["cli"].as_str().unwrap().contains("--sign-key"));
        assert!(op_doc["notes"].as_str().unwrap().contains("sign_key"));
    }

    #[test]
    fn operations_that_need_consent_name_its_errors() {
        for (tool, op) in [
            ("xqua_workspace", "task_run"),
            ("xqua_gate", "run"),
            ("xqua_session", "queue_step"),
        ] {
            let args = BTreeMap::from([
                ("tool".to_string(), json!(tool)),
                ("op".to_string(), json!(op)),
            ]);
            let doc = handle_discover(&args, DetailLevel::Full).unwrap();
            let codes = doc["operation"]["error_codes"].as_array().unwrap();
            for code in [
                "grant.not_allowed",
                "grant.consent_invalid",
                "grant.consent_untrusted",
                "grant.unverifiable",
            ] {
                assert!(codes.contains(&json!(code)), "{tool} {op}: {code}");
            }
        }
    }

    #[test]
    fn test_read_patch_catalog_validation() {
        for op in ["check", "build", "lint", "clippy", "test"] {
            for val in ["auto", "require", "off"] {
                let mut args = BTreeMap::new();
                args.insert("op".to_string(), json!(op));
                args.insert("read_patch".to_string(), json!(val));
                assert!(validate_tool_arguments(ToolName::XquaBuild, &args).is_ok());
            }
        }
        let mut bad_fix = BTreeMap::new();
        bad_fix.insert("op".to_string(), json!("fix"));
        bad_fix.insert("read_patch".to_string(), json!("off"));
        assert!(validate_tool_arguments(ToolName::XquaBuild, &bad_fix).is_err());

        let mut bad_val = BTreeMap::new();
        bad_val.insert("op".to_string(), json!("check"));
        bad_val.insert("read_patch".to_string(), json!("bogus"));
        assert!(validate_tool_arguments(ToolName::XquaBuild, &bad_val).is_err());

        let mut ws_run = BTreeMap::new();
        ws_run.insert("op".to_string(), json!("task_run"));
        ws_run.insert("task".to_string(), json!("t"));
        ws_run.insert("read_patch".to_string(), json!("require"));
        assert!(validate_tool_arguments(ToolName::XquaWorkspace, &ws_run).is_ok());

        for op in ["ls", "status", "doctor", "task_ls"] {
            let mut bad_ws = BTreeMap::new();
            bad_ws.insert("op".to_string(), json!(op));
            bad_ws.insert("read_patch".to_string(), json!("off"));
            assert!(validate_tool_arguments(ToolName::XquaWorkspace, &bad_ws).is_err());
        }
    }

    #[test]
    fn test_manifest_path_catalog_and_validation() {
        for op in ["check", "build", "lint", "clippy", "test", "fix"] {
            let mut args = BTreeMap::new();
            args.insert("op".to_string(), json!(op));
            args.insert("manifest_path".to_string(), json!("crates/gpui/Cargo.toml"));
            assert!(validate_tool_arguments(ToolName::XquaBuild, &args).is_ok());

            let mut disc = BTreeMap::new();
            disc.insert("tool".to_string(), json!("xqua_build"));
            disc.insert("op".to_string(), json!(op));
            let doc = handle_discover(&disc, DetailLevel::Full).unwrap();
            assert!(
                doc["operation"]["optional_args"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("manifest_path")),
                "op {op} missing manifest_path in optional_args"
            );
        }

        let mut bad_type = BTreeMap::new();
        bad_type.insert("op".to_string(), json!("check"));
        bad_type.insert("manifest_path".to_string(), json!(123));
        assert!(validate_tool_arguments(ToolName::XquaBuild, &bad_type).is_err());
    }

    #[test]
    fn test_session_snapshots_and_why_rerun_catalog_validation() {
        for op in ["check", "build", "lint", "clippy", "test"] {
            let mut args = BTreeMap::new();
            args.insert("op".to_string(), json!(op));
            args.insert("why_rerun".to_string(), json!(true));
            assert!(validate_tool_arguments(ToolName::XquaBuild, &args).is_ok());

            let mut disc = BTreeMap::new();
            disc.insert("tool".to_string(), json!("xqua_build"));
            disc.insert("op".to_string(), json!(op));
            let doc = handle_discover(&disc, DetailLevel::Full).unwrap();
            assert!(
                doc["operation"]["optional_args"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("why_rerun")),
                "op {op} missing why_rerun"
            );
        }

        let mut bad_fix = BTreeMap::new();
        bad_fix.insert("op".to_string(), json!("fix"));
        bad_fix.insert("why_rerun".to_string(), json!(true));
        assert!(validate_tool_arguments(ToolName::XquaBuild, &bad_fix).is_err());

        for valid_sess in [
            BTreeMap::from([
                ("op".into(), json!("snapshot")),
                ("id".into(), json!("s1")),
                ("snapshot_id".into(), json!("snap-1")),
                ("label".into(), json!("before")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("snapshots")),
                ("id".into(), json!("s1")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("restore")),
                ("id".into(), json!("s1")),
                ("snapshot_id".into(), json!("snap-1")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("fork")),
                ("id".into(), json!("s1")),
                ("slug".into(), json!("cand-a")),
                ("snapshot_id".into(), json!("snap-1")),
                ("open".into(), json!(true)),
            ]),
            BTreeMap::from([("op".into(), json!("stats")), ("id".into(), json!("s1"))]),
            BTreeMap::from([
                ("op".into(), json!("ls")),
                ("namespace".into(), json!("ns")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("new")),
                ("slug".into(), json!("a")),
                ("namespace".into(), json!("ns")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("lease_claim")),
                ("id".into(), json!("s1")),
                ("paths".into(), json!(["src/**"])),
                ("repos".into(), json!(["app"])),
            ]),
            BTreeMap::from([
                ("op".into(), json!("lease_release")),
                ("id".into(), json!("s1")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("lease_ls")),
                ("namespace".into(), json!("ns")),
                ("repos".into(), json!(["r"])),
                ("id".into(), json!("s1")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("queue_enter")),
                ("id".into(), json!("s1")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("queue_step")),
                ("id".into(), json!("s1")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("queue_leave")),
                ("id".into(), json!("s1")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("queue_ls")),
                ("namespace".into(), json!("ns")),
                ("repos".into(), json!(["r"])),
            ]),
        ] {
            assert!(validate_tool_arguments(ToolName::XquaSession, &valid_sess).is_ok());
        }

        for bad_sess in [
            BTreeMap::from([("op".into(), json!("snapshot"))]),
            BTreeMap::from([
                ("op".into(), json!("snapshot")),
                ("id".into(), json!("s1")),
                ("open".into(), json!(true)),
            ]),
            BTreeMap::from([
                ("op".into(), json!("snapshots")),
                ("id".into(), json!("s1")),
                ("label".into(), json!("x")),
            ]),
            BTreeMap::from([("op".into(), json!("restore")), ("id".into(), json!("s1"))]),
            BTreeMap::from([
                ("op".into(), json!("fork")),
                ("id".into(), json!("s1")),
                ("label".into(), json!("x")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("stats")),
                ("id".into(), json!("s1")),
                ("fetch".into(), json!(true)),
            ]),
            BTreeMap::from([("op".into(), json!("ls")), ("id".into(), json!("s1"))]),
            BTreeMap::from([
                ("op".into(), json!("lease_claim")),
                ("id".into(), json!("s1")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("lease_claim")),
                ("id".into(), json!("s1")),
                ("paths".into(), json!("src/**")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("lease_release")),
                ("id".into(), json!("s1")),
                ("namespace".into(), json!("ns")),
            ]),
            BTreeMap::from([
                ("op".into(), json!("fork")),
                ("id".into(), json!("s1")),
                ("slug".into(), json!("c")),
                ("namespace".into(), json!("ns")),
            ]),
            BTreeMap::from([("op".into(), json!("queue_enter"))]),
            BTreeMap::from([
                ("op".into(), json!("queue_step")),
                ("id".into(), json!("s1")),
                ("paths".into(), json!(["a"])),
            ]),
            BTreeMap::from([("op".into(), json!("queue_ls")), ("id".into(), json!("s1"))]),
        ] {
            assert!(
                validate_tool_arguments(ToolName::XquaSession, &bad_sess).is_err(),
                "expected invalid for {bad_sess:?}"
            );
        }
    }

    #[test]
    fn test_build_test_cache_and_rerun_flaky_validation() {
        let mut valid = BTreeMap::new();
        valid.insert("op".to_string(), json!("test"));
        valid.insert("no_test_cache".to_string(), json!(true));
        valid.insert("rerun_flaky".to_string(), json!(false));
        let call = validate_tool_arguments(ToolName::XquaBuild, &valid).unwrap();
        assert_eq!(call.op, Some("test"));

        for key in ["no_test_cache", "rerun_flaky"] {
            for non_test_op in ["check", "build", "lint", "clippy", "fix"] {
                let mut bad = BTreeMap::new();
                bad.insert("op".to_string(), json!(non_test_op));
                bad.insert(key.to_string(), json!(true));
                assert!(validate_tool_arguments(ToolName::XquaBuild, &bad).is_err());
            }
            let mut bad_type = BTreeMap::new();
            bad_type.insert("op".to_string(), json!("test"));
            bad_type.insert(key.to_string(), json!("true"));
            assert!(validate_tool_arguments(ToolName::XquaBuild, &bad_type).is_err());
        }

        let mut disc = BTreeMap::new();
        disc.insert("tool".to_string(), json!("xqua_build"));
        disc.insert("op".to_string(), json!("test"));
        let doc = handle_discover(&disc, DetailLevel::Full).unwrap();
        let opt = doc["operation"]["optional_args"].as_array().unwrap();
        assert!(opt.contains(&json!("no_test_cache")));
        assert!(opt.contains(&json!("rerun_flaky")));
    }

    fn discover_op(tool: &str, op: &str) -> Value {
        let mut disc = BTreeMap::new();
        disc.insert("tool".to_string(), json!(tool));
        disc.insert("op".to_string(), json!(op));
        handle_discover(&disc, DetailLevel::Full).unwrap()["operation"].clone()
    }

    #[test]
    fn test_build_failure_context_args_and_fix_eco_docs() {
        for budget in [
            MIN_FAILURE_CONTEXT_BUDGET_BYTES,
            DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES,
            MAX_FAILURE_CONTEXT_BUDGET_BYTES,
        ] {
            let mut args = BTreeMap::new();
            args.insert("op".to_string(), json!("test"));
            args.insert("failure_context".to_string(), json!(false));
            args.insert("context_budget_bytes".to_string(), json!(budget));
            assert!(validate_tool_arguments(ToolName::XquaBuild, &args).is_ok());
        }
        for (key, bad_val) in [
            (
                "context_budget_bytes",
                json!(MIN_FAILURE_CONTEXT_BUDGET_BYTES - 1),
            ),
            (
                "context_budget_bytes",
                json!(MAX_FAILURE_CONTEXT_BUDGET_BYTES + 1),
            ),
            ("context_budget_bytes", json!("8192")),
            ("failure_context", json!("true")),
        ] {
            let mut bad = BTreeMap::new();
            bad.insert("op".to_string(), json!("test"));
            bad.insert(key.to_string(), bad_val);
            assert!(validate_tool_arguments(ToolName::XquaBuild, &bad).is_err());
        }
        for (key, val) in [
            ("failure_context", json!(true)),
            ("context_budget_bytes", json!(4096)),
        ] {
            for non_test_op in ["check", "build", "lint", "clippy", "fix", "prove"] {
                let mut bad = BTreeMap::new();
                bad.insert("op".to_string(), json!(non_test_op));
                bad.insert(key.to_string(), val.clone());
                let err = validate_tool_arguments(ToolName::XquaBuild, &bad).unwrap_err();
                assert!(err.starts_with("test.unsupported_context_flag"), "{err}");
            }
        }

        let mut fix = BTreeMap::new();
        fix.insert("op".to_string(), json!("fix"));
        fix.insert("eco".to_string(), json!("python"));
        fix.insert("language".to_string(), json!("py"));
        assert!(validate_tool_arguments(ToolName::XquaBuild, &fix).is_ok());

        let test_doc = discover_op("xqua_build", "test");
        let opt = test_doc["optional_args"].as_array().unwrap();
        for arg in ["eco", "language", "failure_context", "context_budget_bytes"] {
            assert!(opt.contains(&json!(arg)), "test missing {arg}");
        }
        let codes = test_doc["error_codes"].as_array().unwrap();
        assert!(codes.contains(&json!("test.bad_context_budget")));
        assert!(codes.contains(&json!("test.unsupported_context_flag")));

        let fix_doc = discover_op("xqua_build", "fix");
        let opt = fix_doc["optional_args"].as_array().unwrap();
        assert!(opt.contains(&json!("eco")) && opt.contains(&json!("language")));
        let codes = fix_doc["error_codes"].as_array().unwrap();
        assert!(codes.contains(&json!("eco.unsupported_flag")));
        assert!(codes.contains(&json!("fix.snapshot_budget_exceeded")));
        assert!(fix_doc["cli"].as_str().unwrap().contains("--eco"));
    }

    fn frame(test: &str, content_bytes: usize, callee_bytes: usize) -> Value {
        json!({
            "suite": "s",
            "test": test,
            "frame_kind": "enclosing_symbol",
            "message": "assertion failed",
            "content": "x".repeat(content_bytes),
            "content_bytes": content_bytes,
            "callees": [{"qualified_name": "helper", "content": "y".repeat(callee_bytes), "content_bytes": callee_bytes}],
        })
    }

    fn diag_item(i: usize) -> Value {
        json!({"level": "error", "primary_message": format!("e{i} {}", "m".repeat(200))})
    }

    #[test]
    fn test_apply_budget_trims_failure_context_frames_before_diagnostics() {
        let frames: Vec<Value> = (0..8)
            .map(|i| frame(&format!("t{i}"), 3_000, 500))
            .collect();
        let items: Vec<Value> = (0..20).map(diag_item).collect();
        let data = json!({
            "exit": 101,
            "stderr_excerpt": "z".repeat(100),
            "tests": [{"suite": "s", "test": "t0", "message": "boom"}],
            "diagnostics": {"errors": 20, "items": items},
            "failure_context": {
                "status": "ok",
                "budget_bytes": 32_768,
                "used_bytes": 28_000,
                "truncated": false,
                "omitted_failures": 3,
                "omitted_callees": 0,
                "frames": frames,
            },
        });
        let result = finalize_tool_result(
            ToolName::XquaBuild,
            Some("test"),
            DetailLevel::Compact,
            ToolOutcome::NonZeroExit { exit: 101, data },
        )
        .unwrap();
        let sc = &result.structured_content;
        assert!(result.content[0].text.len() <= MAX_COMPACT_RESULT_BYTES);
        assert_eq!(sc["truncated"], json!(true));
        let fc = &sc["data"]["failure_context"];
        let kept = fc["frames"].as_array().unwrap();
        assert!(!kept.is_empty() && kept.len() < 8, "kept {}", kept.len());
        assert_eq!(fc["truncated"], json!(true));
        assert_eq!(fc["omitted_failures"], json!(3 + (8 - kept.len()) as u64));
        assert_eq!(fc["used_bytes"], json!(kept.len() as u64 * 3_500));
        assert_eq!(
            sc["data"]["diagnostics"]["items"].as_array().unwrap().len(),
            20
        );
        assert_eq!(sc["data"]["tests"].as_array().unwrap().len(), 1);
        assert!(sc["data"]["stderr_excerpt"].as_str().unwrap().len() < 100);
    }

    #[test]
    fn test_apply_budget_omits_failure_context_then_trims_diagnostic_items() {
        let items: Vec<Value> = (0..400).map(diag_item).collect();
        let data = json!({
            "exit": 101,
            "diagnostics": {"errors": 400, "items": items},
            "failure_context": {
                "status": "ok",
                "omitted_failures": 0,
                "reason_code": "r".repeat(2_000),
                "frames": [frame("t0", 2_000, 0)],
            },
            "rust": {"exit": 101, "receipt": {"blob": "q".repeat(5_000)}},
        });
        let result = finalize_tool_result(
            ToolName::XquaBuild,
            Some("test"),
            DetailLevel::Compact,
            ToolOutcome::NonZeroExit { exit: 101, data },
        )
        .unwrap();
        let sc = &result.structured_content;
        assert!(result.content[0].text.len() <= MAX_COMPACT_RESULT_BYTES);
        assert_eq!(sc["data"]["failure_context"], json!({ "omitted": true }));
        assert_eq!(sc["data"]["rust"]["receipt"]["omitted"], json!(true));
        let kept = sc["data"]["diagnostics"]["items"].as_array().unwrap().len();
        assert!(kept > 0 && kept < 400, "kept {kept}");
        assert_eq!(sc["data"]["diagnostics"]["errors"], json!(400));
        assert_eq!(sc["data"]["exit"], json!(101));
    }

    #[test]
    fn test_build_prove_and_promote_catalog_and_validation() {
        for lane in ["all", "fuzz", "sim", "formal", "model"] {
            let mut valid = BTreeMap::new();
            valid.insert("op".to_string(), json!("prove"));
            valid.insert("prove_lane".to_string(), json!(lane));
            valid.insert("target".to_string(), json!("fuzz_parse"));
            valid.insert("seed".to_string(), json!("0x1234"));
            valid.insert("require".to_string(), json!(true));
            valid.insert("affected".to_string(), json!(true));
            valid.insert("base".to_string(), json!("HEAD~1"));
            valid.insert("read_patch".to_string(), json!("auto"));
            let call = validate_tool_arguments(ToolName::XquaBuild, &valid).unwrap();
            assert_eq!(call.op, Some("prove"));
        }

        let mut bad_lane = BTreeMap::new();
        bad_lane.insert("op".to_string(), json!("prove"));
        bad_lane.insert("prove_lane".to_string(), json!("bogus"));
        assert!(validate_tool_arguments(ToolName::XquaBuild, &bad_lane).is_err());

        for disallowed_on_prove in [
            ("crash_id", json!("deadbeef")),
            ("why_rerun", json!(true)),
            ("extra_args", json!(["--nocapture"])),
            ("no_run", json!(true)),
            ("release", json!(true)),
            ("via", json!("cargo")),
            ("lint", json!(true)),
            ("clippy", json!(true)),
            ("dry_run", json!(true)),
            ("no_test_cache", json!(true)),
            ("rerun_flaky", json!(true)),
        ] {
            let mut bad = BTreeMap::new();
            bad.insert("op".to_string(), json!("prove"));
            bad.insert(disallowed_on_prove.0.to_string(), disallowed_on_prove.1);
            assert!(
                validate_tool_arguments(ToolName::XquaBuild, &bad).is_err(),
                "prove must reject {}",
                disallowed_on_prove.0
            );
        }

        let mut valid_promote = BTreeMap::new();
        valid_promote.insert("op".to_string(), json!("prove_promote"));
        valid_promote.insert("crash_id".to_string(), json!("abcdef12"));
        valid_promote.insert("target".to_string(), json!("fuzz_parse"));
        valid_promote.insert("session".to_string(), json!("s1"));
        let promote_call = validate_tool_arguments(ToolName::XquaBuild, &valid_promote).unwrap();
        assert_eq!(promote_call.op, Some("prove_promote"));

        for disallowed_on_promote in [
            ("why_rerun", json!(true)),
            ("extra_args", json!(["--nocapture"])),
            ("no_run", json!(true)),
            ("release", json!(true)),
            ("via", json!("native")),
            ("lint", json!(true)),
            ("clippy", json!(true)),
            ("dry_run", json!(true)),
            ("no_test_cache", json!(true)),
            ("rerun_flaky", json!(true)),
            ("prove_lane", json!("fuzz")),
            ("seed", json!("0x1")),
            ("require", json!(true)),
            ("packages", json!(["p"])),
            ("exclude", json!(["p"])),
            ("workspace", json!(true)),
            ("all_targets", json!(true)),
            ("affected", json!(true)),
            ("base", json!("HEAD")),
        ] {
            let mut bad = BTreeMap::new();
            bad.insert("op".to_string(), json!("prove_promote"));
            bad.insert("crash_id".to_string(), json!("abcdef12"));
            bad.insert(disallowed_on_promote.0.to_string(), disallowed_on_promote.1);
            assert!(
                validate_tool_arguments(ToolName::XquaBuild, &bad).is_err(),
                "prove_promote must reject {}",
                disallowed_on_promote.0
            );
        }

        for other_op in ["check", "build", "lint", "clippy", "test", "fix"] {
            for prove_arg in [
                ("prove_lane", json!("fuzz")),
                ("seed", json!("0x1")),
                ("require", json!(true)),
                ("crash_id", json!("abc")),
                ("target", json!("t")),
            ] {
                let mut bad = BTreeMap::new();
                bad.insert("op".to_string(), json!(other_op));
                bad.insert(prove_arg.0.to_string(), prove_arg.1);
                assert!(
                    validate_tool_arguments(ToolName::XquaBuild, &bad).is_err(),
                    "{other_op} must reject {}",
                    prove_arg.0
                );
            }
        }

        let mut disc = BTreeMap::new();
        disc.insert("tool".to_string(), json!("xqua_build"));
        disc.insert("op".to_string(), json!("prove"));
        let prove_doc = handle_discover(&disc, DetailLevel::Full).unwrap();
        assert_eq!(prove_doc["operation"]["op"], json!("prove"));
        assert!(
            prove_doc["operation"]["optional_args"]
                .as_array()
                .unwrap()
                .contains(&json!("prove_lane"))
        );

        disc.insert("op".to_string(), json!("prove_promote"));
        let promote_doc = handle_discover(&disc, DetailLevel::Full).unwrap();
        assert_eq!(promote_doc["operation"]["op"], json!("prove_promote"));
        assert!(
            promote_doc["operation"]["required_args"]
                .as_array()
                .unwrap()
                .contains(&json!("crash_id"))
        );
    }
}
