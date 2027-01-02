#![forbid(unsafe_code)]
//! Actions, framed action keys, result records, and the scheduler.
//!
//! An action is a tool identity, an argv, declared inputs, environment, host
//! and target, and declared outputs. Its key folds the platform part (host,
//! target, tool identity, PATH) and the task part (arm, cwd, env, inputs,
//! outputs) with the shared framed hash. Tool identity is resolved through
//! rustup proxies so a toolchain switch changes the key.
//!
//! The scheduler is correct with no daemon: an exclusive action lock is
//! inherited by the child process group, so at most one execution runs per key
//! while any member of that group lives; a finished or cancelled result is
//! published at most once per key. A fixed job budget is enforced with
//! exclusive slot files, so the limit holds across processes.
//!
//! `ceiling: Landlock worktree stays read-write for xqua run, revisit: overlayfs inputs`;
//! `ceiling: fixed per-job reservation, revisit: when jobs need unequal shares`.

mod action;
mod diag;
mod looks;
mod policy;
mod readpatch;
mod remote;
mod result;
mod scheduler;
mod tree;
pub mod writepatch;

pub use action::{
    ActionKey, ActionSpec, Budget, Mount, ProcessOutcome, RUSTUP_PROXIED_TOOLS, RelPath, ToolId,
    build_key, resolve_tool, resolve_tool_in_env, tool_at,
};
pub use diag::{
    DiagnosticLevel, DiagnosticSpan, DiagnosticSummary, DiagnosticsReport, JsLintTool,
    JsTestRunner, MAX_DIAGNOSTIC_ITEMS, MAX_DIFF_SIDE_BYTES, MAX_PER_FILE_CODE_CASCADE,
    MAX_PRIMARY_MESSAGE_BYTES, MAX_SUGGESTION_BYTES, ParsedLintOutput, PyLintTool, PyTestRunner,
    PyTypecheckTool, RawEditRange, RawFixCandidate, RawFixEdit, TestFailureDiff,
    compress_diagnostics, compress_diagnostics_ranked, parse_go_compiler_and_vet_output,
    parse_go_test_json, parse_golangci_lint_json, parse_js_lint_json,
    parse_js_lint_json_with_fixes, parse_js_test_failures, parse_libtest_failure_diffs,
    parse_mypy_or_ty_text, parse_pyright_json, parse_pytest_failures, parse_ruff_json,
    parse_ruff_json_with_fixes, parse_staticcheck_json, parse_tsc_diagnostics,
    parse_tsc_diagnostics_with_shadow, span_from_failure_location, strip_ansi_escapes,
    truncate_utf8_bytes,
};
pub use looks::{CrateLook, CrateLooks, FsClock, Looks};
pub use policy::{inflight_ok, inflight_read_patch_ok, label_ok, replay_ok};
pub use readpatch::{
    CROSS_DEV_MARGIN_NS, CaptureClock, CapturedReadPatch, CrateReads, DirDigestResult, MARGIN_NS,
    MAX_CONFINED_INPUT_ENTRIES, MAX_DIR_ENTRIES_HASH, MAX_IMPURITY_SAMPLES,
    MAX_OUTSIDE_ROOT_SAMPLES, MAX_READPATCH_ENTRIES, MAX_SYMLINK_DEPTH, NormalizeConfig,
    READ_PATCH_GIT_CONFIG_VERSION, READ_PATCH_PARENTS_VERSION, READ_PATCH_TRACKED_VERSION,
    READ_PATCH_VERSION, READPATCH_DIR_DOMAIN, ReadPatch, ReadPatchEntry, ReadPatchVerification,
    RegistryUnitReads, ReplayPolicy, StagedSnapshot, SysfsReads, UnitSandbox, WarmFileHasher,
    capture_confined_manifest, capture_confined_manifest_with, hash_dir_listing,
    hash_regular_file_blob, is_immutable_system_tree, materialize_read_patch,
    materialize_read_patch_tracked, materialize_read_patch_with_parents,
    read_patch_status_allows_replay, record_replay_policy, user_git_config_paths,
    verify_read_patch, verify_read_patch_sandboxed, worktree_git_dirs,
};
pub use remote::*;
pub use result::{ResultRecord, load_result, store_result};
pub use scheduler::{
    CancelToken, EphemeralOutcome, EphemeralRequest, EphemeralStdio, IN_ACTION_ENV, Outcome,
    RUN_CANCELLED, RunRequest, Scheduler, Sink, SlotWait, Stream, TracedEphemeralOutcome,
    TracedEphemeralRequest, default_env, last_read_patch_racy, parse_env, parse_input, renew_dir,
};
pub use tree::{TreeInput, outputs_tree, tree_from_inputs, tree_from_paths};
/// The crate's stable failure codes are constructed with [`xqua_os::Error`].
pub use xqua_os::{Error, Result};
