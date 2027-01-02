//! The native build engine: `xqua build`, `xqua check`, `xqua test`, `xqua lint`,
//! `xqua clippy`, and `xqua rustc` without cargo.
//!
//! xqua plans units from the manifests plus the existing `Cargo.lock`, runs
//! `rustc`, `clippy-driver`, build scripts, and tests itself through the
//! `xqua-build` scheduler, and decides freshness by content keys.

#![forbid(unsafe_code)]

mod argv;
mod capacity;
pub mod cc_shim;
mod clock;
mod depinfo;
mod diag;
mod exec;
mod features;
pub mod fix;
mod flags;
mod gc;
mod generations;
pub mod go;
mod graph;
mod incremental;
pub mod js;
mod kept;
mod keys;
mod lints;
mod lockfile_readers;
pub mod metadata;
mod plan;
mod profile;
mod progress;
mod publish_queue;
pub mod python;
mod quarantine;
mod receipt;
pub mod remote;
mod rustc_args;
mod script;
mod shared;
pub mod splice;
mod statcache;
mod test_access;
mod test_cache;
mod test_kept;
mod test_posture;
mod test_run;
#[cfg(test)]
mod testkit;
mod uplift;

/// The file in `build/{js,py,go}/dirs/<buildkey>/` that lets the CLI replay a
/// pass. Up to 0.10.3 it was `cli-replay.json`, and those passes may rest on files
/// that an earlier run left in the temp directory. They carry no version, so the
/// new name keeps them out; older versions still find their own file.
pub const REPLAY_STAMP_FILE: &str = "cli-replay-v2.json";

pub use argv::{
    AffectedCheckTarget, AffectedFilter, AffectedTarget, AffectedTargetKind, CeilingMode,
    CheckTargetKind, EngineArgs, GateTestCacheMode, NativeCeiling, ParsedTestFilter,
    parse_engine_argv, parse_engine_argv_for_purpose, parse_libtest_filter,
    reject_gate_test_overrides,
};
pub use diag::{FixCandidate, FixSkipReason, SpanEdit};
pub use exec::{
    EngineRun, MAX_WHY_DETAILS, PreparedEngine, RerunReason, UnitReport, WhyRerunEntry, prepare,
};
pub use fix::{
    FixOptions, FixPassOutcome, FixReport, FixScope, MAX_FIX_ITERATIONS, MAX_SNAPSHOT_BYTES,
    WorkspaceFixTransaction, resolve_char_coord_to_byte_offset, resolve_raw_fix_candidates,
    run_fix, run_fix_with_transaction,
};
pub use flags::{DropReason, DroppedRoot};
pub use gc::{CleanAreaReport, CleanOptions, CleanReport, CleanScope, clean, preflight_gc};
pub use go::{
    GoMode, GoOwnerRecord, GoPrepared, GoReadPatch, GoReplayStamp, GoRun, GoRunOptions,
    GoUnitReport, MAX_GOFMT_CANDIDATE_FILE_BYTES, build_go, check_go, fetch_go, fix_pass_go,
    fmt_go, go_source_digest, go_stamp_replayable, lint_go, prepare_go, run_go, run_go_main,
    test_go,
};
pub use graph::UnitGraph;
pub use incremental::OffWhy;
pub use js::{
    JsMode, JsOwnerRecord, JsPrepared, JsReadPatch, JsRun, JsRunOptions, JsUnitReport, fix_pass_js,
    js_nm_key, prepare_js, run_js,
};
pub use lockfile_readers::{record_workspace_lockfile_readers, workspace_lockfile_readers};
pub use metadata::{MetadataMode, MetadataOptions, run_metadata};
pub use plan::{
    BenchBin, CapabilityRuntimeSummary, EnginePlan, RootBin, RuntimeCapabilityProfile,
    TestPolicyConfig, UpliftedArtifact, enginekey, enginekey_for_workspace, plan, plan_with_cwd,
};
pub use progress::{
    ProgressLevel, ProgressMode, ProgressReporter, SyncProgressReporter, resolve_progress_level,
};
pub use python::{
    PyMode, PyOwnerRecord, PyPrepared, PyReadPatch, PyReplayStamp, PyRun, PyRunOptions,
    PyUnitReport, build_py, check_py, fetch_py, fix_pass_py, fmt_py, lint_py, prepare_py,
    py_source_digest, py_stamp_replayable, run_py, run_py_script, test_py,
    verify_stored_read_patch,
};
pub use quarantine::{
    FlakeHistoryEvent, FlakeLedger, MAX_FAILING_NAMES, MAX_FLAKE_HISTORY_PER_SUITE,
    MAX_QUARANTINE_ENTRIES_PER_WORKSPACE, QUARANTINE_KEY_DOMAIN, QUARANTINE_SCHEMA,
    QuarantineClearReport, QuarantineEntryView, QuarantineListReport, SuiteFlakeEntry,
    SuiteQuarantineState, quarantine_clear, quarantine_list,
};
pub use remote::*;
pub use shared::{
    SharedPushItem, SharedReject, SharedStoreHold, hold_shared_store, list_entries_for_push,
};
pub use test_cache::{
    MAX_EVIDENCE_TEST_KEYS, TEST_RESULT_DOMAIN, TEST_RESULT_SCHEMA, TestResultRecord, TestSuiteKey,
};
pub use test_posture::{DEFAULT_TEST_NETWORK, PostureSource, TestPosture};
pub use test_run::{TestCacheRoots, TestProofCounts, TestSuiteReport, TestSummary};

/// Check, build, test, bench, clippy, or rustc.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Mode {
    /// `xqua check`: metadata only for target units.
    Check,
    /// `xqua build`: linked artifacts, bins uplifted.
    Build,
    /// `xqua test`: linked artifacts, bins uplifted, test binaries and doctests executed.
    Test,
    /// `xqua bench`: linked benchmark targets under `ProfileName::Bench`.
    Bench,
    /// `xqua clippy`: metadata only via `clippy-driver`.
    Clippy,
    /// `xqua rustc`: single-target build with optional crate-type override and extra rustc args.
    Rustc,
}

impl Mode {
    /// Check, build, test, bench, lint (`clippy`), or `rustc`.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Check => "check",
            Mode::Build => "build",
            Mode::Test => "test",
            Mode::Bench => "bench",
            Mode::Clippy => "clippy",
            Mode::Rustc => "rustc",
        }
    }
}
