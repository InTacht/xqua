//! Data models, constants, and shared execution helpers for `xqua-prove`.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use xqua_build::{
    Budget, CancelToken, CaptureClock, CapturedReadPatch, EphemeralStdio, NormalizeConfig,
    Scheduler, Sink, Stream, TracedEphemeralOutcome, TracedEphemeralRequest,
    materialize_read_patch,
};
use xqua_eco_rust::XquaLock;
use xqua_home::{Home, ProveConfig};
use xqua_os::{
    Error, Host, ReadPatchMode, Result, SandboxMode, SandboxPolicy, TraceRequest, dev_null,
    system_optional_ro, touch_mtime,
};
use xqua_workspace::{
    ProveFormalSpec, ProveModelSearch, ProveSpec, RustFormalBackend, ScopePolicy,
};

/// Maximum CAS corpus entries retained per fuzz target.
pub const MAX_CORPUS_ENTRIES_PER_TARGET: usize = 4_096;
/// Maximum crash artifacts retained per fuzz target.
pub const MAX_CRASH_ARTIFACTS_PER_TARGET: usize = 256;
/// Maximum formal certificate entries retained per workspace.
pub const MAX_FORMAL_CERT_ENTRIES_PER_WORKSPACE: usize = 256;
/// Maximum deterministic shrinker steps per crash input.
pub const MAX_SHRINK_STEPS: usize = 256;
/// Maximum UTF-8 / hex preview byte length on [`CrashArtifact`].
pub const MAX_CRASH_PREVIEW_BYTES: usize = 512;
/// Maximum Lean goal/error excerpts retained in [`FormalReport`].
pub const MAX_GOAL_EXCERPTS: usize = 4;
/// Maximum UTF-8 byte length of a single [`LeanGoalExcerpt`].
pub const MAX_GOAL_EXCERPT_BYTES: usize = 2_048;
/// Maximum total CAS witness keys retained in `EvidenceBody.body.prove_roots`.
pub const MAX_EVIDENCE_PROVE_KEYS: usize = 2_048;
/// Maximum inline crash payload bytes in a promoted regression test before spilling to a fixture file.
pub const MAX_INLINE_PROMOTE_BYTES: usize = 4_096;
/// Maximum allowed `--runs` for `xqua prove fuzz`.
pub const MAX_PROVE_FUZZ_RUNS: u64 = 10_000_000;
/// Minimum allowed `--timeout-ms` for `xqua prove fuzz`.
pub const MIN_PROVE_TIMEOUT_MS: u64 = 100;
/// Maximum allowed `--timeout-ms` for `xqua prove fuzz`.
pub const MAX_PROVE_TIMEOUT_MS: u64 = 3_600_000;
/// Maximum allowed `--seeds` for `xqua prove sim`.
pub const MAX_PROVE_SIM_SEEDS: usize = 100_000;
/// Maximum allowed `--ticks` for `xqua prove sim`.
pub const MAX_PROVE_SIM_TICKS: u64 = 1_000_000;
/// Maximum allowed `--nodes` for `xqua prove sim`.
pub const MAX_PROVE_SIM_NODES: usize = 64;
/// Maximum explored states allowed for `xqua prove model`.
pub const MAX_MODEL_STATES: usize = 1_000_000;
/// Maximum search depth allowed for `xqua prove model`.
pub const MAX_MODEL_DEPTH: usize = 4_096;
/// Maximum model certificate entries retained per workspace.
pub const MAX_MODEL_CERT_ENTRIES_PER_WORKSPACE: usize = 256;
/// Maximum frontier states sent per harness invocation.
pub const MAX_MODEL_BATCH_STATES: usize = 512;
/// Maximum regression tapes retained per fuzz target.
pub const MAX_REGRESSION_TAPES_PER_TARGET: usize = 64;

/// Verification lanes supported by `xqua prove`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProveLane {
    Fuzz,
    Sim,
    Formal,
    Model,
}

impl ProveLane {
    /// Canonical lowercase spelling (`"fuzz"`, `"sim"`, `"formal"`, or `"model"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fuzz => "fuzz",
            Self::Sim => "sim",
            Self::Formal => "formal",
            Self::Model => "model",
        }
    }

    /// Parse `"fuzz"`, `"sim"`, `"formal"`, `"lean"`, or `"model"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "fuzz" => Some(Self::Fuzz),
            "sim" => Some(Self::Sim),
            "formal" | "lean" => Some(Self::Formal),
            "model" => Some(Self::Model),
            _ => None,
        }
    }
}

/// Action for `xqua prove corpus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusSubcommand {
    Ls,
    Clean,
}

/// Parsed `xqua prove` subcommand and lane-specific options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProveCommand {
    Run {
        lanes: Vec<ProveLane>,
        target: Option<String>,
        seed: Option<String>,
    },
    Fuzz {
        target: Option<String>,
        runs: Option<u64>,
        seed: Option<String>,
        timeout_ms: Option<u64>,
    },
    Sim {
        target: Option<String>,
        suite: Option<String>,
        builtin: bool,
        seed: Option<String>,
        seeds: Option<usize>,
        ticks: Option<u64>,
        nodes: Option<usize>,
        check_determinism: Option<bool>,
    },
    Formal {
        lake_dir: Option<String>,
        backend: Option<RustFormalBackend>,
        allow_unpinned: bool,
        allow_missing: bool,
        materialize_olean: bool,
    },
    Model {
        target: Option<String>,
        max_states: Option<usize>,
        max_depth: Option<usize>,
        search: Option<ProveModelSearch>,
        check_deadlock: Option<bool>,
    },
    Promote {
        crash_id: String,
        target: Option<String>,
        out: Option<String>,
        force: bool,
    },
    Corpus {
        action: CorpusSubcommand,
        target: Option<String>,
    },
}

/// Parsed CLI/gate request for `xqua prove`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProveRequest {
    pub command: ProveCommand,
    pub session: Option<String>,
    pub affected: bool,
    pub base: Option<String>,
    pub require: bool,
    pub sandbox: Option<SandboxMode>,
    pub read_patch: Option<ReadPatchMode>,
    pub no_cache: bool,
    pub json: bool,
    pub in_gate: bool,
}

/// Workspace and home policy bundle passed into [`crate::run_prove`].
#[derive(Clone, Debug)]
pub struct ProveEnv {
    pub ws_root: PathBuf,
    pub ws_key: String,
    pub prove_spec: ProveSpec,
    pub prove_config: ProveConfig,
    pub scope: ScopePolicy,
    pub budget: Budget,
    pub supervisor: Option<PathBuf>,
    pub sandbox: SandboxMode,
    pub read_patch: ReadPatchMode,
    pub host_triple: String,
    pub xqua_lock: Option<XquaLock>,
    pub rust_toolchain: Option<String>,
    pub affected_assumption: Option<String>,
    pub extra_env: BTreeMap<String, String>,
    /// A target directory of which a proof may read only its own binary.
    pub withheld_target_dir: Option<PathBuf>,
}

/// Options passed to `formal::run_lean_formal`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FormalRunOptions {
    pub lake_dir_override: Option<String>,
    pub require: bool,
    pub explicit_formal_cmd: bool,
    pub allow_unpinned: bool,
    pub allow_missing: bool,
    pub no_cache: bool,
    pub materialize_olean: bool,
}

/// Request DTO forwarded from `xqua-prove` to `xqua-cli`'s built-in `xqua-sim` callback.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinSimQuery {
    pub suite: Option<String>,
    pub seed: Option<String>,
    pub seeds: Option<usize>,
    pub ticks: Option<u64>,
    pub nodes: Option<usize>,
    pub check_determinism: Option<bool>,
}

/// Outcome DTO returned by `xqua-cli`'s built-in `xqua-sim` callback.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinSimOutcome {
    pub exit: i32,
    pub check_determinism: bool,
    pub backend: String,
    pub seeds: usize,
    pub ticks: u64,
    pub nodes: usize,
    pub root_seed_hex: String,
    pub suites_passed: Vec<String>,
    pub suites_failed: Vec<String>,
    pub rng_trace_digests: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_banner: Option<String>,
}

/// CAS witness roots embedded in `EvidenceBody.body.prove_roots` for GC reachability.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProveRoots {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blobs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trees: Vec<String>,
    #[serde(skip)]
    pub witness_cap_exceeded: bool,
}

/// Top-level counters for a `ProveReport`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProveSummary {
    pub passed: bool,
    pub lanes_executed: Vec<ProveLane>,
    pub fuzz_targets: usize,
    pub fuzz_crashes: usize,
    pub sim_targets: usize,
    pub sim_failures: usize,
    pub formal_theorems_verified: usize,
    pub formal_replayed: bool,
    #[serde(default)]
    pub model_targets: usize,
    #[serde(default)]
    pub model_counterexamples: usize,
    pub unverified_count: usize,
    pub duration_ms: u64,
}

/// Plain DTO convertible by `xqua-cli` into `xqua_record::VerificationSummary`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProveProofSummary {
    pub executed: Vec<String>,
    pub replayed_verified: Vec<String>,
    pub assumptions: Vec<String>,
    pub unverified: Vec<String>,
    pub witnesses: BTreeMap<String, String>,
    pub proven: Vec<String>,
    pub assumed: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain: Option<String>,
}

/// Complete report returned by [`crate::run_prove`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProveReport {
    pub schema: String,
    pub ws_key: String,
    pub summary: ProveSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fuzz: Vec<FuzzTargetReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sim: Vec<SimTargetReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal: Option<FormalReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model: Vec<ModelTargetReport>,
    pub roots: ProveRoots,
    pub proof: ProveProofSummary,
    #[serde(default)]
    pub skipped_all: bool,
    #[serde(default)]
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_message: Option<String>,
}

/// One minimized crash artifact stored in CAS and indexed per target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashArtifact {
    pub crash_id: String,
    pub target: String,
    pub raw_blob: String,
    pub minimized_blob: String,
    pub raw_size: u64,
    pub minimized_size: u64,
    pub minimized_preview_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimized_preview_utf8: Option<String>,
    pub failure_sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panic_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panic_location: Option<String>,
    pub repro_cmd: String,
    pub seed_hex: String,
    pub added_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_path: Option<String>,
}

/// One active corpus seed entry stored in CAS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusEntry {
    pub blob_key: String,
    pub size_bytes: u64,
    pub cov_digest: String,
    #[serde(default)]
    pub declared_seed: bool,
    pub added_at_ms: u64,
}

/// One regression tape entry retained in the 64-entry per-target ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegressionTape {
    pub tape_id: String,
    pub blob_key: String,
    pub size_bytes: u64,
    pub original_failure_sig: String,
    pub added_at_ms: u64,
    pub last_verified_ms: u64,
}

/// Persistent per-target fuzz corpus and crash index under `<home>/prove/corpus/<ws_key>/<target>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProveCorpusIndex {
    pub schema: String,
    pub v: u32,
    pub ws_key: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_hash: Option<String>,
    #[serde(default)]
    pub entries: Vec<CorpusEntry>,
    #[serde(default)]
    pub crashes: Vec<CrashArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regression_tapes: Vec<RegressionTape>,
    pub updated_at_ms: u64,
}

impl ProveCorpusIndex {
    /// Construct an empty index for `(ws_key, target)`.
    pub fn empty(ws_key: impl Into<String>, target: impl Into<String>, now_ms: u64) -> Self {
        Self {
            schema: "xqua.prove_corpus.v1".to_string(),
            v: 1,
            ws_key: ws_key.into(),
            target: target.into(),
            tree_hash: None,
            entries: Vec::new(),
            crashes: Vec::new(),
            regression_tapes: Vec::new(),
            updated_at_ms: now_ms,
        }
    }
}

/// Execution report for one `[[prove.fuzz]]` target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzTargetReport {
    pub target: String,
    pub package: String,
    pub engine: String,
    pub runs_executed: u64,
    pub corpus_size: usize,
    pub new_corpus_entries: usize,
    pub unique_cov_digests: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crashes: Vec<CrashArtifact>,
    pub passed: bool,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corpus_tree: Option<String>,
    pub sandbox: String,
    pub net_enforced: bool,
    pub read_patch_status: String,
    pub read_patch_backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_patch_blob: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub impurities: Vec<String>,
    #[serde(default)]
    pub regression_tapes_replayed: usize,
    #[serde(default)]
    pub regression_tapes_retained: usize,
    #[serde(default)]
    pub graduated_regression_tapes: usize,
    #[serde(default)]
    pub tape_recovered_crashes: usize,
}

/// One failed or nondeterministic seed observed during a DST campaign.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimSeedFailure {
    pub target: String,
    pub seed_hex: String,
    pub reason: String,
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rng_trace_digest: Option<String>,
    pub repro_cmd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_blob: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_blob: Option<String>,
}

/// Execution report for one `[[prove.sim]]` target (workspace or built-in).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimTargetReport {
    pub target: String,
    pub kind: String,
    pub passed: bool,
    pub check_determinism: bool,
    pub root_seed_hex: String,
    pub seeds_total: usize,
    pub seeds_passed: usize,
    pub ticks: u64,
    pub nodes: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rng_trace_digests: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_seeds: Vec<SimSeedFailure>,
    #[serde(default)]
    pub nondeterminism_detected: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suites_passed: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_banner: Option<String>,
    pub sandbox: String,
    pub net_enforced: bool,
    pub read_patch_status: String,
    pub read_patch_backend: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_patch_blobs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub impurities: Vec<String>,
    pub duration_ms: u64,
}

/// Cached Lean 4 formal verification certificate stored in a CAS pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormalCertificateRecord {
    pub schema: String,
    pub v: u32,
    pub kind: String,
    pub key: String,
    pub toolchain: String,
    pub lean_hash: String,
    pub lake_hash: String,
    pub lake_dir: String,
    pub targets: Vec<String>,
    pub theorems_verified: Vec<String>,
    pub axioms_used: Vec<String>,
    pub sorry_count: u32,
    pub untracked_axioms: Vec<String>,
    pub olean_tree: String,
    pub audit_blob: String,
    pub log_blob: String,
    pub sandbox: String,
    pub net_enforced: bool,
    pub read_patch_status: String,
    pub read_patch_backend: String,
    pub read_patch_blob: String,
    pub created_at_ms: u64,
}

/// One tracked entry in `<home>/prove/formal/<ws_key>.json` for CAS GC pinning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalIndexEntry {
    pub key: String,
    pub olean_tree: String,
    pub audit_blob: String,
    #[serde(default)]
    pub audit_size: u64,
    pub log_blob: String,
    #[serde(default)]
    pub log_size: u64,
    #[serde(default)]
    pub read_patch_blob: String,
    #[serde(default)]
    pub read_patch_size: u64,
    pub created_at_ms: u64,
}

/// Per-workspace formal certificate index under `<home>/prove/formal/<ws_key>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalIndex {
    pub schema: String,
    pub v: u32,
    pub ws_key: String,
    #[serde(default)]
    pub entries: Vec<FormalIndexEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_hash: Option<String>,
    pub updated_at_ms: u64,
}

impl FormalIndex {
    /// Construct an empty formal index for `ws_key`.
    pub fn empty(ws_key: impl Into<String>, now_ms: u64) -> Self {
        Self {
            schema: "xqua.prove_formal_index.v1".to_string(),
            v: 1,
            ws_key: ws_key.into(),
            entries: Vec::new(),
            tree_hash: None,
            updated_at_ms: now_ms,
        }
    }
}

/// Bounded Lean goal or error excerpt surfaced in [`FormalReport`] and MCP compact results.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeanGoalExcerpt {
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration: Option<String>,
    pub excerpt: String,
}

/// Execution report for an optional Rust formal verifier (`kani`, `anneal`, or `smt`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustFormalReport {
    pub backend: String,
    pub available: bool,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obligations_verified: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obligations_assumed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obligations_unverified: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_blob: Option<String>,
    pub sandbox: String,
    pub net_enforced: bool,
    pub read_patch_status: String,
    pub read_patch_backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_patch_blob: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub impurities: Vec<String>,
    pub duration_ms: u64,
}

/// Combined Lean 4 and optional Rust formal verification report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalReport {
    pub lean_configured: bool,
    pub lean_available: bool,
    pub lean_passed: bool,
    pub replayed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lake_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    pub theorems_verified_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub theorems_verified: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub axioms_used: Vec<String>,
    pub sorry_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untracked_axioms: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_record: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub olean_tree: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_blob: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_blob: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_patch_blob: Option<String>,
    pub read_patch_status: String,
    pub read_patch_backend: String,
    pub sandbox: String,
    pub net_enforced: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub goal_excerpts: Vec<LeanGoalExcerpt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumptions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_formal: Option<RustFormalReport>,
    pub duration_ms: u64,
}

/// Outcome status for one `[[prove.model]]` target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelOutcomeStatus {
    Exhaustive,
    Bounded,
    Counterexample,
}

impl ModelOutcomeStatus {
    /// Canonical lowercase status string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exhaustive => "exhaustive",
            Self::Bounded => "bounded",
            Self::Counterexample => "counterexample",
        }
    }
}

/// One step in a [`ModelCounterexample`] trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelTraceStep {
    pub depth: usize,
    pub action: String,
    pub state_hash: String,
    pub state: serde_json::Value,
}

/// Counterexample trace produced when a model target violates an invariant or deadlocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCounterexample {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invariant: Option<String>,
    pub depth: usize,
    #[serde(default)]
    pub trace: Vec<ModelTraceStep>,
}

/// Execution report for one `[[prove.model]]` target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelTargetReport {
    pub target: String,
    pub kind: String,
    pub search: String,
    pub status: ModelOutcomeStatus,
    pub passed: bool,
    pub replayed: bool,
    pub states_explored: usize,
    pub transitions_taken: usize,
    pub max_depth_reached: usize,
    pub max_states_bound: usize,
    pub max_depth_bound: usize,
    pub check_deadlock: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterexample: Option<ModelCounterexample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_record: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_blob: Option<String>,
    pub sandbox: String,
    pub net_enforced: bool,
    pub read_patch_status: String,
    pub read_patch_backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_patch_blob: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub impurities: Vec<String>,
    pub duration_ms: u64,
}

/// Cached bounded model checking certificate stored in a CAS record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCertificateRecord {
    pub schema: String,
    pub v: u32,
    pub kind: String,
    pub key: String,
    pub target: String,
    pub target_kind: String,
    pub search: String,
    pub status: ModelOutcomeStatus,
    pub passed: bool,
    pub states_explored: usize,
    pub transitions_taken: usize,
    pub max_depth_reached: usize,
    pub max_states_bound: usize,
    pub max_depth_bound: usize,
    pub check_deadlock: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterexample: Option<ModelCounterexample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_blob: Option<String>,
    pub sandbox: String,
    pub net_enforced: bool,
    pub read_patch_status: String,
    pub read_patch_backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_patch_blob: Option<String>,
    pub created_at_ms: u64,
}

/// One tracked entry in `<home>/prove/model/<ws_key>.json` for CAS GC pinning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelIndexEntry {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_blob: Option<String>,
    #[serde(default)]
    pub trace_size: u64,
    #[serde(default)]
    pub read_patch_blob: String,
    #[serde(default)]
    pub read_patch_size: u64,
    pub created_at_ms: u64,
}

/// Per-workspace model certificate index under `<home>/prove/model/<ws_key>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelIndex {
    pub schema: String,
    pub v: u32,
    pub ws_key: String,
    #[serde(default)]
    pub entries: Vec<ModelIndexEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_hash: Option<String>,
    pub updated_at_ms: u64,
}

impl ModelIndex {
    /// Construct an empty model index for `ws_key`.
    pub fn empty(ws_key: impl Into<String>, now_ms: u64) -> Self {
        Self {
            schema: "xqua.prove_model_index.v1".to_string(),
            v: 1,
            ws_key: ws_key.into(),
            entries: Vec::new(),
            tree_hash: None,
            updated_at_ms: now_ms,
        }
    }
}

/// Result of `xqua prove promote`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromoteReport {
    pub crash_id: String,
    pub target: String,
    pub raw_blob: String,
    pub minimized_blob: String,
    pub test_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_path: Option<String>,
    pub high_risk_promoted: bool,
    pub overwritten: bool,
}

/// Result of `xqua prove corpus <ls|clean>`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusReport {
    pub action: String,
    pub ws_key: String,
    pub targets: Vec<ProveCorpusIndex>,
    pub cleaned_targets: Vec<String>,
}

/// Canonical `compiled_targets` map key for a `[[prove.fuzz]]` target.
pub fn fuzz_target_key(name: &str) -> String {
    format!("fuzz:{name}")
}

/// Canonical `compiled_targets` map key for a `[[prove.sim]]` target.
pub fn sim_target_key(name: &str) -> String {
    format!("sim:{name}")
}

/// Canonical `compiled_targets` map key for a `[[prove.model]]` target.
pub fn model_target_key(name: &str) -> String {
    format!("model:{name}")
}

/// True when `[prove.formal]` declares any Lean 4 target, directory, or toolchain.
pub fn lean_is_configured(spec: &ProveFormalSpec) -> bool {
    !spec.lean_targets.is_empty() || spec.lake_dir.is_some() || spec.lean_toolchain.is_some()
}

/// True when `[prove.formal]` declares any Lean 4 or Rust formal verification work.
pub fn formal_is_configured(spec: &ProveFormalSpec) -> bool {
    lean_is_configured(spec) || spec.rust_backend != RustFormalBackend::None
}

/// Parse a 64-bit seed from decimal (`"42"`) or `0x`-prefixed hex (`"0xdeadbeef"`).
pub fn parse_seed_u64(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    let parsed = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex.is_empty() {
            return Err(Error::usage("prove.bad_seed", "seed hex value is empty"));
        }
        u64::from_str_radix(hex, 16)
    } else {
        trimmed.parse::<u64>()
    };
    parsed.map_err(|_| {
        Error::usage(
            "prove.bad_seed",
            format!("invalid 64-bit seed {raw:?}; expected decimal or 0x hex"),
        )
    })
}

/// Format a 64-bit seed as canonical lowercase `0x{:016x}`.
pub fn format_seed_hex(seed: u64) -> String {
    format!("0x{seed:016x}")
}

/// Deterministic SplitMix64 PRNG shared by `fuzz` and `dst`.
#[derive(Clone, Debug)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Seed a new generator.
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Advance and return the next 64-bit word.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Return a deterministic index in `0..upper` (`upper > 0`).
    pub fn next_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() % (upper as u64)) as usize
    }

    /// Fill `buf` with deterministic pseudo-random bytes.
    pub fn fill_bytes(&mut self, buf: &mut [u8]) {
        let mut offset = 0usize;
        while offset < buf.len() {
            let word = self.next_u64().to_le_bytes();
            let take = (buf.len() - offset).min(8);
            buf[offset..offset + take].copy_from_slice(&word[..take]);
            offset += take;
        }
    }
}

/// No-op sink for `Scheduler::run_ephemeral_traced` (output is collected in `EphemeralOutcome`).
pub struct NullSink;

impl Sink for NullSink {
    fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
}

/// What a proof run reads: the workspace and the directory of `binary`, or only
/// `binary` itself in a target directory that stays closed to it.
pub(crate) fn binary_ro_paths(env: &ProveEnv, binary: &Path) -> Vec<PathBuf> {
    let mut ro = vec![env.ws_root.clone()];
    for path in [
        Some(binary.to_path_buf()),
        std::fs::canonicalize(binary).ok(),
    ]
    .into_iter()
    .flatten()
    {
        let closed = env
            .withheld_target_dir
            .as_ref()
            .is_some_and(|dir| path.starts_with(dir));
        if closed {
            ro.push(path);
        } else if let Some(parent) = path.parent() {
            ro.push(parent.to_path_buf());
        }
    }
    ro
}

/// Build a network-free [`SandboxPolicy`] for `xqua prove` child executions.
pub fn build_prove_sandbox_policy(
    mode: SandboxMode,
    ro_paths: &[PathBuf],
    rw_paths: &[PathBuf],
) -> Option<SandboxPolicy> {
    if mode == SandboxMode::Off {
        return None;
    }
    let optional_ro = system_optional_ro(false);
    let mut clean_ro = Vec::new();
    for path in ro_paths {
        if path.exists()
            && !optional_ro.iter().any(|opt| opt == path)
            && !clean_ro.iter().any(|existing| existing == path)
        {
            clean_ro.push(path.clone());
        }
    }
    let mut clean_rw = Vec::new();
    for path in rw_paths {
        if !clean_rw.iter().any(|existing| existing == path) {
            clean_rw.push(path.clone());
        }
    }
    Some(SandboxPolicy {
        mode,
        ro_paths: clean_ro,
        rw_paths: clean_rw,
        optional_ro_paths: optional_ro,
        deny_ro_paths: Vec::new(),
        ro_override_paths: Vec::new(),
        rw_files: vec![dev_null()],
        network: false,
        own_loopback: false,
        own_pty: false,
        held_dirs: Vec::new(),
    })
}

/// Capture a pre-spawn sentinel timestamp for `ReadPatch` racy-modification checks.
pub fn capture_prove_clock(scratch_dir: &Path, clock: &dyn xqua_os::Clock) -> CaptureClock {
    let t0_path = scratch_dir.parent().unwrap_or(scratch_dir).join(".xqua-t0");
    let wall_ns = i128::from(clock.wall_ms()) * 1_000_000;
    if touch_mtime(&t0_path).is_ok()
        && let Ok(Some(st)) = xqua_os::file_stat(&t0_path)
    {
        return CaptureClock {
            dev: st.dev,
            mtime_ns: st.mtime_ns,
            t0_wall_ns: wall_ns,
        };
    }
    CaptureClock {
        dev: 0,
        mtime_ns: 0,
        t0_wall_ns: wall_ns,
    }
}

/// Execute a child command under `Scheduler::run_ephemeral_traced` with a wall-clock timeout watchdog.
#[allow(clippy::too_many_arguments)]
pub fn run_traced_with_timeout(
    home: &Home,
    host: &Host<'_>,
    env: &ProveEnv,
    program: &Path,
    argv: &[String],
    workdir: &Path,
    child_env: &BTreeMap<String, String>,
    scratch_dir: &Path,
    ro_paths: &[PathBuf],
    rw_paths: &[PathBuf],
    timeout_ms: u64,
    sense_impurities: bool,
) -> Result<(TracedEphemeralOutcome, CaptureClock)> {
    host.fs
        .create_dir_all(scratch_dir)
        .map_err(|e| Error::from_io("prove.scratch", e))?;
    let mut scheduler = Scheduler::new(home, host, env.budget);
    if let Some(supervisor) = &env.supervisor {
        scheduler = scheduler.with_supervisor(supervisor.clone());
    }
    let sandbox = build_prove_sandbox_policy(env.sandbox, ro_paths, rw_paths);
    let trace = (env.read_patch != ReadPatchMode::Off).then_some(TraceRequest {
        mode: env.read_patch,
        sense_impurities,
    });
    let t0 = capture_prove_clock(scratch_dir, host.clock);
    let cancel = CancelToken::new();
    let done = std::sync::atomic::AtomicBool::new(false);
    let timeout_ns = timeout_ms.saturating_mul(1_000_000);
    let start_ns = host.clock.mono_ns();

    let outcome = std::thread::scope(|scope| {
        let watchdog_cancel = &cancel;
        let watchdog_done = &done;
        let clock = host.clock;
        let _watchdog = scope.spawn(move || {
            while !watchdog_done.load(std::sync::atomic::Ordering::Acquire) {
                if clock.mono_ns().saturating_sub(start_ns) >= timeout_ns
                    || xqua_os::termination_requested()
                {
                    watchdog_cancel.cancel();
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        });
        let result = scheduler.run_ephemeral_traced(TracedEphemeralRequest {
            program: program.to_path_buf(),
            argv: argv.to_vec(),
            workdir: workdir.to_path_buf(),
            env: child_env.clone(),
            cancel: Some(cancel.clone()),
            sink: Box::new(NullSink),
            sandbox,
            stdio: EphemeralStdio::PipedNullStdin,
            trace,
        });
        done.store(true, std::sync::atomic::Ordering::Release);
        result
    })?;
    Ok((outcome, t0))
}

/// Materialize a `TracedEphemeralOutcome`'s `ReadPatch` capture against `ws_root`.
#[allow(clippy::too_many_arguments)]
pub fn materialize_prove_read_patch(
    home: &Home,
    root: &Path,
    scratch_dir: &Path,
    allowed_external_ro: &[PathBuf],
    allowed_rw_dirs: &[&Path],
    t0: CaptureClock,
    mode: ReadPatchMode,
    traced: &TracedEphemeralOutcome,
    sense_impurities: bool,
) -> Result<(CapturedReadPatch, Vec<String>)> {
    let empty_parent_stats = BTreeMap::new();
    let cfg = NormalizeConfig {
        root,
        scratch_dir,
        home_root: home.root(),
        exclude_under_root: &[],
        record_output_reads: false,
        allowed_external_ro,
        allowed_rw_dirs,
        exempt_home_root: false,
        sense_impurities,
        sysfs: xqua_build::SysfsReads::Dropped,
        pre_output_parent_stats: &empty_parent_stats,
        t0,
        staged_snapshots: None,
        looks: None,
        crate_reads: None,
    };
    let captured = materialize_read_patch(traced.trace.clone(), mode, &cfg)?;
    let mut impurities = Vec::new();
    if let Some(patch) = &captured.patch {
        if patch.outside_root {
            for sample in &patch.outside_root_samples {
                impurities.push(format!("outside_root:{sample}"));
            }
            if patch.outside_root_samples.is_empty() {
                impurities.push("outside_root".to_string());
            }
        }
        if patch.unexpected_writes {
            for sample in &patch.unexpected_write_samples {
                impurities.push(format!("unexpected_write:{sample}"));
            }
            if patch.unexpected_write_samples.is_empty() {
                impurities.push("unexpected_write".to_string());
            }
        }
        if patch.network_attempts {
            for sample in &patch.network_attempt_samples {
                impurities.push(format!("network_attempt:{sample}"));
            }
            if patch.network_attempt_samples.is_empty() {
                impurities.push("network_attempt".to_string());
            }
        }
        if patch.nondet_probes {
            for sample in &patch.nondet_probe_samples {
                impurities.push(format!("nondet_probe:{sample}"));
            }
            if patch.nondet_probe_samples.is_empty() {
                impurities.push("nondet_probe".to_string());
            }
        }
    }
    Ok((captured, impurities))
}
