//! Execution: the coordinator owns every unit state, worker
//! threads run one scheduler action each, and freshness is decided by the
//! two-level unit keys.

use std::{
    collections::{BTreeMap, BTreeSet},
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock, Mutex,
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use xqua_bridge::{CrateHold, HoldOutcome, Note, Purpose};
use xqua_build::{
    ActionSpec, CrateLooks, CrateReads, DiagnosticSummary, DiagnosticsReport, FsClock, Looks,
    Outcome, ProcessOutcome, RUN_CANCELLED, ReadPatch, ReadPatchEntry, ReadPatchVerification,
    RegistryUnitReads, RelPath, RemoteActionStore, ReplayPolicy, ResultRecord, RunRequest,
    Scheduler, Sink, SlotWait, Stream, ToolId, UnitSandbox, WarmFileHasher,
    read_patch_status_allows_replay, tool_at, verify_read_patch_sandboxed,
};
use xqua_cas::{BlobKey, Cas, Confirmed, RootConfirm};
use xqua_home::{Config, Home};
use xqua_os::{
    Error, HeldDir, Host, LockHandle, LockMode, ReadPatchBackend, ReadPatchMode, ReadPatchProbe,
    Result, SandboxMode, SandboxPolicy,
};

use crate::{
    Mode,
    argv::gate_sandbox_scope,
    capacity::{Capacity, Grant},
    clock::{self, Sentinel, Stat},
    depinfo,
    diag::{self, FixCandidate},
    flags::{self, DroppedRoot},
    graph::{CompileKind, Target, UnitGraph, UnitMode},
    incremental::{
        self, Barrier, FailureKind, IncrDir, IncrLane, Incremental, Marks, OffWhy, Origin,
    },
    keys::{
        self, ABSENT, BS_KEY, BsPre, ENV_UNKEYED, PreParts, RUSTC_KEY, RustcPre, SCRIPT_OUT,
        Tokens, UNSET,
    },
    plan::{BenchBin, EnginePlan, RootBin, UpliftedArtifact, canon_simplified},
    progress::{ProgressLevel, ProgressReporter, SyncProgressReporter, UnitDisplay, UnitOutcome},
    publish_queue::PublishQueue,
    receipt,
    remote::{
        RemoteRunStats, RemoteSharedEnvelope, RemoteSharedKind, RemoteSharedStore,
        verify_remote_shared_envelope,
    },
    rustc_args::{self, BuildMap, Invocation, Layout},
    script::{self, Directives},
    shared::{
        self, Claim, CompileEntry, Corrupt, Entry, FallbackWhy, FileRef, Kind, Lookup,
        PORTABLE_SCOPE, Placement, Producer, Published, RunEntry, Scope, SharedPushItem,
        SharedReject, Store, StoreHold,
    },
    statcache::{StatCache, at, linked_out_dir},
    test_run::{self, TestCacheRoots, TestSummary},
    uplift,
};

/// A unit's lifecycle state. One owner, the coordinator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Waiting,
    Ready,
    Running,
    MetaReady,
    /// A shared unit whose claim was busy: off the ready queue until its
    /// backoff elapses.
    Deferred,
    Done,
    Failed,
    Cancelled,
}

/// What can happen to a unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ev {
    ProducersReady,
    SlotMatches,
    Dispatched,
    RmetaArtifact,
    OtherArtifact,
    ExitOk,
    ExitFailed,
    PeerFailed,
    Cancel,
    /// Every destination byte of a store entry verified and the slot written.
    SharedHit,
    /// A shared unit's claim was busy; its token was returned.
    ClaimBusy,
    BackoffElapsed,
    /// Reverted from `Done` or `Ready` to `Waiting` when a downstream unit needs
    /// real `.rmeta` bytes after an outline early-cutoff skip.
    OutlinePromote,
}

/// The total transition table; any other pair is `engine.invalid_transition`.
pub(crate) fn transition(from: State, ev: Ev) -> Result<State> {
    use Ev::*;
    use State::*;
    let to = match (from, ev) {
        (Waiting, ProducersReady) => Ready,
        (Ready, SlotMatches) => Done,
        (Ready, Dispatched) => Running,
        (Running, RmetaArtifact) => MetaReady,
        (Running | MetaReady, OtherArtifact) => from,
        (MetaReady, RmetaArtifact) => MetaReady,
        (Running | MetaReady, ExitOk) => Done,
        (Running | MetaReady, ExitFailed) => Failed,
        (Running, SharedHit) => Done,
        (Running, ClaimBusy) => Deferred,
        (Deferred, BackoffElapsed) => Ready,
        (Done | Ready, OutlinePromote) => Waiting,
        (Waiting | Ready | Deferred, PeerFailed) => Cancelled,
        (Waiting | Ready | Running | MetaReady | Deferred, Cancel) => Cancelled,
        _ => {
            return Err(Error::invariant(
                "engine.invalid_transition",
                format!("unit state {from:?} has no transition for {ev:?}"),
            ));
        }
    };
    Ok(to)
}

/// Maximum number of sorted detail items attached to a [`RerunReason`].
pub const MAX_WHY_DETAILS: usize = 4;

/// Structured reason a unit was not reused from its cached slot.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RerunReason {
    pub code: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
}

/// One rerun attribution entry in `--why-rerun` JSON output and receipts.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WhyRerunEntry {
    pub unit: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared_hit: bool,
}

enum Freshness {
    Fresh,
    Stale(RerunReason),
}

fn is_zero(ms: &u64) -> bool {
    *ms == 0
}

fn ms_since(host: &Host<'_>, start_ns: u64) -> u64 {
    host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000
}

/// One unit's line in the receipt and the envelope.
#[derive(Clone, Debug, Serialize)]
pub struct UnitReport {
    /// `name version (target)`.
    pub unit: String,
    /// `lib`, `bin`, `proc-macro`, `build-script`, or `run`.
    pub kind: &'static str,
    /// `check`, `build`, `clippy`, or `run`.
    pub mode: &'static str,
    /// The unit's pre key.
    pub pre: String,
    /// The unit's full key (empty when it did not finish).
    pub key: String,
    /// Reused without executing.
    pub fresh: bool,
    /// Executed, outputs used, slot not written.
    pub racy: bool,
    /// The scheduler action key when executed.
    pub action_key: Option<String>,
    /// Wall milliseconds of the execution.
    pub duration_ms: u64,
    /// Milliseconds a worker took to start the process, without the wait for a
    /// job slot. The start itself also counts in `duration_ms`.
    #[serde(skip_serializing_if = "is_zero")]
    pub setup_ms: u64,
    /// Milliseconds the coordinator took to check and store the result. It
    /// starts no other unit meanwhile.
    #[serde(skip_serializing_if = "is_zero")]
    pub finish_ms: u64,
    /// Milliseconds a worker took to publish the result in the shared store.
    #[serde(skip_serializing_if = "is_zero")]
    pub publish_ms: u64,
    /// Recorded for the shared store: path-package lib or bin with every input inside its
    /// package directory and no `OUT_DIR` input.
    pub stable_path_eligible: bool,
    /// Final state.
    pub state: &'static str,
    /// `true` when reused via AST outline early cutoff (`check`/`clippy`).
    #[serde(default)]
    pub outline_cutoff: bool,
    /// `portable` or `checkout` (the static portability rule).
    pub scope: &'static str,
    /// `shared`, `fallback:<why>`, or none for a checkout unit.
    pub placement: Option<String>,
    /// `hit`, `published`, `traced`, `discarded`, `divergent`, `poisoned`,
    /// `withheld:<why>`, or `local`.
    pub shared: Option<String>,
    /// What the last shared store lookup found: `hit`, `miss` (no entry), or
    /// `rejected` (an entry was found and refused); none without a lookup.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_lookup: Option<&'static str>,
    /// Why the found entry was refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_reject: Option<SharedReject>,
    /// The first input outside the package behind `withheld:outside_pkg`,
    /// relative to the workspace root when inside it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_withheld_path: Option<String>,
    /// Total milliseconds spent deferred on a busy claim.
    pub claim_wait_ms: u64,
    /// A compile that executed without its claim after the wait.
    pub claim_bypassed: bool,
    /// The producer of a fetched entry.
    pub shared_from: Option<Value>,
    /// `verified`, `untraced`, `truncated`, `off`, or `""` when untraced pure-Rust compile.
    #[serde(default)]
    pub read_patch_status: String,
    /// Number of `ReadPatch` entries verified/captured for this unit.
    #[serde(default)]
    pub read_patch_entries: u32,
    /// Sample external or uncontained paths that triggered `outside_root = true` (omitted when empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_patch_outside_root_samples: Vec<String>,
    /// Compiler and SDK roots named by caller variables that the sandbox kept
    /// closed to this executed build script (omitted when empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_dropped_roots: Vec<DroppedRoot>,
    /// Why this unit missed its local slot when `--why-rerun` is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rerun_reason: Option<RerunReason>,
    /// True when satisfied from a remote shared-unit cache.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remote_hit: bool,
    /// How often a trace stopped the unit's processes, for a traced one that ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_stops: Option<u64>,
    /// `clean`, or `local` when this unit or something it was built on may differ from
    /// a clean result. A `local` unit is never shared, and its `key` covers its bytes.
    pub origin: &'static str,
}

/// What one engine run did.
pub struct EngineRun {
    /// The process exit code: 0, 101, `128 + signal`, 130, or 2.
    pub exit: i32,
    /// `exited`, `signaled`, or `cancelled`.
    pub state: &'static str,
    /// Per-unit reports in graph order.
    pub units: Vec<UnitReport>,
    /// Executed, fresh, and racy counts.
    pub executed: usize,
    /// Units reused.
    pub fresh: usize,
    /// Units executed whose slot was not written.
    pub racy: usize,
    /// The receipt.
    pub receipt: Value,
    /// Where the receipt was written.
    pub receipt_path: PathBuf,
    /// A refusal or diagnosis code, when the run failed with one.
    pub diagnosis: Option<String>,
    /// Wall milliseconds.
    pub started_at: u64,
    /// Wall milliseconds.
    pub ended_at: u64,
    /// Events to append.
    pub notes: Vec<Note>,
    /// Units satisfied from the shared store.
    pub shared_hits: usize,
    /// Portable units that executed.
    pub executed_portable: usize,
    /// `{unit, key, checkout_id, session, purpose}` of every fetched entry.
    pub shared_from: Vec<Value>,
    /// Witness that the vendor root directory confirm completed.
    pub confirmed: Confirmed,
    /// Summary of executed test suites (`Some` in `Mode::Test`, `None` otherwise).
    pub tests: Option<TestSummary>,
    /// `landlock-vN`, `seatbelt-v1`, `windows-restricted-v1`, `unsupported`, or `off`.
    pub sandbox: String,
    /// Root binaries uplifted when `exit == 0`; empty otherwise.
    pub uplifted_bins: Vec<RootBin>,
    /// Compiled benchmark binaries in `Mode::Bench` when `exit == 0`; empty otherwise.
    pub bench_bins: Vec<BenchBin>,
    /// Engine artifact directory for this checkout/toolchain (`<home>/build/engine/dirs/<key>`).
    pub engine_dir: PathBuf,
    /// Root artifacts (`bin`, `cdylib`, `staticlib`) uplifted in `Mode::Build`
    /// and `Mode::Rustc` (`Some([])` when build fails, `None` in other modes).
    pub uplifted_artifacts: Option<Vec<UpliftedArtifact>>,
    /// Effective target directory resolved for this run.
    pub target_dir: PathBuf,
    /// Resolved `rustc` path used for this run.
    pub rustc: PathBuf,
    /// Compressed compiler/clippy/test diagnostics for `--json` and receipts.
    pub diagnostics: DiagnosticsReport,
    /// Non-JSON stderr lines when `exit != 0` and no structured diagnostic covered them.
    pub fallback_stderr: Option<String>,
    /// Machine-applicable fix candidates extracted for `xqua fix`.
    pub(crate) fix_candidates: Vec<FixCandidate>,
    /// `auto`, `require`, or `off`.
    pub read_patch_mode: String,
    /// `seccomp-trace-v1`, `unsupported`, or `off`.
    pub read_patch_backend: String,
    /// Units with `read_patch_status == "verified"`.
    pub read_patch_verified: usize,
    /// Units with `read_patch_status == "untraced"`.
    pub read_patch_untraced: usize,
    /// Units with `read_patch_status == "truncated"`.
    pub read_patch_truncated: usize,
    /// Resolved path packages outside `canon(ctx.root)`.
    pub external_path_deps: usize,
    /// Per-unit rerun attribution when `--why-rerun` was passed (`None` otherwise).
    pub why_rerun: Option<Vec<WhyRerunEntry>>,
    /// Remote shared-cache statistics (`Some` when remote is configured).
    pub remote: Option<RemoteRunStats>,
}

impl EngineRun {
    /// Content-addressed test result record/blob roots for GC reachability (`Mode::Test`).
    pub fn test_cache_roots(&self) -> Option<&TestCacheRoots> {
        self.tests
            .as_ref()
            .and_then(|t| t.test_cache_roots.as_ref())
    }

    /// True when `test_cache_roots` exceeded `MAX_EVIDENCE_TEST_KEYS` and was truncated.
    pub fn test_witness_cap_exceeded(&self) -> bool {
        self.tests
            .as_ref()
            .is_some_and(|t| t.test_witness_cap_exceeded)
    }
}

fn empty_diag_blob() -> &'static str {
    static EMPTY: LazyLock<String> = LazyLock::new(|| {
        let digest =
            xqua_cas::hash::hash_stream(xqua_cas::hash::DOMAIN_BLOB, &mut std::io::empty())
                .expect("empty stream hash cannot fail");
        xqua_cas::hash::hex_encode(&digest)
    });
    EMPTY.as_str()
}

/// An engine run holding its vendor dir (21 shared) and its engine dir
/// (26 exclusive).
pub struct PreparedEngine {
    plan: EnginePlan,
    vendor: CrateHold,
    store: Store,
    hold: StoreHold,
    lock: Box<dyn LockHandle>,
    notes: Vec<Note>,
    /// Preflight GC notes, already appended as events by the caller; they
    /// reach the receipt (`gc_notes`, `shared_gc`) only.
    preflight: Vec<Note>,
    started_at: u64,
    root_confirm: RootConfirm,
    json_output: bool,
    progress: ProgressLevel,
    read_patch_override: Option<ReadPatchMode>,
    remote: Option<Arc<dyn RemoteSharedStore>>,
    remote_actions: Option<Arc<dyn RemoteActionStore>>,
    warm_hasher: Option<Arc<dyn WarmFileHasher>>,
}

impl PreparedEngine {
    /// The plan.
    pub fn plan(&self) -> &EnginePlan {
        &self.plan
    }

    /// Notes from preparing (vendor events).
    pub fn take_notes(&mut self) -> Vec<Note> {
        std::mem::take(&mut self.notes)
    }

    /// Record the preflight GC notes for the receipt.
    pub fn record_preflight(&mut self, notes: Vec<Note>) {
        self.preflight = notes;
    }

    /// Stream test stdout to stderr so stdout carries only `--json`.
    pub fn set_json_output(&mut self, on: bool) {
        self.json_output = on;
    }

    /// Override the ReadPatch verification mode for this run.
    pub fn set_read_patch(&mut self, mode: ReadPatchMode) {
        self.read_patch_override = Some(mode);
    }

    /// Attach a remote shared-unit store.
    pub fn set_remote(&mut self, remote: Arc<dyn RemoteSharedStore>) {
        self.remote = Some(remote);
    }

    /// Attach a remote action CAS store for portable `TestResultRecord` push/pull.
    pub fn set_remote_actions(&mut self, remote: Arc<dyn RemoteActionStore>) {
        self.remote_actions = Some(remote);
    }

    /// Attach a warm file hasher for dev-mode statcache misses (ignored for `Purpose::Gate`).
    pub fn set_warm_hasher(&mut self, hasher: Arc<dyn WarmFileHasher>) {
        if self.plan.ctx.purpose != Purpose::Gate {
            self.warm_hasher = Some(hasher);
        }
    }
}

fn io(code: &'static str) -> impl Fn(std::io::Error) -> Error {
    move |e| Error::from_io(code, e)
}

/// `engine.hash` naming the unit; the stat cache has named the path.
fn hash_error(graph: &UnitGraph, unit: usize) -> impl Fn(std::io::Error) -> Error {
    move |e| Error::operational("engine.hash", format!("{}: {e}", graph.label(unit)))
}

/// Hold every crate directory in place (rank 16 shared), pass the store
/// turnstile (rank 19 shared), hold the crates of this lock (rank 21 shared),
/// hold the store shared (rank 23) and release 19, then this enginekey
/// exclusive (rank 26, waiting up to `--lock-timeout` before returning
/// `engine.busy`), then create the jobserver.
pub fn prepare(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    mut plan: EnginePlan,
    progress: ProgressLevel,
) -> Result<PreparedEngine> {
    let started_at = host.clock.wall_ms();
    let mut notes = Vec::new();
    let store = Store::open(home)?;
    let vendor_reporter = (progress != ProgressLevel::Off)
        .then(|| SyncProgressReporter::stderr(progress, host.clock));
    let on_vendor = |ev: xqua_bridge::VendorProgress<'_>| {
        if let Some(ref reporter) = vendor_reporter {
            reporter.on_vendor(ev);
        }
    };
    let vendor_cb: Option<&(dyn Fn(xqua_bridge::VendorProgress<'_>) + Send + Sync)> =
        vendor_reporter.is_some().then_some(&on_vendor);
    let mut round = 0;
    let (turnstile, vendor, root_confirm) = loop {
        let guard = xqua_bridge::enter_crates(host, home)?;
        let deadline = home
            .renew_lock_deadline(host.clock.mono_ns())
            .lock_deadline_ns();
        let turnstile = store.turnstile(deadline, host.clock)?;
        let purpose = plan.ctx.purpose;
        let inputs = &plan.inputs;
        match xqua_bridge::hold_crates(
            guard, host, home, cas, inputs, purpose, &mut notes, vendor_cb,
        )? {
            HoldOutcome::Held(vendor, confirm) => break (turnstile, vendor, confirm),
            HoldOutcome::NeedsRepair(ids) => {
                drop(turnstile);
                round += 1;
                if round == xqua_bridge::CRATE_ROUNDS {
                    return Err(xqua_bridge::crates_contended(&inputs.vendor_id));
                }
                notes.extend(xqua_bridge::repair_crates(
                    host,
                    home,
                    cas,
                    &inputs.crates,
                    &ids,
                )?);
            }
        }
    };
    let deadline = home
        .renew_lock_deadline(host.clock.mono_ns())
        .lock_deadline_ns();
    let hold = store.enter(turnstile, deadline, host.clock)?;
    let locks = home.path("build/engine/locks");
    host.fs.create_dir_all(&locks).map_err(io("engine.dir"))?;
    let lock = acquire_engine_lock(host, home, &locks.join(format!("{}.lock", plan.enginekey)))?;
    crate::plan::resolve(host, home, &mut plan)?;
    let layout = Layout::new(&plan);
    for dir in [
        &layout.host_deps,
        &layout.host_build,
        &layout.host_units,
        &layout.target_deps,
        &layout.target_build,
        &layout.target_units,
    ] {
        std::fs::create_dir_all(dir).map_err(io("engine.dir"))?;
    }
    // A leftover FIFO belongs to a dead run: rank 26 is ours now. The
    // FIFO itself is created on the first dispatched job.
    #[cfg(not(windows))]
    {
        let fifo = plan.engine_dir.join("jobserver.fifo");
        let _ = std::fs::remove_file(&fifo);
    }
    Ok(PreparedEngine {
        plan,
        vendor,
        store,
        hold,
        lock,
        notes,
        preflight: Vec::new(),
        started_at,
        root_confirm,
        json_output: false,
        progress,
        read_patch_override: None,
        remote: None,
        remote_actions: None,
        warm_hasher: None,
    })
}

fn engine_busy() -> Error {
    Error::operational(
        "engine.busy",
        "another xqua build, check, test, or clippy is running in this checkout",
    )
}

fn acquire_engine_lock(
    host: &Host<'_>,
    home: &Home,
    lock_path: &Path,
) -> Result<Box<dyn LockHandle>> {
    acquire_checkout_lock(host, home, lock_path, LockMode::Exclusive).map_err(|e| {
        if e.code == "lock.timeout" {
            engine_busy()
        } else {
            e
        }
    })
}

/// Take a lock that a command keeps until its tests have ended, and say who holds it
/// before a wait: the build lock of a checkout (rank 26), and the lock of a Python
/// environment, a `node_modules`, or a Go module cache (rank 21).
/// `ceiling: only Linux names the holder; elsewhere a command that waits for the
/// process that started it fails at the deadline, revisit: with [`xqua_os::lock_holder`]`.
pub(crate) fn acquire_checkout_lock(
    host: &Host<'_>,
    home: &Home,
    lock_path: &Path,
    mode: LockMode,
) -> Result<Box<dyn LockHandle>> {
    if let Some(lock) = xqua_os::try_lock_with(host.fs, lock_path, mode)? {
        return Ok(lock);
    }
    let holder = xqua_os::lock_holder(lock_path);
    let name = holder.as_ref().map(holder_name);
    if let (Some(name), true) = (&name, holder.is_some_and(|holder| holder.is_ancestor)) {
        return Err(Error::operational(
            "engine.busy",
            format!(
                "{name} holds a lock that this command needs, and started this command, so waiting for it would never end"
            ),
        ));
    }
    let now = host.clock.mono_ns();
    let deadline = home.checkout_deadline_ns(now);
    if deadline.is_none_or(|deadline| deadline > now) {
        let by = name.unwrap_or_else(|| "another xqua build, check, test, or clippy".to_string());
        eprintln!("  Blocking waiting for checkout build lock ({by} is running)");
    }
    xqua_os::lock_with_stop(
        host.fs,
        lock_path,
        mode,
        deadline,
        host.clock,
        &xqua_os::termination_requested,
    )
    .map_err(|e| {
        if e.code == "lock.stopped" {
            Error::new(
                xqua_build::RUN_CANCELLED,
                130,
                "cancelled while waiting for the checkout build lock; nothing ran",
            )
        } else {
            e
        }
    })
}

/// The environment of a tool that runs under the build lock, with the mark for an `xqua`
/// that it starts. No key covers the mark.
pub(crate) fn suite_env(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env = env.clone();
    xqua_os::env_upsert(&mut env, xqua_os::IN_SUITE_ENV, "1".to_string());
    env
}

/// `xqua test (process 7)`. Other words of the command line can be secret.
fn holder_name(holder: &xqua_os::LockHolder) -> String {
    const VERBS: &[&str] = &[
        "build", "check", "test", "lint", "clippy", "rustc", "fix", "exec", "xtask", "session",
        "run", "prove", "mcp",
    ];
    let verb = holder
        .argv
        .iter()
        .skip(1)
        .find(|word| VERBS.contains(&word.as_str()));
    match verb {
        Some(verb) => format!("xqua {verb} (process {})", holder.pid),
        None => format!("process {}", holder.pid),
    }
}

/// Digests a finished compile unit produced.
#[derive(Clone, Debug, Default)]
struct Produced {
    rmeta: Option<String>,
    link: Option<String>,
}

/// What a finished `RunScript` produced.
#[derive(Clone, Debug)]
struct RunProduced {
    directives_blob: String,
    out_dir: String,
    bs_key: String,
    /// `Coordinator::upstream` of the run.
    upstream: String,
}

impl RunProduced {
    /// What a dependent keys of this run. An `OUT_DIR` digest does not cover
    /// what is behind a link to a directory, so such a run adds its own key:
    /// as in cargo, dependents then rebuild whenever an input of the script
    /// changed. The script may also pass on a path to an output it read, so
    /// `upstream` is always part of it.
    fn digest(&self) -> String {
        let mut fields = vec![self.directives_blob.as_bytes(), self.out_dir.as_bytes()];
        if linked_out_dir(&self.out_dir) {
            fields.push(self.bs_key.as_bytes());
        }
        if !self.upstream.is_empty() {
            fields.push(b"upstream");
            fields.push(self.upstream.as_bytes());
        }
        keys::key(SCRIPT_OUT, &fields)
    }
}

/// A unit slot.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Slot {
    v: u32,
    pre: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pre_parts: Option<PreParts>,
    manifest: BTreeMap<String, String>,
    env_deps: BTreeMap<String, String>,
    key: String,
    outputs: BTreeMap<String, String>,
    action_key: String,
    #[serde(default)]
    read_patch_status: String,
    #[serde(default)]
    read_patch_backend: String,
    #[serde(default)]
    read_patch: Option<ReadPatch>,
    /// Sandbox label of the action that made the outputs. Empty in entries of
    /// older versions and then counts as no sandbox.
    #[serde(default)]
    sandbox: String,
    #[serde(default)]
    sandbox_network: bool,
    /// Left out when clean, as in the slots of older versions.
    #[serde(default, skip_serializing_if = "Origin::is_clean")]
    origin: Origin,
    /// AST outline digest of this unit's source + upstream outlines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outline: Option<String>,
    /// Pre-key computed with upstream AST outlines instead of SVH `rmeta` digests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outline_pre: Option<String>,
}

struct ExecJob {
    unit: usize,
    /// The result is local, so a success gets no record that `xqua remote push` sends.
    local: bool,
    spec: ActionSpec,
    workdir: PathBuf,
    pipelined: bool,
    /// The caller's environment for a checkout rustc unit (empty for a
    /// script run and for every portable unit).
    base_env: BTreeMap<String, String>,
    /// The `TMPDIR` of a shared unit.
    scratch: Option<PathBuf>,
    /// A duplicate of the unit's claim, inherited by the supervisor group.
    inherit: Vec<std::fs::File>,
    /// OS sandbox policy for this unit. Scratch is appended by the scheduler.
    sandbox: SandboxPolicy,
    /// ReadPatch mode for this unit (`Off` for untraced pure-Rust compile units under `Auto`).
    read_patch: ReadPatchMode,
    /// Additional allowed read-only external paths for `ReadPatch` normalization.
    read_patch_allowed_ro: Vec<PathBuf>,
    /// Root against which `ReadPatch` entries are normalized (`workspace_root` or `vendor_pkg_dir`).
    read_patch_root: Option<PathBuf>,
    /// The crate directories a registry unit may read.
    crate_reads: Option<CrateReads>,
    /// What to look at before the unit starts, if it is young then.
    known_inputs: BTreeSet<PathBuf>,
    /// The looks at the crates of the lock.
    crate_looks: Arc<CrateLooks>,
    /// Directories made for this one run, removed after it: that of
    /// [`Coordinator::make_links`] and the scratch of a shared compile.
    /// Whatever stays goes with the next cleanup of the store.
    temporary: Vec<PathBuf>,
    /// The claim on the fixed scratch of a shared compile, held until the
    /// directory is removed.
    scratch_claim: Option<Claim>,
    /// Canonical `incr_dir` skipped by ReadPatch when symlink-free.
    trace_skip_dir: Option<PathBuf>,
    /// Optional second symlink-free dir skipped by ReadPatch (`splice_dir`).
    trace_skip_dir_extra: Option<PathBuf>,
}

/// Remove a directory, if it is there.
fn remove_dir(dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Returns true when `dir` and its descendants contain no symlinks.
fn dir_has_no_symlinks(dir: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&cur) else {
            return false;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return false;
            };
            let Ok(ft) = entry.file_type() else {
                return false;
            };
            if ft.is_symlink() {
                return false;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    true
}

/// What [`Coordinator::registry_reads`] allows.
struct RegistryReads {
    crates: CrateReads,
    allowed: Vec<PathBuf>,
}

/// The value a registry unit's key has for its sources: the crate, and the
/// lock when `lock` is set. It does not name the home.
fn vendor_key(id: &xqua_bridge::CrateId, pkg: &str, lock: Option<&str>) -> String {
    let id = id.as_str();
    match lock {
        Some(lock) => format!("<VENDOR>/{id}/{pkg}#lock={lock}"),
        None => format!("<VENDOR>/{id}/{pkg}"),
    }
}

/// What a publication copies.
enum PublishWork {
    Compile {
        entry: Box<CompileEntry>,
        srcs: BTreeMap<String, PathBuf>,
    },
    Run {
        entry: Box<RunEntry>,
        directives: PathBuf,
        out_dir: PathBuf,
        remote_push: bool,
    },
}

/// One worker job: execute a unit, fetch a store entry into a unit's
/// output paths, probe/fetch remote shared cache, or publish a unit's outputs.
enum Job {
    Exec(Box<ExecJob>),
    Fetch {
        unit: usize,
        entry: Box<CompileEntry>,
        dest: BTreeMap<String, PathBuf>,
    },
    Publish {
        unit: usize,
        claim: Option<Claim>,
        work: PublishWork,
    },
    RemoteProbe {
        unit: usize,
        kind: Kind,
        pre: String,
    },
    RemoteFetchCompile {
        unit: usize,
        entry: Box<CompileEntry>,
        dest: BTreeMap<String, PathBuf>,
    },
    RemoteFetchRun {
        unit: usize,
        claim: Claim,
        entry: Box<RunEntry>,
        out_dir_tree: String,
        pkg_name: String,
    },
}

/// Where a worker gets its jobs.
#[derive(Clone)]
enum JobSource {
    Units(Arc<Mutex<Receiver<Job>>>),
    /// The threads that only publish. After a cancel they do not start another
    /// publication.
    Publications(Arc<PublishQueue<Job>>),
}

impl JobSource {
    fn next(&self) -> Option<Job> {
        match self {
            JobSource::Units(jobs) => jobs.lock().ok()?.recv().ok(),
            JobSource::Publications(queue) => queue.next(),
        }
    }
}

/// How many threads publish to the shared store and do nothing else. macOS can wait
/// for the drive for longer than a small crate compiles, so a publication there must
/// not take a job slot. Elsewhere there are none, and the workers publish.
fn publishers() -> u32 {
    #[cfg(feature = "test-hooks")]
    if std::env::var("XQUA_TEST_HOOKS").ok().as_deref() == Some("1")
        && let Some(count) = std::env::var("XQUA_TEST_PUBLISHERS")
            .ok()
            .and_then(|count| count.parse().ok())
    {
        return count;
    }
    if cfg!(target_os = "macos") { 2 } else { 0 }
}

enum Event {
    Meta(usize),
    Finished {
        unit: usize,
        /// The window sentinels rewritten before spawn, one per device. None if
        /// another process ran the unit, which makes it racy.
        t0: Vec<Sentinel>,
        looks: Arc<Looks>,
        result: Box<Result<ResultRecord>>,
        /// Every lock rank the worker has taken under its floor of 28.
        ranks: Vec<u8>,
    },
    Fetched {
        unit: usize,
        result: Box<Result<Option<Corrupt>>>,
    },
    Published {
        unit: usize,
        run: bool,
        result: Box<Result<Published>>,
        took_ms: u64,
        remote_push: Option<Result<u64>>,
    },
    RemoteProbed {
        unit: usize,
        result: Box<Result<Vec<(RemoteSharedEnvelope, Entry)>>>,
    },
    RemoteFetchedCompile {
        unit: usize,
        result: Box<Result<(Published, u64, Option<Corrupt>)>>,
    },
    RemoteFetchedRun {
        unit: usize,
        result: Box<Result<(Published, u64)>>,
    },
}

/// A deferred shared unit's backoff.
#[derive(Clone, Copy, Debug)]
struct Defer {
    since_ns: u64,
    until_ns: u64,
    backoff_ms: u64,
}

/// The pre key of a prepared unit, and where its result goes.
struct Placed {
    pre: String,
    parts: PreParts,
    placement: Option<Placement>,
}

/// Per-unit shared-store facts for the receipt.
#[derive(Clone, Debug, Default)]
struct SharedFacts {
    result: Option<String>,
    lookup: Option<&'static str>,
    reject: Option<SharedReject>,
    claim_wait_ms: u64,
    bypassed: bool,
    from: Option<Value>,
}

/// Parses rustc's JSON stderr live for the metadata artifact message.
struct EngineSink {
    unit: usize,
    tx: Sender<Event>,
    buf: Vec<u8>,
    watching: bool,
}

impl Sink for EngineSink {
    fn data(&mut self, stream: Stream, bytes: &[u8]) {
        if !self.watching || stream != Stream::Stderr {
            return;
        }
        self.buf.extend_from_slice(bytes);
        while let Some(end) = self.buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=end).collect();
            let text = String::from_utf8_lossy(&line);
            if text.contains("\"$message_type\":\"artifact\"")
                && text.contains("\"emit\":\"metadata\"")
            {
                let _ = self.tx.send(Event::Meta(self.unit));
                self.watching = false;
                self.buf.clear();
                return;
            }
        }
    }
}

/// Run-wide context of the coordinator.
struct Coordinator<'r> {
    host: &'r Host<'r>,
    cas: &'r Cas<'r>,
    plan: &'r EnginePlan,
    home_root: PathBuf,
    layout: Layout,
    map: BuildMap,
    tokens: Tokens,
    gate: bool,
    stat: StatCache,
    crates: &'r CrateHold,
    states: Vec<State>,
    produced: Vec<Option<Produced>>,
    runs: Vec<Option<RunProduced>>,
    /// Per run: the digest of the dependency outputs its script can read,
    /// empty without any.
    upstream: Vec<String>,
    directives: Vec<Option<Directives>>,
    pre: Vec<String>,
    pre_parts: Vec<PreParts>,
    key: Vec<String>,
    invocations: Vec<Option<Invocation>>,
    reports: Vec<UnitReport>,
    remaining: Vec<usize>,
    capacity: Capacity,
    /// The grant of each dispatched unit, until its dispatch ends.
    grants: Vec<Option<Grant>>,
    /// Shared publications in flight. They hold no grant.
    publishing: u32,
    /// Set where publications have threads of their own.
    publications: Option<Arc<PublishQueue<Job>>>,
    failure: Option<(i32, &'static str, Option<String>)>,
    linker: BTreeMap<(String, String), String>,
    rustc_tool: ToolId,
    clippy_tool: Option<ToolId>,
    worker_ranks: BTreeSet<u8>,
    store: &'r Store,
    /// `[jobs].cpu`: `NUM_JOBS` of every portable run.
    home_cpu: u32,
    /// How long a claim may stay busy before a compile bypasses it or a run
    /// falls back.
    claim_wait_ns: u64,
    scope: Vec<Scope>,
    /// `None` for a checkout unit.
    placement: Vec<Option<Placement>>,
    /// The `OUT_DIR` of each run unit.
    run_out: Vec<PathBuf>,
    /// A shared run whose root was not published this run: its readers are
    /// `Fallback`.
    unpublished: Vec<bool>,
    claims: Vec<Option<Claim>>,
    /// A shared compile that ran with another `TMPDIR` than the fixed one.
    moved_temp: Vec<bool>,
    deferred: Vec<Option<Defer>>,
    facts: Vec<SharedFacts>,
    producer: Producer,
    notes: Vec<Note>,
    /// The entry a fetch job is copying.
    fetching: Vec<Option<CompileEntry>>,
    /// A shared run's slot, written once its `meta/` is published.
    pending_slot: Vec<Option<Slot>>,
    /// Open directories of the checkout for the sandbox of every unit.
    held_roots: Vec<Arc<HeldDir>>,
    sandbox_mode: SandboxMode,
    /// Names the sandbox in every unit's pre key when its results must stay
    /// apart from a plain build's.
    sandbox_scope: Option<&'static str>,
    sandbox_network: bool,
    /// Label of the sandbox that a unit run now would get.
    sandbox_label: String,
    observed_sandbox: Option<String>,
    progress: ProgressReporter<'r, std::io::Stderr>,
    completed: usize,
    /// How long `drive` waited for events.
    idle_ns: u64,
    dispatched_at_ns: Vec<Option<u64>>,
    raw_diags: Vec<DiagnosticSummary>,
    fix_candidates: Vec<FixCandidate>,
    fallback_stderr: String,
    read_patch_mode: ReadPatchMode,
    cached_read_patch_probe: Option<ReadPatchProbe>,
    observed_read_patch_backend: Option<String>,
    why_rerun: bool,
    remote: Option<Arc<dyn RemoteSharedStore>>,
    remote_stats: Option<RemoteRunStats>,
    remote_probed: Vec<bool>,
    remote_fetching_run: Vec<Option<RunEntry>>,
    lockfile_readers: BTreeSet<String>,
    incremental: Incremental,
    marks: Marks,
    /// Of each unit that this attempt may compile incrementally: its folder.
    incr_dir: Vec<Option<IncrDir>>,
    /// The pre key and its parts that such a unit has then.
    pre_incr: Vec<Option<(String, PreParts)>>,
    /// The units that this attempt compiles with their folders.
    incr: Vec<bool>,
    failures: Vec<FailureKind>,
    /// What failed units with a local result below them have to say. It is printed only
    /// if no second attempt follows.
    held_output: Vec<Held>,
    /// Of each unit's own compile, or of the slot it was fresh from. It is final before
    /// a unit above is prepared.
    origin: Vec<Origin>,
    /// The memo of [`Coordinator::on_local`], filled only when an origin is local.
    on_local: Vec<Option<bool>>,
    /// Per-unit `pre` key computed with upstream AST outlines.
    outline_pre: Vec<Option<String>>,
    /// Per-unit AST outline digest produced by compile or fresh slot.
    produced_outline: Vec<Option<String>>,
    /// Units currently satisfied by outline early cutoff (no real `.rmeta` recompiled).
    outline_skipped: Vec<bool>,
    /// Units promoted to real compilation because a downstream unit needed their `.rmeta`.
    forbid_outline_skip: Vec<bool>,
    /// Lazily staged `xqua-cc` / `xqua-c++` overlay for `Target::Run` units.
    cc_overlay: Option<Option<rustc_args::ScriptCcOverlay>>,
    cc_bin_dir: Option<PathBuf>,
    cc_xqua_exe: Option<PathBuf>,
    /// Per-unit `XQUA_CC_CACHE_DIR` (local dev `Target::Run` units only).
    cc_cache_dir: Vec<Option<PathBuf>>,
    /// Lazily staged `xqua-splice-cc` / `xqua-splice-link.exe` shim.
    splice_shim: Option<Option<SpliceShim>>,
    /// Per-unit `XQUA_LD_SPLICE_DIR` (eligible local dev/test leaf units only).
    splice_dir: Vec<Option<PathBuf>>,
    /// Per-unit ThinLTO module cache directory (`-C incremental=<dir>` on `lto = "thin"` root units).
    thinlto_dir: Vec<Option<PathBuf>>,
    /// Streaming test dispatch channel for `Mode::Test` compile-test pipelining.
    stream_test_tx: Option<mpsc::Sender<test_run::StreamReadyUnit>>,
    /// Cancel token for streaming tests (cancelled on compile failure).
    stream_test_cancel: Option<xqua_build::CancelToken>,
    /// Root test units already queued into the streaming test pool.
    streamed_units: Vec<bool>,
}

#[derive(Clone, Debug)]
struct SpliceShim {
    shim_bin: PathBuf,
    real_ld: PathBuf,
}

fn is_terminal(state: State) -> bool {
    matches!(state, State::Done | State::Failed | State::Cancelled)
}

fn unit_target_kind(graph: &UnitGraph, unit: usize) -> String {
    let key = &graph.units[unit].key;
    let pkg = &graph.packages[key.pkg].manifest;
    match key.target {
        Target::Lib if graph.pkg(unit).is_proc_macro() => "proc-macro".to_string(),
        Target::Lib => "lib".to_string(),
        Target::Bin(index) => format!("bin {}", pkg.bins[index].name),
        Target::Example(index) => format!("example {}", pkg.examples[index].name),
        Target::BuildScript => "build-script".to_string(),
        Target::Run => "build-script run".to_string(),
        Target::LibTest => "lib-test".to_string(),
        Target::BinTest(index) => format!("bin-test {}", pkg.bins[index].name),
        Target::Test(index) => format!("test {}", pkg.tests[index].name),
        Target::ExampleTest(index) => format!("example-test {}", pkg.examples[index].name),
        Target::Bench(index) => format!("bench {}", pkg.benches[index].name),
    }
}

fn unit_target(plan: &EnginePlan, unit: usize) -> &str {
    match plan.graph.units[unit].key.kind {
        CompileKind::Host => xqua_eco_rust::HOST_TRIPLE,
        CompileKind::Target => &plan.target,
    }
}

fn unit_kind(graph: &UnitGraph, unit: usize) -> &'static str {
    match graph.units[unit].key.target {
        Target::Lib if graph.pkg(unit).is_proc_macro() => "proc-macro",
        Target::Lib => "lib",
        Target::Bin(_) => "bin",
        Target::Example(_) => "example",
        Target::BuildScript => "build-script",
        Target::Run => "run",
        Target::LibTest => "lib-test",
        Target::BinTest(_) => "bin-test",
        Target::Test(_) => "test",
        Target::ExampleTest(_) => "example-test",
        Target::Bench(_) => "bench",
    }
}

fn state_name(state: State) -> &'static str {
    match state {
        State::Done => "done",
        State::Failed => "failed",
        State::Cancelled => "cancelled",
        _ => "pending",
    }
}

impl PreparedEngine {
    /// Execute the graph. Holds 21 and 26 on this thread; workers take only
    /// 28, 35, 50, and 60.
    #[allow(clippy::too_many_arguments)]
    pub fn run(
        self,
        host: &Host<'_>,
        home: &Home,
        cas: &Cas<'_>,
        sched: &Scheduler<'_>,
        config: &Config,
        cancel: xqua_build::CancelToken,
        sandbox_mode: SandboxMode,
        sandbox_network: bool,
    ) -> Result<EngineRun> {
        let PreparedEngine {
            plan,
            vendor,
            store,
            hold,
            lock,
            mut notes,
            preflight,
            started_at,
            root_confirm,
            json_output,
            progress,
            read_patch_override,
            remote,
            remote_actions,
            warm_hasher,
        } = self;
        let remote_stats = remote.as_ref().map(|r| RemoteRunStats {
            url: r.sanitized_url(),
            ..RemoteRunStats::default()
        });
        let read_patch_mode = read_patch_override.unwrap_or(plan.read_patch);
        let gate = plan.ctx.purpose == Purpose::Gate;
        let (sandbox_mode, sandbox_scope) = if gate {
            let scope = gate_sandbox_scope(sandbox_mode, config.build_sandbox);
            (sandbox_mode, scope)
        } else {
            plan.args.unit_sandbox(sandbox_mode, config.build_sandbox)
        };
        let predicted = xqua_os::predict_status(&SandboxPolicy {
            mode: sandbox_mode,
            network: sandbox_network,
            ..SandboxPolicy::default()
        })
        .map_err(sandbox_error)?;
        let capacity = Capacity::pending(&plan.engine_dir, &plan.enginekey, plan.jobs);
        let mut layout = Layout::with_jobserver(&plan, capacity.auth_flags());
        let clock_dir = plan.target_dir().join(".xqua-engine").join("clock");
        let run_clock = format!("run-{}", plan.enginekey);
        let clock_dir = hold_clock_dir(&plan, plan.target_dir(), &clock_dir, &run_clock)?;
        let run_sentinel = clock::touch_in(&clock_dir, &run_clock).map_err(io("engine.clock"))?;
        let engine_sentinel =
            clock::touch(&plan.engine_dir.join("clock")).map_err(io("engine.clock"))?;
        let mut sentinels = vec![run_sentinel, engine_sentinel];
        let mut ws_clock_dir: Option<HeldDir> = None;
        if let Ok(Some(ws_stat)) = clock::stat(&plan.inputs.workspace_root)
            && ws_stat.dev != run_sentinel.dev
            && ws_stat.dev != engine_sentinel.dev
        {
            let ws_target_dir = canon_simplified(host, &plan.inputs.workspace_root).join("target");
            let dir = ws_target_dir.join(".xqua-engine").join("clock");
            let dir = hold_clock_dir(&plan, &ws_target_dir, &dir, &run_clock)?;
            let ws_sentinel = clock::touch_in(&dir, &run_clock).map_err(io("engine.clock"))?;
            sentinels.push(ws_sentinel);
            ws_clock_dir = Some(dir);
        }
        let stat_sentinels = sentinels.clone();
        let stream_warm_hasher = warm_hasher.clone();
        let mut stat = StatCache::load(
            &layout.target_profile_dir.join("statcache"),
            sentinels,
            gate,
        )
        .with_warm_hasher(plan.inputs.workspace_root.clone(), warm_hasher)
        .refusing_links_to(
            ["HOME", "USERPROFILE"]
                .into_iter()
                .filter_map(std::env::var_os)
                .map(PathBuf::from)
                .chain([home.root().to_path_buf()]),
        );
        layout.store_runs = store.root().join("r");
        match plan.incremental {
            Incremental::On { boot } => {
                incremental::enter(host, home, &plan, &layout, boot, &mut stat)?;
            }
            Incremental::Off(_) => {}
        }
        let toolchain_root = plan
            .inputs
            .toolchain
            .rustc
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let tokens = Tokens::new(&[
            (&plan.engine_dir, "<ENGINE>"),
            (&layout.store_runs, "<STORE_RUNS>"),
            (plan.inputs.crates.root(), "<VENDOR>"),
            (&plan.inputs.workspace_root, "<WS>"),
            (&toolchain_root, "<TOOLCHAIN>"),
            (&plan.sysroot, "<SYSROOT>"),
        ]);
        let n = plan.graph.units.len();
        let rustc_tool = tool_at(
            "rustc",
            &plan.inputs.toolchain.rustc,
            plan.inputs.toolchain.identity.id.clone(),
        )?;
        let clippy_tool = match &plan.clippy_driver {
            Some(driver) => Some(tool_at(
                "clippy-driver",
                driver,
                plan.inputs.toolchain.identity.id.clone(),
            )?),
            None => None,
        };
        let held_roots = plan.hold_roots(host)?;
        let noop_start = host.clock.mono_ns();
        let setting = AttemptSetting {
            host,
            home,
            cas,
            sched,
            config,
            plan: &plan,
            vendor: &vendor,
            store: &store,
            layout: &layout,
            tokens: &tokens,
            rustc_tool: &rustc_tool,
            clippy_tool: clippy_tool.as_ref(),
            capacity: &capacity,
            held_roots: &held_roots,
            clock_dir: &clock_dir,
            ws_clock_dir: ws_clock_dir.as_ref(),
            sandbox_mode,
            sandbox_scope,
            sandbox_network,
            sandbox_label: predicted.label(),
            read_patch_mode,
            remote: remote.as_ref(),
            remote_actions: remote_actions.as_deref(),
            stat_sentinels: &stat_sentinels,
            warm_hasher: stream_warm_hasher.as_ref(),
            cancel: &cancel,
            progress,
            started_at,
        };
        let carried = Carried {
            stat,
            notes: Vec::new(),
            remote_stats,
        };
        let mut attempt = setting.attempt(carried, plan.incremental);
        let mut repeat = None;
        // Written out, and with a setting that is off, so there is never a third one.
        if setting.may_repeat(&attempt) {
            let co = attempt.co;
            repeat = Some(co.repeat_facts());
            // The failed attempt is over: its workers are joined and its claims are gone.
            incremental::discard_local(host, &layout, IncrLane::for_mode(plan.args.mode))?;
            let carried = Carried {
                stat: co.stat,
                notes: co.notes,
                remote_stats: co.remote_stats,
            };
            attempt = setting.attempt(carried, Incremental::Off(OffWhy::Repeat));
        } else {
            attempt.co.print_held();
        }
        let Attempt {
            mut co,
            result: loop_result,
            driven_ns,
            streamed_tests,
        } = attempt;
        let uplifted = if loop_result.is_ok()
            && co.failure.is_none()
            && matches!(plan.args.mode, Mode::Build | Mode::Test | Mode::Rustc)
        {
            uplift::uplift_roots(host, &plan, &layout, &mut co.stat)
        } else {
            Ok(Vec::new())
        };
        if let Err(err) = loop_result {
            let _ = co.stat.save();
            return Err(err);
        }
        let uplifted_list = match uplifted {
            Ok(list) => list,
            Err(err) => {
                let _ = co.stat.save();
                return Err(err);
            }
        };
        let local = co.seal_local();
        let noop_ms = (host.clock.mono_ns().saturating_sub(noop_start)) / 1_000_000;
        let coordinator_ms = driven_ns.saturating_sub(co.idle_ns) / 1_000_000;
        let (mut exit, mut state, diagnosis) = co.failure.clone().unwrap_or((0, "exited", None));
        if exit == 0 {
            let compiled = co.reports.iter().filter(|r| r.action_key.is_some()).count();
            let fresh = co.reports.iter().filter(|r| r.fresh).count();
            let cached = co
                .facts
                .iter()
                .filter(|f| f.result.as_deref() == Some("hit"))
                .count();
            if compiled + cached > 0 {
                co.progress.on_build_finished(
                    plan.profile.as_str(),
                    compiled,
                    cached,
                    fresh,
                    noop_ms,
                );
            }
        }
        let mut test_why_rerun = Vec::new();
        let tests = if plan.args.mode == Mode::Test {
            if plan.args.no_run || exit != 0 {
                Some(TestSummary {
                    suites_pruned: if plan.args.no_run {
                        0
                    } else {
                        plan.graph.pruned_suite_ids.len()
                    },
                    no_run: plan.args.no_run,
                    ..TestSummary::default()
                })
            } else {
                let mut outcome = match test_run::run(
                    host,
                    home,
                    cas,
                    &plan,
                    &layout,
                    &co.map,
                    &co.directives,
                    &co.run_out,
                    &co.key,
                    &local,
                    &co.tokens,
                    &mut co.stat,
                    sched,
                    remote_actions.as_deref(),
                    co.remote_stats.take(),
                    &co.held_roots,
                    sandbox_mode,
                    sandbox_network,
                    read_patch_mode,
                    &cancel,
                    json_output,
                    streamed_tests,
                ) {
                    Ok(out) => out,
                    Err(err) => {
                        let _ = co.stat.save();
                        return Err(err);
                    }
                };
                if outcome.exit != 0 {
                    exit = outcome.exit;
                    state = outcome.state;
                }
                co.raw_diags.append(&mut outcome.diagnostics);
                if !outcome.fallback_stderr.is_empty() {
                    diag::append_fallback_stderr(&mut co.fallback_stderr, &outcome.fallback_stderr);
                }
                notes.append(&mut outcome.notes);
                test_why_rerun = outcome.why_rerun;
                if let Some(test_backend) = outcome.observed_read_patch_backend
                    && (co.observed_read_patch_backend.is_none()
                        || (co.observed_read_patch_backend.as_deref() == Some("unsupported")
                            && test_backend != "unsupported"))
                {
                    co.observed_read_patch_backend = Some(test_backend);
                }
                let _ = outcome.test_cache_roots;
                let _ = outcome.witness_cap_exceeded;
                co.remote_stats = outcome.remote_stats;
                Some(outcome.summary)
            }
        } else {
            None
        };
        co.stat.save().map_err(io("engine.statcache"))?;
        for (unit, report) in co.reports.iter_mut().enumerate().take(n) {
            report.state = state_name(co.states[unit]);
            report.origin = Origin::of(local[unit]).as_str();
            let facts = std::mem::take(&mut co.facts[unit]);
            report.scope = co.scope[unit].as_str();
            report.placement = co.placement[unit].map(Placement::name);
            report.shared = facts.result;
            report.shared_lookup = facts.lookup;
            report.shared_reject = facts.reject;
            report.claim_wait_ms = facts.claim_wait_ms;
            report.claim_bypassed = facts.bypassed;
            report.shared_from = facts.from;
        }
        notes.append(&mut co.notes);
        let diagnostics = diag::finalize_report(std::mem::take(&mut co.raw_diags));
        let fallback_stderr = if exit != 0 && !co.fallback_stderr.is_empty() {
            Some(std::mem::take(&mut co.fallback_stderr))
        } else {
            None
        };
        let fix_candidates = std::mem::take(&mut co.fix_candidates);
        let reports = co.reports;
        let why_rerun = plan.args.why_rerun.then(|| {
            let mut entries = plan
                .graph
                .order
                .iter()
                .filter_map(|&unit| {
                    reports[unit]
                        .rerun_reason
                        .as_ref()
                        .map(|reason| WhyRerunEntry {
                            unit: reports[unit].unit.clone(),
                            reason: reason.code.clone(),
                            details: reason.details.clone(),
                            shared_hit: reports[unit].shared.as_deref() == Some("hit"),
                        })
                })
                .collect::<Vec<_>>();
            entries.extend(test_why_rerun);
            entries
        });
        let executed = reports.iter().filter(|r| r.action_key.is_some()).count();
        let fresh = reports.iter().filter(|r| r.fresh).count();
        let racy = reports.iter().filter(|r| r.racy).count();
        let shared_hits = reports
            .iter()
            .filter(|r| r.shared.as_deref() == Some("hit"))
            .count();
        let shared_published = reports
            .iter()
            .filter(|r| r.shared.as_deref() == Some("published"))
            .count();
        let executed_portable = reports
            .iter()
            .filter(|r| r.action_key.is_some() && r.scope == "portable")
            .count();
        let shared_from: Vec<Value> = reports
            .iter()
            .filter_map(|r| r.shared_from.clone())
            .collect();
        let read_patch_verified = reports
            .iter()
            .filter(|r| r.read_patch_status == "verified")
            .count();
        let read_patch_untraced = reports
            .iter()
            .filter(|r| r.read_patch_status == "untraced")
            .count();
        let read_patch_truncated = reports
            .iter()
            .filter(|r| r.read_patch_status == "truncated")
            .count();
        let read_patch_mode_str = read_patch_mode.as_str().to_string();
        let read_patch_backend = if read_patch_mode == ReadPatchMode::Off {
            "off".to_string()
        } else {
            co.observed_read_patch_backend
                .clone()
                .unwrap_or_else(|| "off".to_string())
        };
        let (store_bytes, store_bytes_source) = match store.ledger_bytes() {
            Some(bytes) => (bytes, "ledger"),
            None => (store.bytes(), "walk"),
        };
        let sandbox = co
            .observed_sandbox
            .clone()
            .unwrap_or_else(|| predicted.label());
        let ended_at = host.clock.wall_ms();
        let confirmed = root_confirm.join()?;
        let engine_budget = config.effective_engine_dir_budget_bytes();
        let over_budget = receipt::read_owner_bytes(home, &plan.enginekey)
            .is_some_and(|bytes| bytes > engine_budget);
        let pruned = if executed > 0 || shared_hits > 0 || over_budget {
            let done: Vec<bool> = co.states.iter().map(|s| *s == State::Done).collect();
            let (did_prune, prune_notes) = crate::generations::record_and_prune(
                host,
                home,
                &plan,
                &layout,
                &done,
                executed,
                shared_hits,
                ended_at,
                engine_budget,
            )?;
            notes.extend(prune_notes);
            did_prune
        } else {
            false
        };
        let mut splice_summary = receipt::SpliceReceiptSummary::default();
        for sdir in co.splice_dir.iter().flatten() {
            if let Some(res) = crate::splice::read_last_result(sdir) {
                match res.action {
                    crate::splice::SpliceAction::Baseline => splice_summary.baseline += 1,
                    crate::splice::SpliceAction::SplicedUnchanged
                    | crate::splice::SpliceAction::SplicedInplace
                    | crate::splice::SpliceAction::SplicedSegment => splice_summary.spliced += 1,
                    crate::splice::SpliceAction::Fallback => {
                        splice_summary.fallback += 1;
                        if let Some(reason) = res.reason
                            && !splice_summary.reasons.contains(&reason)
                        {
                            splice_summary.reasons.push(reason);
                        }
                    }
                }
            }
        }
        let external_path_deps = plan.external_path_deps_outside_root(host);
        let written = receipt::write(
            host,
            home,
            &receipt::Facts {
                plan: &plan,
                vendor: &vendor,
                units: &reports,
                executed,
                fresh,
                racy,
                pruned,
                noop_ms,
                coordinator_ms,
                started_at,
                ended_at,
                exit,
                state,
                diagnosis: diagnosis.as_deref(),
                gc_notes: &preflight.iter().chain(&notes).cloned().collect::<Vec<_>>(),
                worker_ranks: &co.worker_ranks.iter().copied().collect::<Vec<_>>(),
                shared_hits,
                shared_published,
                executed_portable,
                store_bytes,
                store_bytes_source,
                shared_from: &shared_from,
                tests: tests.as_ref(),
                clippy_driver: co
                    .clippy_tool
                    .as_ref()
                    .map(|tool| (tool.tool_path.as_path(), tool.file_hash.as_str())),
                jobserver: co.capacity.kind(),
                sandbox: &sandbox,
                diagnostics: &diagnostics,
                incremental: co.incremental.receipt(repeat),
                read_patch_mode: &read_patch_mode_str,
                read_patch_backend: &read_patch_backend,
                read_patch_verified,
                read_patch_untraced,
                read_patch_truncated,
                external_path_deps,
                why_rerun: why_rerun.as_deref(),
                remote: co.remote_stats.as_ref(),
                test_cache_roots: tests.as_ref().and_then(|t| t.test_cache_roots.as_ref()),
                splice: splice_summary,
            },
            &confirmed,
        )?;
        if !co.lockfile_readers.is_empty() {
            let _ = crate::lockfile_readers::record_workspace_lockfile_readers(
                host,
                home,
                &plan.inputs.workspace_root,
                &co.lockfile_readers,
            );
        }
        vendor
            .finish(host, home, &plan.inputs.vendor_id)
            .map_err(|e| Error::operational(e.code, e.message))?;
        // The FIFO goes with the capacity, before rank 26 is released.
        drop(co.capacity);
        drop(lock);
        drop(hold);
        notes.extend(written.notes);
        if predicted.is_enforced()
            && let Some(withheld) = plan.withheld_target_dir()
            && (0..n).any(|unit| {
                reports[unit].state == state_name(State::Failed)
                    && matches!(
                        plan.graph.units[unit].key.target,
                        Target::Test(_) | Target::ExampleTest(_)
                    )
            })
        {
            eprintln!("note: {withheld}");
        }
        let uplifted_bins = if exit == 0 {
            plan.root_bins()
        } else {
            Vec::new()
        };
        let bench_bins = if exit == 0 && plan.args.mode == Mode::Bench {
            plan.graph
                .units
                .iter()
                .enumerate()
                .filter_map(|(unit, u)| {
                    if !u.root || u.key.mode != UnitMode::Build {
                        return None;
                    }
                    let Target::Bench(index) = u.key.target else {
                        return None;
                    };
                    let manifest = &plan.graph.packages[u.key.pkg].manifest;
                    let bench = &manifest.benches[index];
                    let path = rustc_args::artifacts(&plan.graph, &layout, unit).link?;
                    Some(BenchBin {
                        package: manifest.name.clone(),
                        name: bench.name.clone(),
                        path,
                        manifest_dir: manifest.dir.clone(),
                        harness: bench.harness,
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        let engine_dir = layout.engine_dir.clone();
        let uplifted_artifacts = if matches!(plan.args.mode, Mode::Build | Mode::Rustc) {
            Some(if exit == 0 { uplifted_list } else { Vec::new() })
        } else {
            None
        };
        let target_dir = plan.target_dir().to_path_buf();
        let rustc = plan.inputs.toolchain.rustc.clone();
        Ok(EngineRun {
            exit,
            state,
            units: reports,
            executed,
            fresh,
            racy,
            receipt: written.value,
            receipt_path: written.path,
            diagnosis,
            started_at,
            ended_at,
            notes,
            shared_hits,
            executed_portable,
            shared_from,
            confirmed,
            tests,
            sandbox,
            uplifted_bins,
            bench_bins,
            engine_dir,
            uplifted_artifacts,
            target_dir,
            rustc,
            diagnostics,
            fallback_stderr,
            fix_candidates,
            read_patch_mode: read_patch_mode_str,
            read_patch_backend,
            read_patch_verified,
            read_patch_untraced,
            read_patch_truncated,
            external_path_deps,
            why_rerun,
            remote: co.remote_stats,
        })
    }
}

/// What every attempt of one run shares.
struct AttemptSetting<'a> {
    host: &'a Host<'a>,
    home: &'a Home,
    cas: &'a Cas<'a>,
    sched: &'a Scheduler<'a>,
    config: &'a Config,
    plan: &'a EnginePlan,
    vendor: &'a CrateHold,
    store: &'a Store,
    layout: &'a Layout,
    tokens: &'a Tokens,
    rustc_tool: &'a ToolId,
    clippy_tool: Option<&'a ToolId>,
    capacity: &'a Capacity,
    held_roots: &'a [Arc<HeldDir>],
    clock_dir: &'a HeldDir,
    ws_clock_dir: Option<&'a HeldDir>,
    sandbox_mode: SandboxMode,
    sandbox_scope: Option<&'static str>,
    sandbox_network: bool,
    sandbox_label: String,
    read_patch_mode: ReadPatchMode,
    remote: Option<&'a Arc<dyn RemoteSharedStore>>,
    remote_actions: Option<&'a dyn xqua_build::RemoteActionStore>,
    stat_sentinels: &'a [Sentinel],
    warm_hasher: Option<&'a Arc<dyn xqua_build::WarmFileHasher>>,
    cancel: &'a xqua_build::CancelToken,
    progress: ProgressLevel,
    started_at: u64,
}

/// What one attempt passes on to the next.
struct Carried {
    stat: StatCache,
    notes: Vec<Note>,
    remote_stats: Option<RemoteRunStats>,
}

/// Output that waits for the decision about a second attempt.
enum Held {
    /// What a unit's process wrote.
    Output(usize, Box<ResultRecord>),
    Line(String),
}

/// One pass over the graph, with every worker joined.
struct Attempt<'a> {
    co: Coordinator<'a>,
    result: Result<()>,
    driven_ns: u64,
    streamed_tests: BTreeMap<usize, test_run::SuiteSlotResult>,
}

impl<'a> AttemptSetting<'a> {
    /// Whether a clean attempt can succeed where this one failed.
    fn may_repeat(&self, attempt: &Attempt<'_>) -> bool {
        let co = &attempt.co;
        let cancelled = self.cancel.is_cancelled()
            || xqua_os::termination_requested()
            || co.failure.as_ref().is_some_and(|(exit, ..)| *exit == 130);
        co.incremental.is_on()
            && attempt.result.is_ok()
            && !cancelled
            && !co.failures.contains(&FailureKind::Source)
            && co.suspect().is_some()
    }

    /// Build every unit that is not fresh.
    fn attempt(&'a self, carried: Carried, incremental: Incremental) -> Attempt<'a> {
        let &AttemptSetting {
            host,
            home,
            cas,
            sched,
            config,
            plan,
            store,
            cancel,
            clock_dir,
            ws_clock_dir,
            ..
        } = self;
        let n = plan.graph.units.len();
        let gate = plan.ctx.purpose == Purpose::Gate;
        let mut co = Coordinator {
            host,
            cas,
            home_root: home.root().to_path_buf(),
            layout: self.layout.clone(),
            map: rustc_args::build_map(&plan.graph),
            tokens: self.tokens.clone(),
            gate,
            stat: carried.stat,
            crates: self.vendor,
            states: vec![State::Waiting; n],
            produced: vec![None; n],
            runs: vec![None; n],
            upstream: vec![String::new(); n],
            directives: vec![None; n],
            pre: vec![String::new(); n],
            pre_parts: vec![PreParts::default(); n],
            key: vec![String::new(); n],
            invocations: vec![None; n],
            reports: (0..n)
                .map(|unit| UnitReport {
                    unit: plan.graph.label(unit),
                    kind: unit_kind(&plan.graph, unit),
                    mode: plan.graph.units[unit].key.mode.as_str(),
                    pre: String::new(),
                    key: String::new(),
                    fresh: false,
                    racy: false,
                    action_key: None,
                    duration_ms: 0,
                    setup_ms: 0,
                    finish_ms: 0,
                    publish_ms: 0,
                    stable_path_eligible: false,
                    state: "pending",
                    scope: "checkout",
                    placement: None,
                    shared: None,
                    shared_lookup: None,
                    shared_reject: None,
                    shared_withheld_path: None,
                    claim_wait_ms: 0,
                    claim_bypassed: false,
                    shared_from: None,
                    read_patch_status: String::new(),
                    read_patch_entries: 0,
                    read_patch_outside_root_samples: Vec::new(),
                    sandbox_dropped_roots: Vec::new(),
                    rerun_reason: None,
                    remote_hit: false,
                    trace_stops: None,
                    origin: Origin::Clean.as_str(),
                    outline_cutoff: false,
                })
                .collect(),
            remaining: remaining_path(&plan.graph),
            capacity: self.capacity.clone(),
            grants: (0..n).map(|_| None).collect(),
            publishing: 0,
            publications: (publishers() > 0).then(|| Arc::new(PublishQueue::new())),
            failure: None,
            linker: BTreeMap::new(),
            rustc_tool: self.rustc_tool.clone(),
            clippy_tool: self.clippy_tool.cloned(),
            worker_ranks: BTreeSet::new(),
            store,
            home_cpu: config.jobs_cpu.max(1),
            claim_wait_ns: config
                .build_shared_claim_wait_secs
                .saturating_mul(1_000_000_000),
            scope: vec![Scope::Checkout; n],
            placement: vec![None; n],
            run_out: vec![PathBuf::new(); n],
            unpublished: vec![false; n],
            claims: (0..n).map(|_| None).collect(),
            moved_temp: vec![false; n],
            deferred: vec![None; n],
            facts: vec![SharedFacts::default(); n],
            producer: Producer {
                checkout_id: plan.ctx.checkout_id.clone(),
                session: plan
                    .ctx
                    .session
                    .clone()
                    .unwrap_or_else(|| "cli".to_string()),
                purpose: plan.ctx.purpose.as_str().to_string(),
                run: format!("{}-{}", plan.enginekey, self.started_at),
            },
            notes: carried.notes,
            fetching: vec![None; n],
            pending_slot: vec![None; n],
            held_roots: self.held_roots.to_vec(),
            sandbox_mode: self.sandbox_mode,
            sandbox_scope: self.sandbox_scope,
            sandbox_network: self.sandbox_network,
            sandbox_label: self.sandbox_label.clone(),
            observed_sandbox: Some(self.sandbox_label.clone()),
            progress: ProgressReporter::stderr(self.progress, host.clock),
            completed: 0,
            idle_ns: 0,
            dispatched_at_ns: vec![None; n],
            raw_diags: Vec::new(),
            fix_candidates: Vec::new(),
            fallback_stderr: String::new(),
            read_patch_mode: self.read_patch_mode,
            cached_read_patch_probe: None,
            observed_read_patch_backend: None,
            why_rerun: plan.args.why_rerun,
            remote: self.remote.cloned(),
            remote_stats: carried.remote_stats,
            remote_probed: vec![false; n],
            remote_fetching_run: vec![None; n],
            lockfile_readers: BTreeSet::new(),
            incremental,
            marks: Marks::read(incremental.is_on()),
            incr_dir: (0..n)
                .map(|unit| incremental.dir_for(plan, self.layout, unit))
                .collect(),
            pre_incr: vec![None; n],
            incr: vec![false; n],
            failures: Vec::new(),
            held_output: Vec::new(),
            origin: vec![Origin::Clean; n],
            on_local: vec![None; n],
            outline_pre: vec![None; n],
            produced_outline: vec![None; n],
            outline_skipped: vec![false; n],
            forbid_outline_skip: vec![false; n],
            cc_overlay: None,
            cc_bin_dir: None,
            cc_xqua_exe: None,
            cc_cache_dir: vec![None; n],
            splice_shim: None,
            splice_dir: vec![None; n],
            thinlto_dir: vec![None; n],
            stream_test_tx: None,
            stream_test_cancel: None,
            streamed_units: vec![false; n],
            plan,
        };
        co.mark_local_units();
        let start_ns = host.clock.mono_ns();
        let session = plan
            .ctx
            .session
            .clone()
            .unwrap_or_else(|| "cli".to_string());
        let checkout = plan.ctx.checkout_id.clone();
        let root_test_count = plan
            .graph
            .units
            .iter()
            .filter(|u| {
                u.root
                    && matches!(
                        u.key.target,
                        Target::LibTest
                            | Target::BinTest(_)
                            | Target::Test(_)
                            | Target::ExampleTest(_)
                    )
            })
            .count();
        let enable_stream_tests = plan.args.mode == Mode::Test
            && !plan.args.no_run
            && !plan.args.sequential
            && plan.ctx.purpose != Purpose::Gate
            && plan.jobs > 1
            && root_test_count >= 2;
        let streamed_results: Mutex<BTreeMap<usize, test_run::SuiteSlotResult>> =
            Mutex::new(BTreeMap::new());
        let stream_cancel = xqua_build::CancelToken::new();
        let (stream_tx, stream_rx) = if enable_stream_tests {
            let (tx, rx) = mpsc::channel::<test_run::StreamReadyUnit>();
            co.stream_test_tx = Some(tx.clone());
            co.stream_test_cancel = Some(stream_cancel.clone());
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let (job_tx, job_rx) = mpsc::channel::<Job>();
        let units = JobSource::Units(Arc::new(Mutex::new(job_rx)));
        let publications = co.publications.clone();
        let (ev_tx, ev_rx) = mpsc::channel::<Event>();
        let spawned = std::sync::atomic::AtomicBool::new(false);
        let capacity = co.capacity.clone();
        let mut driven_ns = 0;
        let stream_map = rustc_args::build_map(&plan.graph);
        let stream_tmp_ready = Mutex::new(false);
        let loop_result = std::thread::scope(|scope| {
            let open = publications.as_ref().map(|queue| queue.close_on_drop());
            if let Some(rx) = stream_rx {
                let stream_stat = Mutex::new(
                    StatCache::load(
                        &self.layout.target_profile_dir.join("statcache"),
                        self.stat_sentinels.to_vec(),
                        false,
                    )
                    .with_warm_hasher(
                        plan.inputs.workspace_root.clone(),
                        self.warm_hasher.cloned(),
                    ),
                );
                let stream_results_ref = &streamed_results;
                let stream_map_ref = &stream_map;
                let stream_tmp_ref = &stream_tmp_ready;
                let stream_cancel_ref = &stream_cancel;
                let cas = self.cas;
                let layout = self.layout;
                let tokens = self.tokens;
                let remote_actions = self.remote_actions;
                let held_roots = self.held_roots;
                let sandbox_mode = self.sandbox_mode;
                let sandbox_network = self.sandbox_network;
                let read_patch_mode = self.read_patch_mode;
                scope.spawn(move || {
                    let _floor = xqua_os::rank_floor(28);
                    while let Ok(ready) = rx.recv() {
                        if cancel.is_cancelled()
                            || stream_cancel_ref.is_cancelled()
                            || xqua_os::termination_requested()
                        {
                            break;
                        }
                        if let Ok(Some(slot)) = test_run::run_streamed_unit(
                            host,
                            home,
                            cas,
                            plan,
                            layout,
                            stream_map_ref,
                            tokens,
                            &stream_stat,
                            sched,
                            remote_actions,
                            held_roots,
                            sandbox_mode,
                            sandbox_network,
                            read_patch_mode,
                            stream_cancel_ref,
                            root_test_count,
                            &ready,
                            stream_tmp_ref,
                        ) {
                            let failed_stop = !plan.args.no_fail_fast
                                && matches!(&slot, test_run::SuiteSlotResult::Executed(_));
                            stream_results_ref
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(ready.unit, slot);
                            let _ = failed_stop;
                        }
                    }
                });
            }
            let mut ev_tx = Some(ev_tx);
            let mut ensure = || -> Result<()> {
                if spawned.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    return Ok(());
                }
                let ev_tx = ev_tx.take().expect("event sender");
                capacity
                    .ensure_jobserver()
                    .map_err(io("engine.jobserver"))?;
                for worker in 0..plan.jobs + publishers() {
                    let jobs = match &publications {
                        Some(queue) if worker >= plan.jobs => {
                            JobSource::Publications(Arc::clone(queue))
                        }
                        _ => units.clone(),
                    };
                    let ev_tx = ev_tx.clone();
                    let cancel = cancel.clone();
                    let session = session.clone();
                    let checkout = checkout.clone();
                    let clocks = WorkerClocks {
                        worktree: clock_dir,
                        ws_worktree: ws_clock_dir,
                        name: format!("{}-w{worker}", plan.enginekey),
                        store: store.sentinel(&format!("{}-w{worker}", plan.enginekey)),
                    };
                    let remote = self.remote.map(|remote| &**remote);
                    let home_root = home.root();
                    let vendor_dir = plan.inputs.crates.root();
                    let workspace_root = plan.inputs.workspace_root.as_path();
                    scope.spawn(move || {
                        worker_loop(
                            host,
                            sched,
                            store,
                            remote,
                            home_root,
                            vendor_dir,
                            workspace_root,
                            &jobs,
                            ev_tx,
                            cancel,
                            &session,
                            &checkout,
                            &clocks,
                        )
                    });
                }
                drop(ev_tx);
                Ok(())
            };
            let result = co.drive(&job_tx, &ev_rx, cancel, &mut ensure);
            driven_ns = host.clock.mono_ns().saturating_sub(start_ns);
            // Close streaming test channel and cancel if compilation failed.
            if result.is_err() || co.failure.is_some() {
                stream_cancel.cancel();
            }
            co.stream_test_tx = None;
            drop(stream_tx);
            // Drop `ensure` and its unmoved `ev_tx` before draining `ev_rx`;
            // otherwise an error returned before workers spawn self-deadlocks.
            #[allow(clippy::drop_non_drop)]
            drop(ensure);
            drop(ev_tx);
            drop(job_tx);
            drop(open);
            // Drain events of units that were running when the loop returned
            // with an error; the scope joins every worker.
            if result.is_err() {
                cancel.cancel();
                while ev_rx.recv().is_ok() {}
            }
            result
        });
        let streamed_tests = if loop_result.is_ok() && co.failure.is_none() {
            streamed_results.into_inner().unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        // Every worker is joined. A run that ended in order holds no grant
        // (I1.3); one that failed returns what its units still held.
        let leaked = co.capacity.live();
        co.grants.clear();
        let loop_result = loop_result.and_then(|()| {
            if leaked == 0 {
                Ok(())
            } else {
                Err(Error::invariant(
                    "engine.grant_leak",
                    format!("{leaked} capacity grants were live when the run ended"),
                ))
            }
        });
        // A signal ends the reading of a large folder early, with this error.
        let loop_result = match loop_result {
            Err(error) if error.code == "engine.hash" && xqua_os::termination_requested() => {
                co.failure.get_or_insert((130, "cancelled", None));
                Ok(())
            }
            other => other,
        };
        Attempt {
            co,
            result: loop_result,
            driven_ns,
            streamed_tests,
        }
    }
}

fn sandbox_error(error: std::io::Error) -> Error {
    if error.kind() == std::io::ErrorKind::Unsupported {
        Error::operational(
            "sandbox.unsupported",
            "OS sandbox cannot enforce the requested policy",
        )
    } else {
        Error::operational("sandbox.setup_failed", error.to_string())
    }
}

/// Where a worker rewrites its window sentinels: one on the worktree
/// device, one on the store (home) device.
struct WorkerClocks<'a> {
    worktree: &'a HeldDir,
    ws_worktree: Option<&'a HeldDir>,
    /// The sentinel in both.
    name: String,
    store: PathBuf,
}

/// Create and open the directory `dir` for the sentinel `name` in `target_dir`.
fn hold_clock_dir(plan: &EnginePlan, target_dir: &Path, dir: &Path, name: &str) -> Result<HeldDir> {
    let check = || {
        let leaf = dir.join(name);
        xqua_bridge::validate_target_dir_chain(plan.containment_root(), target_dir, &leaf, false)
    };
    check()?;
    let held = HeldDir::create(dir).map_err(io("engine.clock"))?;
    check()?;
    Ok(held)
}

#[allow(clippy::too_many_arguments)]
fn worker_loop(
    host: &Host<'_>,
    sched: &Scheduler<'_>,
    store: &Store,
    remote: Option<&dyn RemoteSharedStore>,
    home_root: &Path,
    vendor_dir: &Path,
    workspace_root: &Path,
    jobs: &JobSource,
    events: Sender<Event>,
    cancel: xqua_build::CancelToken,
    session: &str,
    checkout: &str,
    clocks: &WorkerClocks<'_>,
) {
    // Workers take only 28, 35, 50, and 60: the coordinator
    // holds 21, 23, and 26, and a worker below 28 fails `lock.order`. Claims
    // are unranked try-locks taken by the coordinator.
    let floor = xqua_os::rank_floor(28);
    while let Some(job) = jobs.next() {
        // A panic unwinds through the guard, which ends the unit; the worker
        // itself lives on, so the pool never shrinks under the coordinator.
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let mut guard = PanicGuard::arm(&job, &events);
            if let Job::Publish { unit, work, .. } = &job
                && matches!(jobs, JobSource::Publications(_))
                && cancel.is_cancelled()
            {
                let (unit, run) = (*unit, matches!(work, PublishWork::Run { .. }));
                // The claim is free before the coordinator hears of it.
                drop(job);
                guard.disarm();
                let _ = events.send(Event::Published {
                    unit,
                    run,
                    result: Box::new(Err(Error::operational(
                        RUN_CANCELLED,
                        "cancelled before the publication",
                    ))),
                    took_ms: 0,
                    remote_push: None,
                });
                return;
            }
            let event = run_job(
                job,
                host,
                sched,
                store,
                remote,
                home_root,
                vendor_dir,
                workspace_root,
                &events,
                &cancel,
                session,
                checkout,
                clocks,
                &floor,
            );
            guard.disarm();
            let _ = events.send(event);
        }));
    }
}

/// Ends a unit whose worker panicked: dropped while armed, it
/// sends the job's finishing event with `engine.worker_panic`, so the
/// coordinator gets the unit's grant back and `drive` cannot wait forever.
struct PanicGuard<'e> {
    events: &'e Sender<Event>,
    /// The unit, and whether a `Published` is for a run; `None` once disarmed.
    armed: Option<(usize, PanicKind)>,
}

#[derive(Clone, Copy)]
enum PanicKind {
    Exec,
    Fetch,
    Publish { run: bool },
    RemoteProbe,
    RemoteFetchCompile,
    RemoteFetchRun,
}

impl<'e> PanicGuard<'e> {
    fn arm(job: &Job, events: &'e Sender<Event>) -> Self {
        let armed = match job {
            Job::Exec(job) => (job.unit, PanicKind::Exec),
            Job::Fetch { unit, .. } => (*unit, PanicKind::Fetch),
            Job::Publish { unit, work, .. } => (
                *unit,
                PanicKind::Publish {
                    run: matches!(work, PublishWork::Run { .. }),
                },
            ),
            Job::RemoteProbe { unit, .. } => (*unit, PanicKind::RemoteProbe),
            Job::RemoteFetchCompile { unit, .. } => (*unit, PanicKind::RemoteFetchCompile),
            Job::RemoteFetchRun { unit, .. } => (*unit, PanicKind::RemoteFetchRun),
        };
        PanicGuard {
            events,
            armed: Some(armed),
        }
    }

    fn disarm(&mut self) {
        self.armed = None;
    }
}

impl Drop for PanicGuard<'_> {
    fn drop(&mut self) {
        let Some((unit, kind)) = self.armed.take() else {
            return;
        };
        let error = Error::invariant("engine.worker_panic", "a worker thread panicked");
        let _ = self.events.send(match kind {
            PanicKind::Exec => Event::Finished {
                unit,
                t0: Vec::new(),
                looks: Arc::default(),
                result: Box::new(Err(error)),
                ranks: Vec::new(),
            },
            PanicKind::Fetch => Event::Fetched {
                unit,
                result: Box::new(Err(error)),
            },
            PanicKind::Publish { run } => Event::Published {
                unit,
                run,
                result: Box::new(Err(error)),
                took_ms: 0,
                remote_push: None,
            },
            PanicKind::RemoteProbe => Event::RemoteProbed {
                unit,
                result: Box::new(Err(error)),
            },
            PanicKind::RemoteFetchCompile => Event::RemoteFetchedCompile {
                unit,
                result: Box::new(Err(error)),
            },
            PanicKind::RemoteFetchRun => Event::RemoteFetchedRun {
                unit,
                result: Box::new(Err(error)),
            },
        });
    }
}

enum PublishRemoteMeta {
    Compile {
        pre: String,
        key: String,
    },
    Run {
        bs_pre: String,
        out_dir: PathBuf,
        allowed: bool,
    },
}

fn push_shared_item(remote: &dyn RemoteSharedStore, item: SharedPushItem) -> Result<u64> {
    const MAX_BATCH: usize = 256;
    let blob_keys: Vec<BlobKey> = item.blobs.keys().cloned().collect();
    let mut missing_blobs = Vec::new();
    for chunk in blob_keys.chunks(MAX_BATCH) {
        missing_blobs.extend(remote.find_missing_blobs(chunk)?);
    }
    let mut bytes_up = 0u64;
    for key in missing_blobs {
        if let Some(path) = item.blobs.get(&key) {
            let bytes = std::fs::read(path).map_err(io("build.store_read"))?;
            remote.put_blob(&key, &bytes)?;
            bytes_up = bytes_up.saturating_add(bytes.len() as u64);
        }
    }
    if let Some((tree_hash, tree_bytes)) = item.tree {
        let missing_trees = remote.find_missing_trees(std::slice::from_ref(&tree_hash))?;
        if !missing_trees.is_empty() {
            remote.put_tree(&tree_hash, &tree_bytes)?;
            bytes_up = bytes_up.saturating_add(tree_bytes.len() as u64);
        }
    }
    let env_len = serde_json::to_vec(&item.envelope)
        .map(|v| v.len() as u64)
        .unwrap_or(0);
    remote.put_shared(&item.envelope)?;
    bytes_up = bytes_up.saturating_add(env_len);
    Ok(bytes_up)
}

#[allow(clippy::too_many_arguments)]
fn run_job(
    job: Job,
    host: &Host<'_>,
    sched: &Scheduler<'_>,
    store: &Store,
    remote: Option<&dyn RemoteSharedStore>,
    home_root: &Path,
    vendor_dir: &Path,
    workspace_root: &Path,
    events: &Sender<Event>,
    cancel: &xqua_build::CancelToken,
    session: &str,
    checkout: &str,
    clocks: &WorkerClocks<'_>,
    floor: &xqua_os::RankFloor,
) -> Event {
    match job {
        Job::Exec(job) => {
            #[cfg(feature = "test-hooks")]
            test_worker_panic(&job.spec);
            let mut t0 = Vec::new();
            let touched = [
                Some(clock::touch_in(clocks.worktree, &clocks.name)),
                clocks
                    .ws_worktree
                    .map(|dir| clock::touch_in(dir, &clocks.name)),
                Some(clock::touch(&clocks.store)),
            ];
            for sentinel in touched.into_iter().flatten() {
                if let Ok(sentinel) = sentinel
                    && !t0.iter().any(|s: &Sentinel| s.dev == sentinel.dev)
                {
                    t0.push(sentinel);
                }
            }
            let clocks: Vec<FsClock> = t0.iter().copied().map(FsClock::from).collect();
            let young = job.known_inputs.into_iter().filter(|path| {
                let stat = clock::stat(path).ok().flatten();
                stat.is_some_and(|stat| window_racy(&stat, &t0))
            });
            let mut looks = Arc::new(Looks::take(clocks, young).with_crates(job.crate_looks));
            let sink = EngineSink {
                unit: job.unit,
                tx: events.clone(),
                buf: Vec::new(),
                watching: job.pipelined,
            };
            let request = RunRequest {
                spec: job.spec,
                workdir: job.workdir,
                session: session.to_string(),
                checkout: checkout.to_string(),
                no_cache: true,
                cancel: Some(cancel.clone()),
                slot_wait: SlotWait::UntilCancelled,
                base_env: job.base_env,
                scratch: job.scratch,
                inherit: job.inherit,
                sandbox: Some(job.sandbox),
                sink: Box::new(sink),
                read_patch: job.read_patch,
                read_patch_allowed_ro: job.read_patch_allowed_ro,
                read_patch_root: job.read_patch_root,
                crate_reads: job.crate_reads,
                staged_snapshots: None,
                looks: Some(Arc::clone(&looks)),
            };
            let outcome = if job.local {
                sched.execute_local_with_trace_skip_dirs(
                    request,
                    job.trace_skip_dir,
                    job.trace_skip_dir_extra,
                )
            } else {
                sched.execute(request)
            };
            if matches!(outcome, Ok(Outcome::Replayed(_))) {
                // Another process ran it, and may have started before the clock.
                t0.clear();
                looks = Arc::default();
            }
            let result = outcome.map(|outcome| outcome.record().clone());
            for dir in &job.temporary {
                let _ = remove_dir(dir);
            }
            drop(job.scratch_claim);
            Event::Finished {
                unit: job.unit,
                t0,
                looks,
                result: Box::new(result),
                ranks: floor.taken(),
            }
        }
        Job::Fetch { unit, entry, dest } => Event::Fetched {
            unit,
            result: Box::new(store.fetch(host.fs, &entry, &dest)),
        },
        Job::Publish { unit, claim, work } => {
            #[cfg(feature = "test-hooks")]
            test_publish_hold();
            let started_ns = host.clock.mono_ns();
            let meta = match &work {
                PublishWork::Compile { entry, .. } => PublishRemoteMeta::Compile {
                    pre: entry.pre.clone(),
                    key: entry.key.clone(),
                },
                PublishWork::Run {
                    entry,
                    out_dir,
                    remote_push,
                    ..
                } => PublishRemoteMeta::Run {
                    bs_pre: entry.bs_pre.clone(),
                    out_dir: out_dir.clone(),
                    allowed: *remote_push,
                },
            };
            let (run, result) = match work {
                PublishWork::Compile { entry, srcs } => (
                    false,
                    store.publish_compile(host, claim.as_ref(), *entry, &srcs),
                ),
                PublishWork::Run {
                    entry,
                    directives,
                    out_dir,
                    ..
                } => (
                    true,
                    store.publish_run(host, claim.as_ref(), *entry, &directives, &out_dir),
                ),
            };
            let took_ms = ms_since(host, started_ns);
            // The requester's claim descriptor is released only now, before remote push.
            drop(claim);
            let remote_push = if matches!(result, Ok(Published::New))
                && let Some(remote) = remote
                && remote.can_write()
            {
                match meta {
                    PublishRemoteMeta::Compile { pre, key } => {
                        match store.compile_push_item(&pre, &key) {
                            Ok(Some(item)) => Some(push_shared_item(remote, item)),
                            Ok(None) => None,
                            Err(err) => Some(Err(err)),
                        }
                    }
                    PublishRemoteMeta::Run {
                        bs_pre,
                        out_dir,
                        allowed: true,
                    } => {
                        let store_runs = store.root().join("r");
                        let forbidden: [&Path; 4] =
                            [home_root, &store_runs, vendor_dir, workspace_root];
                        match store.run_push_item(&bs_pre, &out_dir, &forbidden) {
                            Ok(Some(item)) => Some(push_shared_item(remote, item)),
                            Ok(None) => None,
                            Err(err) => Some(Err(err)),
                        }
                    }
                    PublishRemoteMeta::Run { allowed: false, .. } => None,
                }
            } else {
                None
            };
            Event::Published {
                unit,
                run,
                result: Box::new(result),
                took_ms,
                remote_push,
            }
        }
        Job::RemoteProbe { unit, kind, pre } => {
            let result = (|| -> Result<Vec<(RemoteSharedEnvelope, Entry)>> {
                let Some(remote) = remote else {
                    return Ok(Vec::new());
                };
                let rkind = match kind {
                    Kind::Compile => RemoteSharedKind::Compile,
                    Kind::Run => RemoteSharedKind::Run,
                };
                let keys = remote.list_shared(rkind, &pre)?;
                let mut candidates = Vec::new();
                for key in keys {
                    let Some(env) = remote.get_shared(rkind, &pre, &key)? else {
                        continue;
                    };
                    verify_remote_shared_envelope(&env, rkind, &pre, &key)?;
                    let entry = match kind {
                        Kind::Compile => {
                            let ce: CompileEntry = serde_json::from_value(env.entry.clone())
                                .map_err(|e| {
                                    Error::invariant(
                                        "remote.corrupt",
                                        format!("invalid remote compile entry: {e}"),
                                    )
                                })?;
                            if ce.v != 1 || ce.kind != "compile" || ce.pre != pre || ce.key != key {
                                return Err(Error::invariant(
                                    "remote.corrupt",
                                    "remote compile entry key/pre mismatch",
                                ));
                            }
                            Entry::Compile(Box::new(ce))
                        }
                        Kind::Run => {
                            let re: RunEntry =
                                serde_json::from_value(env.entry.clone()).map_err(|e| {
                                    Error::invariant(
                                        "remote.corrupt",
                                        format!("invalid remote run entry: {e}"),
                                    )
                                })?;
                            if re.v != 1 || re.kind != "run" || re.bs_pre != pre || re.key != key {
                                return Err(Error::invariant(
                                    "remote.corrupt",
                                    "remote run entry key/pre mismatch",
                                ));
                            }
                            Entry::Run(Box::new(re))
                        }
                    };
                    candidates.push((env, entry));
                }
                Ok(candidates)
            })();
            Event::RemoteProbed {
                unit,
                result: Box::new(result),
            }
        }
        Job::RemoteFetchCompile { unit, entry, dest } => {
            let result = (|| -> Result<(Published, u64, Option<Corrupt>)> {
                let remote = remote.ok_or_else(|| {
                    Error::invariant("engine.remote_missing", "remote store missing during fetch")
                })?;
                let entry_clone = (*entry).clone();
                let (published, bytes_down) =
                    store.stage_and_publish_remote_compile(host, remote, *entry)?;
                let corrupt = match published {
                    Published::New | Published::Discarded | Published::Traced => {
                        store.fetch(host.fs, &entry_clone, &dest)?
                    }
                    Published::Divergent { .. } => None,
                };
                Ok((published, bytes_down, corrupt))
            })();
            Event::RemoteFetchedCompile {
                unit,
                result: Box::new(result),
            }
        }
        Job::RemoteFetchRun {
            unit,
            claim,
            entry,
            out_dir_tree,
            pkg_name,
        } => {
            let result = (|| -> Result<(Published, u64)> {
                let remote = remote.ok_or_else(|| {
                    Error::invariant("engine.remote_missing", "remote store missing during fetch")
                })?;
                store.stage_and_publish_remote_run(
                    host,
                    &claim,
                    remote,
                    *entry,
                    &out_dir_tree,
                    &pkg_name,
                )
            })();
            drop(claim);
            Event::RemoteFetchedRun {
                unit,
                result: Box::new(result),
            }
        }
    }
}

/// Test hook: panic in the worker about to execute a unit whose argv
/// contains `XQUA_TEST_WORKER_PANIC`. Compiled only with `test-hooks`.
#[cfg(feature = "test-hooks")]
fn test_worker_panic(spec: &ActionSpec) {
    if std::env::var("XQUA_TEST_HOOKS").ok().as_deref() == Some("1")
        && let Ok(needle) = std::env::var("XQUA_TEST_WORKER_PANIC")
        && spec.argv.iter().any(|arg| arg.contains(&needle))
    {
        panic!("XQUA_TEST_WORKER_PANIC");
    }
}

/// Test hook: while `XQUA_TEST_PUBLISH_HOLD` names a file that exists, no publication
/// starts. The file `<name>.held` says that one waits.
#[cfg(feature = "test-hooks")]
fn test_publish_hold() {
    if std::env::var("XQUA_TEST_HOOKS").ok().as_deref() == Some("1")
        && let Some(hold) = std::env::var_os("XQUA_TEST_PUBLISH_HOLD").map(PathBuf::from)
        && hold.exists()
    {
        let _ = std::fs::write(hold.with_extension("held"), "");
        while hold.exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Longest path from each unit to a root, for the ready-queue order.
fn remaining_path(graph: &UnitGraph) -> Vec<usize> {
    let mut longest = vec![0usize; graph.units.len()];
    for &unit in graph.order.iter().rev() {
        for dep in &graph.units[unit].deps {
            longest[dep.unit] = longest[dep.unit].max(longest[unit] + 1);
        }
    }
    longest
}

/// The key of a local result: its own key, the digests of its outputs, and the keys of
/// the local results right below it, which cover those further down.
fn local_key(key: &str, bytes: &[Option<String>; 2], below: &BTreeSet<&str>) -> String {
    let fields = [key.as_bytes(), &keys::canon(bytes), &keys::canon(below)];
    keys::key(keys::LOCAL_KEY, &fields)
}

impl Coordinator<'_> {
    fn graph(&self) -> &UnitGraph {
        &self.plan.graph
    }

    fn emit_unit_start(&mut self, unit: usize) {
        let graph = &self.plan.graph;
        let u = &graph.units[unit];
        let manifest = &graph.packages[u.key.pkg].manifest;
        let version = manifest.version.to_string();
        let target_kind = unit_target_kind(graph, unit);
        let display = UnitDisplay {
            name: &manifest.name,
            version: &version,
            target_kind: &target_kind,
            host_only: u.host_only,
            mode: u.key.mode,
        };
        let total = self.states.len();
        self.progress.on_unit_start(self.completed, total, display);
    }

    fn emit_unit_finish(&mut self, unit: usize, outcome: UnitOutcome<'_>, duration_ms: u64) {
        let graph = &self.plan.graph;
        let u = &graph.units[unit];
        let manifest = &graph.packages[u.key.pkg].manifest;
        let version = manifest.version.to_string();
        let target_kind = unit_target_kind(graph, unit);
        let display = UnitDisplay {
            name: &manifest.name,
            version: &version,
            target_kind: &target_kind,
            host_only: u.host_only,
            mode: u.key.mode,
        };
        let total = self.states.len();
        self.progress
            .on_unit_finish(self.completed, total, display, outcome, duration_ms);
    }

    fn take_elapsed_ms(&mut self, unit: usize) -> u64 {
        match self.dispatched_at_ns[unit].take() {
            Some(start_ns) => self.host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000,
            None => 0,
        }
    }

    fn set(&mut self, unit: usize, ev: Ev) -> Result<()> {
        let prev = self.states[unit];
        let next = transition(prev, ev)?;
        self.states[unit] = next;
        if !is_terminal(prev) && is_terminal(next) {
            self.completed += 1;
        } else if is_terminal(prev) && !is_terminal(next) {
            self.completed = self.completed.saturating_sub(1);
        }
        match ev {
            Ev::ExitOk => {
                self.dispatched_at_ns[unit] = None;
                let ms = self.reports[unit].duration_ms;
                self.emit_unit_finish(unit, UnitOutcome::Ok, ms);
            }
            Ev::SharedHit => {
                let ms = self.take_elapsed_ms(unit);
                self.emit_unit_finish(unit, UnitOutcome::Cached, ms);
            }
            Ev::ClaimBusy => {
                self.dispatched_at_ns[unit] = None;
            }
            Ev::ExitFailed => {
                if let Some(ref sc) = self.stream_test_cancel {
                    sc.cancel();
                }
            }
            Ev::Cancel if matches!(prev, State::Running | State::MetaReady) => {
                let elapsed = self.take_elapsed_ms(unit);
                let ms = if self.reports[unit].action_key.is_some() {
                    self.reports[unit].duration_ms
                } else {
                    elapsed
                };
                self.emit_unit_finish(unit, UnitOutcome::Cancelled, ms);
            }
            _ => {}
        }
        if prev != State::Done && next == State::Done && self.stream_test_tx.is_some() {
            self.maybe_stream_test_unit(unit);
        }
        Ok(())
    }

    fn maybe_stream_test_unit(&mut self, unit: usize) {
        if self.failure.is_some() {
            return;
        }
        if !self.plan.graph.units[unit].root {
            return;
        }
        let target = self.plan.graph.units[unit].key.target;
        if !matches!(target, Target::LibTest | Target::BinTest(_)) {
            return;
        }
        let active_compile = self.capacity.live() > 0 || self.reports[unit].action_key.is_some();
        if !active_compile || !self.states.iter().any(|&s| !is_terminal(s)) {
            return;
        }
        self.send_stream_test_unit(unit);
    }

    fn send_stream_test_unit(&mut self, unit: usize) {
        if self.streamed_units[unit] || self.stream_test_tx.is_none() {
            return;
        }
        let is_local = self.local(unit);
        let accepts_local = is_local
            || (self.incremental.is_on()
                && self.marks.stands(incremental::Barrier::Reads)
                && self.origin.contains(&Origin::Local));
        let ready = test_run::StreamReadyUnit {
            unit,
            unit_key: self.key[unit].clone(),
            is_local,
            accepts_local,
            runs: self.directives.clone(),
            outs: self.run_out.clone(),
        };
        if let Some(ref tx) = self.stream_test_tx
            && tx.send(ready).is_ok()
        {
            self.streamed_units[unit] = true;
        }
    }

    /// The transitive lib units a unit compiles against.
    fn closure(&self, unit: usize) -> Vec<usize> {
        let graph = self.graph();
        let mut seen = BTreeSet::new();
        let mut stack: Vec<usize> = graph.units[unit]
            .deps
            .iter()
            .filter(|d| d.extern_name.is_some())
            .map(|d| d.unit)
            .collect();
        while let Some(next) = stack.pop() {
            if !seen.insert(next) {
                continue;
            }
            for dep in &graph.units[next].deps {
                if dep.extern_name.is_some() {
                    stack.push(dep.unit);
                }
            }
        }
        seen.into_iter().collect()
    }

    /// True when every producer is far enough along for `unit` to start.
    fn producers_ready(&self, unit: usize) -> bool {
        let graph = self.graph();
        let u = &graph.units[unit];
        let link = rustc_args::links(graph, unit);
        for dep in &u.deps {
            let state = self.states[dep.unit];
            let wait_done_for_outline = !self.gate
                && matches!(self.plan.args.mode, Mode::Check | Mode::Clippy)
                && graph.pkg(dep.unit).registry.is_none();
            let ok = if !wait_done_for_outline
                && dep.extern_name.is_some()
                && !link
                && rustc_args::uses_rmeta(graph, unit, dep.unit)
            {
                matches!(state, State::MetaReady | State::Done)
            } else {
                state == State::Done
            };
            if !ok {
                return false;
            }
        }
        if link {
            return self
                .closure(unit)
                .iter()
                .all(|&d| self.states[d] == State::Done);
        }
        true
    }

    fn drive(
        &mut self,
        jobs: &Sender<Job>,
        events: &Receiver<Event>,
        cancel: &xqua_build::CancelToken,
        ensure: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        let n = self.states.len();
        loop {
            if xqua_os::termination_requested() && !cancel.is_cancelled() {
                cancel.cancel();
            }
            if cancel.is_cancelled() && self.failure.is_none() {
                self.failure = Some((130, "cancelled", None));
            }
            if self.failure.is_some() {
                let peer = if cancel.is_cancelled() {
                    Ev::Cancel
                } else {
                    Ev::PeerFailed
                };
                for unit in 0..n {
                    if matches!(
                        self.states[unit],
                        State::Waiting | State::Ready | State::Deferred
                    ) {
                        self.set(unit, peer)?;
                        self.deferred[unit] = None;
                    }
                }
            }
            // Deferred units whose backoff elapsed rejoin the ready queue.
            let now = self.host.clock.mono_ns();
            for unit in 0..n {
                if self.states[unit] == State::Deferred
                    && self.deferred[unit].is_some_and(|d| d.until_ns <= now)
                {
                    self.set(unit, Ev::BackoffElapsed)?;
                }
            }
            // Promote and decide freshness in order until nothing moves.
            let mut moved = true;
            while moved && self.failure.is_none() {
                moved = false;
                for position in 0..self.graph().order.len() {
                    let unit = self.graph().order[position];
                    if self.states[unit] == State::Waiting && self.producers_ready(unit) {
                        self.set(unit, Ev::ProducersReady)?;
                        self.prepare_unit(unit)?;
                        if self.failure.is_some() {
                            break;
                        }
                        match self.check_fresh(unit)? {
                            Freshness::Fresh => {
                                self.set(unit, Ev::SlotMatches)?;
                                moved = true;
                            }
                            Freshness::Stale(reason) => {
                                if self.why_rerun {
                                    self.reports[unit].rerun_reason = Some(reason);
                                }
                            }
                        }
                    }
                }
            }
            // Dispatch ready units, longest remaining path first.
            let mut progressed = false;
            if self.failure.is_none() {
                let mut ready: Vec<usize> =
                    (0..n).filter(|&u| self.states[u] == State::Ready).collect();
                ready.sort_by(|&a, &b| {
                    self.remaining[b].cmp(&self.remaining[a]).then_with(|| {
                        self.graph().units[a]
                            .metadata
                            .cmp(&self.graph().units[b].metadata)
                    })
                });
                for unit in ready {
                    if self.dispatch_full() {
                        break;
                    }
                    // A shared unit looks the store up first: a poisoned,
                    // local, or other-key pre falls back to its checkout and
                    // may then be fresh there.
                    let mut lookup = None;
                    if self.placement[unit] == Some(Placement::Shared) {
                        match self.lookup(unit)? {
                            Lookup::Poisoned => self.fall_back(unit, FallbackWhy::Poisoned)?,
                            Lookup::Local => self.fall_back(unit, FallbackWhy::Local)?,
                            Lookup::OtherKey => self.fall_back(unit, FallbackWhy::OtherKey)?,
                            found => lookup = Some(found),
                        }
                        let unpublishable = matches!(lookup, Some(Lookup::Miss))
                            && self.stays_local_without_trace();
                        if unpublishable {
                            self.fall_back(unit, FallbackWhy::ReadPatchOff)?;
                        }
                        if lookup.is_none() || unpublishable {
                            match self.check_fresh(unit)? {
                                Freshness::Fresh => {
                                    if self.why_rerun {
                                        self.reports[unit].rerun_reason = None;
                                    }
                                    self.set(unit, Ev::SlotMatches)?;
                                    progressed = true;
                                    continue;
                                }
                                Freshness::Stale(reason) => {
                                    if self.why_rerun {
                                        self.reports[unit].rerun_reason = Some(reason);
                                    }
                                }
                            }
                        }
                        if unpublishable {
                            // Another machine can still have a result.
                            self.prepare_unit(unit)?;
                        }
                    }
                    if self.promote_outline_deps(unit)? {
                        progressed = true;
                        continue;
                    }
                    self.host.barrier()?;
                    let Some(grant) = self.capacity.try_grant().map_err(io("engine.jobserver"))?
                    else {
                        break;
                    };
                    if self.grants[unit].replace(grant).is_some() {
                        return Err(Error::invariant(
                            "engine.grant_leak",
                            format!(
                                "{} was dispatched holding a grant",
                                self.graph().label(unit)
                            ),
                        ));
                    }
                    self.set(unit, Ev::Dispatched)?;
                    self.dispatched_at_ns[unit] = Some(self.host.clock.mono_ns());
                    let job = match lookup {
                        Some(Lookup::Miss)
                            if self.remote.as_ref().is_some_and(|r| r.can_read())
                                && !self.remote_probed[unit] =>
                        {
                            Some(Job::RemoteProbe {
                                unit,
                                kind: self.kind(unit),
                                pre: self.pre[unit].clone(),
                            })
                        }
                        Some(found) => self.resolve(unit, found)?,
                        None => Some(self.start(unit)?),
                    };
                    match job {
                        Some(job) => {
                            if matches!(job, Job::Exec(_)) {
                                self.emit_unit_start(unit);
                            }
                            ensure()?;
                            if jobs.send(job).is_err() {
                                return Err(Error::invariant(
                                    "engine.worker",
                                    "worker pool is gone",
                                ));
                            }
                        }
                        None => {
                            // Satisfied from the store, or deferred: the grant
                            // goes back at once.
                            self.end_dispatch(unit)?;
                            progressed = true;
                        }
                    }
                }
            }
            // A publication in flight still has an event to deliver.
            let idle = self.capacity.live() == 0 && self.publishing == 0;
            if idle
                && (0..n).all(|u| {
                    matches!(
                        self.states[u],
                        State::Done | State::Failed | State::Cancelled
                    )
                })
            {
                return Ok(());
            }
            if idle
                && !progressed
                && (0..n).all(|u| !matches!(self.states[u], State::Ready | State::Deferred))
            {
                if self.failure.is_some() {
                    continue;
                }
                return Err(Error::invariant(
                    "engine.invalid_transition",
                    "no unit can make progress",
                ));
            }
            if progressed {
                while let Ok(event) = events.try_recv() {
                    self.handle(event, jobs, ensure)?;
                }
                continue;
            }
            let idle_since = self.host.clock.mono_ns();
            let event = events.recv_timeout(Duration::from_millis(5));
            self.idle_ns += self.host.clock.mono_ns().saturating_sub(idle_since);
            match event {
                Ok(event) => self.handle(event, jobs, ensure)?,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(Error::invariant("engine.worker", "worker pool is gone"));
                }
            }
            while let Ok(event) = events.try_recv() {
                self.handle(event, jobs, ensure)?;
            }
        }
    }

    /// Whether the next unit has to wait. A worker that publishes cannot run a unit;
    /// threads that only publish can fall behind by two publications for each job.
    fn dispatch_full(&self) -> bool {
        let (live, jobs) = (self.capacity.live(), self.plan.jobs);
        if self.publications.is_some() {
            live >= jobs || self.publishing >= jobs.saturating_mul(2)
        } else {
            live + self.publishing >= jobs
        }
    }

    fn send(
        &mut self,
        jobs: &Sender<Job>,
        job: Job,
        ensure: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        ensure()?;
        jobs.send(job)
            .map_err(|_| Error::invariant("engine.worker", "worker pool is gone"))
    }

    /// A unit's dispatch ended: its grant goes back.
    fn end_dispatch(&mut self, unit: usize) -> Result<()> {
        let grant = self.grants[unit].take().ok_or_else(|| {
            Error::invariant(
                "engine.grant_leak",
                format!(
                    "{} ended a dispatch without a grant",
                    self.graph().label(unit)
                ),
            )
        })?;
        self.capacity
            .give_back(grant)
            .map_err(io("engine.jobserver"))
    }

    fn handle(
        &mut self,
        event: Event,
        jobs: &Sender<Job>,
        ensure: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        match event {
            Event::Meta(unit) => {
                if self.states[unit] != State::Running {
                    return self.set(unit, Ev::OtherArtifact);
                }
                let art = rustc_args::artifacts(self.graph(), &self.layout, unit);
                let rmeta = art
                    .rmeta
                    .as_deref()
                    .and_then(|p| self.stat.file(p).ok().flatten());
                match rmeta {
                    Some(hashed) => {
                        self.produced[unit] = Some(Produced {
                            rmeta: Some(hashed.blob),
                            link: None,
                        });
                        self.set(unit, Ev::RmetaArtifact)
                    }
                    None => self.set(unit, Ev::OtherArtifact),
                }
            }
            Event::Finished {
                unit,
                t0,
                looks,
                result,
                ranks,
            } => {
                self.worker_ranks.extend(ranks);
                self.end_dispatch(unit)?;
                #[cfg(feature = "test-hooks")]
                let result = self.fail_hook(unit, result)?;
                let record = match *result {
                    Ok(record) => record,
                    Err(error) if error.code == RUN_CANCELLED => {
                        self.claims[unit] = None;
                        self.set(unit, Ev::Cancel)?;
                        return Ok(());
                    }
                    Err(error) => {
                        self.claims[unit] = None;
                        if error.code == "readpatch.unsupported" {
                            self.observed_read_patch_backend = Some("unsupported".to_string());
                        } else if error.code == "readpatch.trace_failed" {
                            self.observed_read_patch_backend = Some("seccomp-trace-v1".to_string());
                        }
                        let code = error.code;
                        let kind = self.fail(
                            unit,
                            error.exit,
                            "exited",
                            Some(code.clone()),
                            UnitOutcome::FailedCode(&code),
                            None,
                        )?;
                        let label = self.graph().label(unit);
                        self.say(kind, format!("error[{code}]: {label}: {}", error.message));
                        return Ok(());
                    }
                };
                self.reports[unit].action_key = Some(record.key.clone());
                self.reports[unit].duration_ms = record.duration_ms;
                self.reports[unit].setup_ms = record.setup_ms;
                if !record.sandbox.is_empty() {
                    self.observed_sandbox = Some(record.sandbox.clone());
                }
                if self.graph().units[unit].key.target == Target::Run
                    && xqua_os::is_enforced_sandbox_label(&record.sandbox)
                {
                    self.reports[unit].sandbox_dropped_roots = self.dropped_ro_roots(unit);
                }
                if self.read_patch_mode == ReadPatchMode::Off {
                    self.reports[unit].read_patch_status = "off".to_string();
                    self.reports[unit].read_patch_entries = 0;
                } else if self.unit_needs_trace(unit) {
                    self.reports[unit].read_patch_status = record.read_patch_status.clone();
                    self.reports[unit].read_patch_entries = record.read_patch_entries;
                    self.reports[unit].trace_stops = Some(record.trace_stops);
                    if !record.read_patch_backend.is_empty() {
                        self.observed_read_patch_backend = Some(record.read_patch_backend.clone());
                    }
                }
                match record.outcome {
                    ProcessOutcome::Exited { exit: 0 } => {
                        let started_ns = self.host.clock.mono_ns();
                        let publication = match self.finish_ok(unit, &record, &t0, &looks) {
                            // Reading what an incremental compile left can fail because
                            // of its folder.
                            Err(error) if self.incr[unit] && self.running(unit) => {
                                self.claims[unit] = None;
                                let code = error.code;
                                let kind = self.fail(
                                    unit,
                                    error.exit,
                                    "exited",
                                    Some(code.clone()),
                                    UnitOutcome::FailedCode(&code),
                                    Some(record.duration_ms),
                                )?;
                                let label = self.graph().label(unit);
                                let line = format!("error[{code}]: {label}: {}", error.message);
                                self.say(kind, line);
                                None
                            }
                            finished => finished?,
                        };
                        self.reports[unit].finish_ms = ms_since(self.host, started_ns);
                        if let Some(job) = publication {
                            self.publishing += 1;
                            match self.publications.clone() {
                                Some(queue) => {
                                    ensure()?;
                                    let run = self.graph().units[unit].key.target == Target::Run;
                                    queue.push(run, job);
                                }
                                None => self.send(jobs, job, ensure)?,
                            }
                        }
                        Ok(())
                    }
                    ProcessOutcome::Cancelled => {
                        self.claims[unit] = None;
                        self.set(unit, Ev::Cancel)?;
                        if self.failure.is_none() {
                            self.failure = Some((130, "cancelled", None));
                        }
                        Ok(())
                    }
                    outcome => {
                        self.claims[unit] = None;
                        // Without an incremental attempt nobody asks, and nothing is read.
                        let blamed = self.local(unit)
                            && self.kind(unit) == Kind::Compile
                            && !self.uses_local_code(unit)
                            && incremental::blames_source(
                                &outcome,
                                &String::from_utf8_lossy(&self.blob(&record.stderr_blob)),
                            );
                        let kind = if blamed {
                            FailureKind::Source
                        } else {
                            self.failure_kind(unit, false)
                        };
                        let (exit, state, unit_outcome) = match outcome {
                            ProcessOutcome::Signaled { signal } => {
                                (128 + signal, "signaled", UnitOutcome::FailedSignal(signal))
                            }
                            ProcessOutcome::Cancelled => (130, "cancelled", UnitOutcome::Cancelled),
                            ProcessOutcome::Exited { exit } => {
                                (101, "exited", UnitOutcome::FailedExit(exit))
                            }
                        };
                        let ms = Some(record.duration_ms);
                        self.fail_as(kind, unit, exit, state, None, unit_outcome, ms)?;
                        if matches!(kind, FailureKind::Suspect(_)) {
                            self.held_output.push(Held::Output(unit, Box::new(record)));
                        } else {
                            self.print_output(unit, &record, true);
                        }
                        for root in self.reports[unit].sandbox_dropped_roots.clone() {
                            let line = format!(
                                "note: {}: the sandbox denies {} (from {}) because {}; move it elsewhere if the script needs it",
                                self.reports[unit].unit,
                                root.path.display(),
                                root.variable,
                                root.reason.describe(),
                            );
                            self.say(kind, line);
                        }
                        Ok(())
                    }
                }
            }
            Event::Fetched { unit, result } => {
                let entry = self.fetching[unit].take();
                match (*result, entry) {
                    (Ok(None), Some(entry)) => {
                        self.end_dispatch(unit)?;
                        self.compile_hit(unit, &entry)
                    }
                    (Ok(Some(corrupt)), entry) => {
                        // The unit keeps its worker slot and executes in its
                        // checkout instead.
                        let entry_key = entry.map(|e| e.key);
                        self.corrupt(unit, Kind::Compile, entry_key.as_deref(), &corrupt)?;
                        let job = self.job(unit)?;
                        self.dispatched_at_ns[unit] = Some(self.host.clock.mono_ns());
                        self.emit_unit_start(unit);
                        self.send(jobs, job, ensure)
                    }
                    (Ok(None), None) => Err(Error::invariant(
                        "engine.invalid_transition",
                        "fetched a unit with no entry",
                    )),
                    (Err(error), _) => {
                        self.end_dispatch(unit)?;
                        let code = error.code;
                        self.fail(
                            unit,
                            error.exit,
                            "exited",
                            Some(code.clone()),
                            UnitOutcome::FailedCode(&code),
                            None,
                        )?;
                        eprintln!(
                            "error[{}]: {}: {}",
                            code,
                            self.graph().label(unit),
                            error.message
                        );
                        Ok(())
                    }
                }
            }
            Event::Published {
                unit,
                run,
                result,
                took_ms,
                remote_push,
            } => {
                self.reports[unit].publish_ms = took_ms;
                self.publishing = self.publishing.checked_sub(1).ok_or_else(|| {
                    Error::invariant("engine.invalid_transition", "no publication was in flight")
                })?;
                let outcome = match *result {
                    Ok(outcome) => outcome,
                    Err(error) if error.code == RUN_CANCELLED => {
                        // A compile was finished for its readers before. A run is not:
                        // its slot needs the publication.
                        if run {
                            self.pending_slot[unit] = None;
                            self.set(unit, Ev::Cancel)?;
                        }
                        return Ok(());
                    }
                    Err(error) => {
                        let code = error.code;
                        if run {
                            let ms = self.reports[unit].duration_ms;
                            self.fail(
                                unit,
                                error.exit,
                                "exited",
                                Some(code.clone()),
                                UnitOutcome::FailedCode(&code),
                                Some(ms),
                            )?;
                            eprintln!(
                                "error[{}]: {}: {}",
                                code,
                                self.graph().label(unit),
                                error.message
                            );
                            return Ok(());
                        }
                        eprintln!(
                            "error[{}]: {}: {}",
                            code,
                            self.graph().label(unit),
                            error.message
                        );
                        if self.failure.is_none() {
                            self.failure = Some((error.exit, "exited", Some(code)));
                        }
                        return Ok(());
                    }
                };
                let name = match &outcome {
                    Published::New => "published",
                    Published::Discarded => "discarded",
                    Published::Traced => "traced",
                    Published::Divergent { ours, theirs } => {
                        self.notes.push(Note {
                            kind: "build.shared_divergent",
                            data: json!({
                                "pre": self.pre[unit],
                                "key": self.key[unit],
                                "unit": self.graph().label(unit),
                                "ours": ours,
                                "theirs": theirs,
                            }),
                        });
                        "divergent"
                    }
                };
                self.facts[unit].result = Some(name.to_string());
                if run {
                    match outcome {
                        Published::Divergent { .. } => self.unpublished[unit] = true,
                        _ => {
                            // A run's slot is written only after its meta/
                            // rename is durable.
                            if let Some(slot) = self.pending_slot[unit].take() {
                                self.write_slot(unit, &slot)?;
                            }
                        }
                    }
                }
                if let Some(push_res) = remote_push {
                    match push_res {
                        Ok(bytes_up) => {
                            if let Some(ref mut stats) = self.remote_stats {
                                stats.pushes += 1;
                                stats.bytes_up = stats.bytes_up.saturating_add(bytes_up);
                            }
                        }
                        Err(error) => {
                            if let Some(ref mut stats) = self.remote_stats {
                                stats.errors += 1;
                            }
                            let required = self.remote.as_ref().is_some_and(|r| r.is_required());
                            if required {
                                let code = error.code;
                                eprintln!(
                                    "error[{}]: {}: remote push failed: {}",
                                    code,
                                    self.graph().label(unit),
                                    error.message
                                );
                                if run {
                                    let ms = self.reports[unit].duration_ms;
                                    self.fail(
                                        unit,
                                        error.exit,
                                        "exited",
                                        Some(code.clone()),
                                        UnitOutcome::FailedCode(&code),
                                        Some(ms),
                                    )?;
                                } else if self.failure.is_none() {
                                    self.failure = Some((error.exit, "exited", Some(code)));
                                }
                                return Ok(());
                            }
                            eprintln!(
                                "warning[{}]: {}: remote push failed: {}",
                                error.code,
                                self.graph().label(unit),
                                error.message
                            );
                            self.notes.push(Note {
                                kind: "remote.push_failed",
                                data: json!({
                                    "unit": self.graph().label(unit),
                                    "code": error.code,
                                    "message": error.message,
                                }),
                            });
                        }
                    }
                }
                if run {
                    self.set(unit, Ev::ExitOk)?;
                }
                Ok(())
            }
            Event::RemoteProbed { unit, result } => {
                self.remote_probed[unit] = true;
                let candidates = match *result {
                    Ok(c) => c,
                    Err(error) => {
                        return self.handle_remote_error(unit, error, jobs, ensure);
                    }
                };
                let kind = self.kind(unit);
                let pre = self.pre[unit].clone();
                let dest = self.output_paths(unit);
                let profile_dir = self.plan.profile.dir().to_string();
                let meta16 = self.graph().units[unit].metadata.clone();
                let mut matched = None;
                for (env, entry) in candidates {
                    if self.store.poisoned_key(kind, &pre, entry.key()) {
                        continue;
                    }
                    let Ok((rekeyed, _, _)) = self.rekey(unit, &entry) else {
                        continue;
                    };
                    if rekeyed != entry.key() {
                        continue;
                    }
                    if self.shared_entry_reject(unit, &entry)?.is_some() {
                        continue;
                    }
                    match &entry {
                        Entry::Compile(ce) => {
                            let all_outputs = dest
                                .keys()
                                .filter(|k| k.as_str() != "diagnostics")
                                .all(|k| ce.outputs.contains_key(k));
                            if !all_outputs {
                                continue;
                            }
                        }
                        Entry::Run(re) => {
                            if env.out_dir_tree.is_empty()
                                || re.profile_dir != profile_dir
                                || re.meta16 != meta16
                            {
                                continue;
                            }
                        }
                    }
                    matched = Some((env, entry));
                    break;
                }
                let Some((env, entry)) = matched else {
                    let job = self.resolve(unit, Lookup::Miss)?;
                    return self.dispatch_resolved(unit, job, jobs, ensure);
                };
                match entry {
                    Entry::Compile(ce) => {
                        self.fetching[unit] = Some((*ce).clone());
                        self.send(
                            jobs,
                            Job::RemoteFetchCompile {
                                unit,
                                entry: ce,
                                dest,
                            },
                            ensure,
                        )
                    }
                    Entry::Run(re) => {
                        let now = self.host.clock.mono_ns();
                        let claim_key = self.claim_key(unit)?;
                        match self.store.try_claim_keyed(&claim_key)? {
                            Some(claim) => {
                                if let Some(defer) = self.deferred[unit].take() {
                                    self.facts[unit].claim_wait_ms =
                                        now.saturating_sub(defer.since_ns) / 1_000_000;
                                }
                                match self.lookup(unit)? {
                                    Lookup::Hit(local_entry) => {
                                        drop(claim);
                                        let job = self.hit(unit, local_entry)?;
                                        self.dispatch_resolved(unit, job, jobs, ensure)
                                    }
                                    Lookup::Miss => {
                                        let pkg_name = self.graph().pkg(unit).manifest.name.clone();
                                        self.remote_fetching_run[unit] = Some((*re).clone());
                                        self.send(
                                            jobs,
                                            Job::RemoteFetchRun {
                                                unit,
                                                claim,
                                                entry: re,
                                                out_dir_tree: env.out_dir_tree,
                                                pkg_name,
                                            },
                                            ensure,
                                        )
                                    }
                                    Lookup::Poisoned => {
                                        drop(claim);
                                        self.fall_back(unit, FallbackWhy::Poisoned)?;
                                        let job = self.job(unit)?;
                                        self.dispatch_resolved(unit, Some(job), jobs, ensure)
                                    }
                                    Lookup::Local => {
                                        drop(claim);
                                        self.fall_back(unit, FallbackWhy::Local)?;
                                        let job = self.job(unit)?;
                                        self.dispatch_resolved(unit, Some(job), jobs, ensure)
                                    }
                                    Lookup::OtherKey => {
                                        drop(claim);
                                        self.fall_back(unit, FallbackWhy::OtherKey)?;
                                        let job = self.job(unit)?;
                                        self.dispatch_resolved(unit, Some(job), jobs, ensure)
                                    }
                                }
                            }
                            None => {
                                self.remote_probed[unit] = false;
                                let job = self.defer_claim_busy(unit, now)?;
                                self.dispatch_resolved(unit, job, jobs, ensure)
                            }
                        }
                    }
                }
            }
            Event::RemoteFetchedCompile { unit, result } => {
                let entry = self.fetching[unit].take();
                match (*result, entry) {
                    (Ok((Published::Divergent { ours, theirs }, bytes_down, _)), Some(_)) => {
                        if let Some(ref mut stats) = self.remote_stats {
                            stats.bytes_down = stats.bytes_down.saturating_add(bytes_down);
                        }
                        self.notes.push(Note {
                            kind: "build.shared_divergent",
                            data: json!({
                                "pre": self.pre[unit],
                                "key": self.key[unit],
                                "unit": self.graph().label(unit),
                                "ours": ours,
                                "theirs": theirs,
                            }),
                        });
                        self.fall_back(unit, FallbackWhy::Poisoned)?;
                        let job = self.job(unit)?;
                        self.dispatch_resolved(unit, Some(job), jobs, ensure)
                    }
                    (Ok((_, bytes_down, None)), Some(entry)) => {
                        if let Some(ref mut stats) = self.remote_stats {
                            stats.hits += 1;
                            stats.bytes_down = stats.bytes_down.saturating_add(bytes_down);
                        }
                        self.reports[unit].remote_hit = true;
                        self.end_dispatch(unit)?;
                        self.compile_hit_with_source(unit, &entry, true)
                    }
                    (Ok((_, bytes_down, Some(corrupt))), entry) => {
                        if let Some(ref mut stats) = self.remote_stats {
                            stats.bytes_down = stats.bytes_down.saturating_add(bytes_down);
                        }
                        let entry_key = entry.map(|e| e.key);
                        self.corrupt(unit, Kind::Compile, entry_key.as_deref(), &corrupt)?;
                        let job = self.job(unit)?;
                        self.dispatched_at_ns[unit] = Some(self.host.clock.mono_ns());
                        self.emit_unit_start(unit);
                        self.send(jobs, job, ensure)
                    }
                    (Ok(_), None) => Err(Error::invariant(
                        "engine.invalid_transition",
                        "remote-fetched a compile unit with no entry",
                    )),
                    (Err(error), _) => self.handle_remote_error(unit, error, jobs, ensure),
                }
            }
            Event::RemoteFetchedRun { unit, result } => {
                let entry = self.remote_fetching_run[unit].take();
                match (*result, entry) {
                    (Ok((Published::Divergent { ours, theirs }, bytes_down)), Some(_)) => {
                        if let Some(ref mut stats) = self.remote_stats {
                            stats.bytes_down = stats.bytes_down.saturating_add(bytes_down);
                        }
                        self.notes.push(Note {
                            kind: "build.shared_divergent",
                            data: json!({
                                "pre": self.pre[unit],
                                "key": self.key[unit],
                                "unit": self.graph().label(unit),
                                "ours": ours,
                                "theirs": theirs,
                            }),
                        });
                        self.fall_back(unit, FallbackWhy::Poisoned)?;
                        let job = self.job(unit)?;
                        self.dispatch_resolved(unit, Some(job), jobs, ensure)
                    }
                    (Ok((_, bytes_down)), Some(entry)) => {
                        if let Some(ref mut stats) = self.remote_stats {
                            stats.hits += 1;
                            stats.bytes_down = stats.bytes_down.saturating_add(bytes_down);
                        }
                        self.reports[unit].remote_hit = true;
                        let job = self.run_hit_with_source(unit, entry, true)?;
                        self.dispatch_resolved(unit, job, jobs, ensure)
                    }
                    (Ok(_), None) => Err(Error::invariant(
                        "engine.invalid_transition",
                        "remote-fetched a run unit with no entry",
                    )),
                    (Err(error), _) => self.handle_remote_error(unit, error, jobs, ensure),
                }
            }
        }
    }

    fn observe_lockfile_reader(&mut self, unit: usize, patch: &ReadPatch) {
        let pkg_idx = self.graph().units[unit].key.pkg;
        let pkg = &self.graph().packages[pkg_idx];
        if pkg.registry.is_some() || self.plan.is_external_path_pkg(pkg_idx) {
            return;
        }
        if patch.entries.iter().any(|e| e.path() == "Cargo.lock") {
            self.lockfile_readers.insert(pkg.manifest.name.clone());
        }
    }

    fn unit_needs_trace(&self, unit: usize) -> bool {
        match self.read_patch_mode {
            ReadPatchMode::Off => false,
            ReadPatchMode::Require => true,
            ReadPatchMode::Auto => self.runs_script_or_macro(unit),
        }
    }

    fn runs_script_or_macro(&self, unit: usize) -> bool {
        let graph = self.graph();
        let mut closure = self.closure(unit).into_iter();
        graph.units[unit].key.target == Target::Run
            || closure.any(|dep| graph.pkg(dep).is_proc_macro())
    }

    /// Whether running `unit` executes code or a program that the project
    /// chooses: a build script, a proc macro, or a configured linker. Any extra
    /// flag counts, because it can name a program or a plugin too.
    fn runs_project_code(&self, unit: usize) -> bool {
        let graph = self.graph();
        let key = &graph.units[unit].key;
        self.runs_script_or_macro(unit)
            || !self.plan.rustflags_for(key.kind).is_empty()
            || !key.extra_rustc_args.is_empty()
            || (rustc_args::links(graph, unit)
                && (self.plan.linker_for(key.kind).is_some() || self.has_script_link_args(unit)))
    }

    /// Whether a build script adds an argument to the link command of `unit`.
    fn has_script_link_args(&self, unit: usize) -> bool {
        self.map.to_link[unit].iter().any(|&run| {
            self.directives[run].as_ref().is_some_and(|directives| {
                directives.link_args.iter().any(|(target, _)| {
                    rustc_args::link_arg_applies(self.graph(), unit, run, target)
                })
            })
        })
    }

    /// Whether a native run must not reuse outputs made under `label`, because
    /// project code ran for them with more rights than this run allows.
    fn sandbox_unenforced(&self, unit: usize, label: &str, network: bool) -> bool {
        self.plan.args.ceiling().is_some()
            && self.runs_project_code(unit)
            && !xqua_build::label_ok(
                label,
                network,
                &SandboxPolicy {
                    mode: self.sandbox_mode,
                    network: self.sandbox_network,
                    ..SandboxPolicy::default()
                },
            )
    }

    /// True for a registry unit that runs code of a crate (a build script, or a
    /// macro in its closure) without a trace. What it reads stays unknown, so
    /// its key contains the lock and it runs again after every lock edit.
    ///
    /// `ceiling: such code that lists `build/vendor/c`, or reads workspace files
    /// other than `Cargo.lock`, can replay stale, revisit: when that platform
    /// has a trace or denies the read`.
    fn lock_scoped(&mut self, unit: usize) -> bool {
        let graph = &self.plan.graph;
        graph.pkg(unit).registry.is_some()
            && !self.has_trace()
            && (graph.units[unit].key.target == Target::Run
                || self
                    .closure(unit)
                    .iter()
                    .any(|&dep| graph.pkg(dep).is_proc_macro()))
    }

    /// Whether units that need a trace get one.
    fn has_trace(&mut self) -> bool {
        match self.read_patch_mode {
            ReadPatchMode::Off => false,
            ReadPatchMode::Auto => self.read_patch_backend() == ReadPatchBackend::SeccompTraceV1,
            ReadPatchMode::Require => true,
        }
    }

    /// True for a compile unit without a trace that starts a program, or reads a
    /// file, which its rustflags or linker settings name and which can be one of
    /// the project. What such a program reads is not known,
    /// so the key contains the lock, as in [`Self::lock_scoped`].
    ///
    /// `ceiling: such a program that reads workspace files other than
    /// `Cargo.lock` can replay stale, and so can any use of a compiled one
    /// outside the project that `PATH` finds by name, revisit: when units that
    /// start one are traced`.
    fn links_with_project(&mut self, unit: usize, invocation: &Invocation) -> bool {
        if self.unit_needs_trace(unit) && self.has_trace() {
            return false;
        }
        let graph = self.graph();
        let key = &graph.units[unit].key;
        let rustflags = self.plan.rustflags_for(key.kind);
        let links = rustc_args::links(graph, unit);
        let mut named = flags::named_inputs(key.extra_rustc_args.iter().chain(rustflags), links);
        let env = |name: &str| {
            xqua_os::env_get(&invocation.env, name)
                .or_else(|| xqua_os::env_get(&self.plan.caller_env, name))
        };
        let path = xqua_os::env_get(&invocation.env, "PATH").unwrap_or_default();
        if links {
            match flags::effective_linker_arg(
                self.plan.linker_for(key.kind),
                rustflags,
                &key.extra_rustc_args,
            ) {
                Some(raw) => match resolve_explicit_linker(raw, path, &invocation.cwd) {
                    Some(linker) => named.paths.push(linker.to_string_lossy().into_owned()),
                    // rustc has this one.
                    None => named.unclear |= !["rust-lld", "rust-lld.exe"].contains(&raw),
                },
                None => named.programs.push("cc".to_string()),
            }
            for &run in &self.map.to_link[unit] {
                let Some(directives) = self.directives[run].as_ref() else {
                    continue;
                };
                let args = directives
                    .link_args
                    .iter()
                    .filter(|(target, _)| rustc_args::link_arg_applies(graph, unit, run, target));
                let args: Vec<&str> = args.map(|(_, arg)| arg.as_str()).collect();
                let mut by_script = flags::NamedInputs::default();
                flags::named_by_link_args(&args, &mut by_script);
                // The key has the content of an `OUT_DIR`.
                by_script
                    .paths
                    .retain(|path| !self.layout.is_artifact(path));
                by_script.dirs.retain(|dir| !self.layout.is_artifact(dir));
                named.paths.append(&mut by_script.paths);
                named.dirs.append(&mut by_script.dirs);
                named.programs.append(&mut by_script.programs);
                named.unclear |= by_script.unclear;
            }
            // Where the C compiler driver finds its programs, and what they load.
            for name in ["COMPILER_PATH", "GCC_EXEC_PREFIX", "LD_PRELOAD"] {
                let value = env(name).unwrap_or_default();
                let parts = value.split([':', ' ']).filter(|part| !part.is_empty());
                named.paths.extend(parts.map(str::to_string));
            }
            named.unclear |= env("CCC_OVERRIDE_OPTIONS").is_some();
        }
        if named == flags::NamedInputs::default() {
            return false;
        }
        let real = |path: &Path| {
            std::fs::canonicalize(invocation.cwd.join(path)).map(xqua_os::simplify_windows_verbatim)
        };
        let rustc = &self.plan.inputs.toolchain.rustc;
        let toolchain: Vec<PathBuf> = [
            Some(self.plan.sysroot.clone()),
            xqua_os::toolchain_root(rustc),
        ]
        .into_iter()
        .flatten()
        .filter_map(|root| real(&root).ok())
        .collect();
        let is_foreign = |path: &Path| {
            !xqua_build::is_immutable_system_tree(path)
                && !toolchain.iter().any(|root| path.starts_with(root))
        };
        let roots = [&self.plan.inputs.workspace_root, &self.plan.ctx.root];
        let in_project = |path: &Path| {
            roots.iter().any(|root| {
                lexical_clean(path).starts_with(root)
                    || real(root).is_ok_and(|root| path.starts_with(root))
            })
        };
        // Something in the project can have made these libraries from the lock.
        // Elsewhere they do not follow from it.
        let is_project_dir = |dir: &String| {
            let dir = invocation.cwd.join(dir);
            in_project(&dir) || real(&dir).is_ok_and(|dir| in_project(&dir))
        };
        // A name that is not on `PATH` is one that the driver finds next to
        // itself. One of the user outside of the project is no program of the
        // project, unless it is a script, which can be a wrapper that reads it.
        let is_project_program = |name: &String| {
            let found = std::env::split_paths(path)
                .map(|dir| invocation.cwd.join(dir).join(name))
                .find(|path| path.is_file());
            let Some(program) = found.and_then(|path| real(&path).ok()) else {
                return false;
            };
            is_foreign(&program) && (in_project(&program) || starts_script(&program))
        };
        named.unclear
            || named.programs.iter().any(is_project_program)
            || named.dirs.iter().any(is_project_dir)
            || !named
                .paths
                .iter()
                .all(|path| real(Path::new(path)).is_ok_and(|path| !is_foreign(&path)))
    }

    /// What a traced registry unit may read below the home; `None` for a
    /// workspace unit. Everything listed is covered by the unit's key: the
    /// crates by their ids, the `OUT_DIR`s by the digests of their runs, the
    /// artifacts by their digests. A directory that also holds something else
    /// must not be here, because its listing would change without the key.
    fn registry_reads(&self, unit: usize) -> Option<RegistryReads> {
        let graph = self.graph();
        let own = graph.pkg(unit).registry.as_ref()?;
        let mut units = vec![unit];
        let mut runs: BTreeSet<usize> = graph.own_run(unit).into_iter().collect();
        if graph.units[unit].key.target == Target::Run {
            let mut stack = vec![unit];
            while let Some(run) = stack.pop() {
                if !runs.insert(run) {
                    continue;
                }
                units.push(run);
                units.extend(self.closure(graph.script_compile(run)));
                stack.extend(graph.links_providers(run));
            }
        } else {
            units.extend(self.closure(unit));
        }
        runs.extend(units.iter().filter_map(|&dep| graph.own_run(dep)));
        let mut crates = CrateReads {
            root: self.plan.inputs.crates.root().to_path_buf(),
            ids: BTreeSet::from([own.crate_id.as_str().to_string()]),
            unit: None,
        };
        crates.ids.extend(
            units
                .iter()
                .filter_map(|&dep| graph.pkg(dep).registry.as_ref())
                .map(|registry| registry.crate_id.as_str().to_string()),
        );
        let mut allowed = vec![self.layout.engine_dir.join("jobserver.fifo")];
        let mut outputs = None;
        if graph.units[unit].key.target == Target::Run {
            // The binary under its own name and under the one it runs by.
            let compile = graph.script_compile(unit);
            allowed.extend(rustc_args::artifacts(graph, &self.layout, compile).link);
            allowed.push(rustc_args::script_bin(graph, &self.layout, compile));
        } else {
            allowed.push(self.links_dir(unit));
            allowed.extend(self.closure_files(unit));
            let out_dir = rustc_args::artifacts(graph, &self.layout, unit).out_dir;
            let extra = &graph.units[unit].extra;
            outputs = Some((out_dir, format!("{}-{extra}", graph.crate_name(unit))));
        }
        allowed.extend(
            runs.iter()
                .map(|&run| self.run_out[run].clone())
                .filter(|out| !out.as_os_str().is_empty()),
        );
        let mut search_dirs = Vec::new();
        if let Some(invocation) = &self.invocations[unit] {
            let var = rustc_args::dylib_path_envvar();
            search_dirs.extend(
                xqua_os::env_get(&invocation.env, var)
                    .into_iter()
                    .flat_map(std::env::split_paths),
            );
        }
        crates.unit = Some(RegistryUnitReads {
            search_dirs,
            outputs,
        });
        Some(RegistryReads { crates, allowed })
    }

    /// The artifacts of its closure that a compile unit reads.
    fn closure_files(&self, unit: usize) -> impl Iterator<Item = PathBuf> + '_ {
        self.closure(unit)
            .into_iter()
            .filter_map(move |dep| rustc_args::dep_file(self.graph(), &self.layout, unit, dep))
    }

    /// The `-L dependency` directory of one traced registry unit. It lasts as
    /// long as its compiler.
    fn links_dir(&self, unit: usize) -> PathBuf {
        let graph = self.graph();
        let u = &graph.units[unit];
        self.layout.engine_dir.join("links").join(format!(
            "{}-{}-{}",
            graph.crate_name(unit),
            u.extra,
            u.key.mode.as_str()
        ))
    }

    /// Fill [`Self::links_dir`] with a link to every artifact of the closure
    /// and nothing else, so that a listing of it follows from the key.
    #[cfg(target_os = "linux")]
    fn make_links(&self, unit: usize) -> Result<HeldDir> {
        let failed = io("engine.links_dir");
        let dir = self.links_dir(unit);
        let root = self.require_owned(&dir)?;
        remove_dir(&dir).map_err(&failed)?;
        let held = HeldDir::create_below(root, &dir).map_err(&failed)?;
        for file in self.closure_files(unit) {
            if let Some(name) = file.file_name() {
                std::os::unix::fs::symlink(&file, dir.join(name)).map_err(&failed)?;
            }
        }
        Ok(held)
    }

    /// True when the crate of a registry unit, or one that gives it `DEP_*`
    /// values, was edited since it was verified.
    fn crate_changed(&self, unit: usize) -> bool {
        let graph = self.graph();
        let registry = |unit: usize| graph.pkg(unit).registry.as_ref();
        registry(unit).is_some()
            && std::iter::once(unit)
                .chain(graph.links_providers(unit))
                .filter_map(registry)
                .any(|registry| !self.crates.unchanged(&registry.crate_id))
    }

    fn unit_read_patch_root(&self, unit: usize) -> PathBuf {
        let pkg_idx = self.graph().units[unit].key.pkg;
        match &self.graph().packages[pkg_idx].registry {
            Some(reg) => reg.dir.clone(),
            None if self.plan.is_external_path_pkg(pkg_idx) => {
                self.graph().packages[pkg_idx].manifest.dir.clone()
            }
            None => self.plan.inputs.workspace_root.clone(),
        }
    }

    fn unit_shared_read_patch_root(&self, unit: usize) -> PathBuf {
        match &self.graph().pkg(unit).registry {
            Some(reg) => reg.dir.clone(),
            None => self.graph().pkg(unit).manifest.dir.clone(),
        }
    }

    fn unit_read_patch_allowed_ro(&self, unit: usize, is_run: bool) -> Vec<PathBuf> {
        let mut allowed = vec![self.plan.sysroot.clone()];
        match self.registry_reads(unit) {
            Some(reads) => allowed.extend(reads.allowed),
            None => allowed.extend([
                self.layout.engine_dir.clone(),
                self.store.root().join("r"),
                self.store.root().join("u"),
                self.plan.inputs.crates.root().to_path_buf(),
            ]),
        }
        allowed.extend(xqua_os::system_optional_ro(self.sandbox_network));
        if is_run || self.splice_dir[unit].is_some() {
            if is_run {
                allowed.push(self.run_out[unit].clone());
            }
            if let Some(dir) = &self.cc_bin_dir {
                allowed.push(dir.clone());
            }
            if let Some(exe) = &self.cc_xqua_exe {
                allowed.push(exe.clone());
            }
        }
        if !is_run && self.graph().pkg(unit).registry.is_none() {
            allowed.push(rustc_args::artifacts(self.graph(), &self.layout, unit).out_dir);
            if self.graph().is_integration_test(unit) {
                let tmp = self.plan.target_dir().join("tmp");
                if !tmp.starts_with(&self.plan.inputs.workspace_root) {
                    allowed.push(tmp);
                }
            }
        }
        if let Some(dir) = xqua_os::toolchain_root(&self.plan.inputs.toolchain.rustc) {
            allowed.push(dir);
        }
        if let Some(dir) = xqua_os::toolchain_link_root(&self.plan.inputs.toolchain.rustc) {
            allowed.push(dir);
        }
        allowed.push(self.plan.inputs.toolchain.rustc.clone());
        if let Some(driver) = &self.plan.clippy_driver {
            if let Some(dir) = xqua_os::toolchain_root(driver)
                && !allowed.contains(&dir)
            {
                allowed.push(dir);
            }
            if let Some(dir) = xqua_os::toolchain_link_root(driver)
                && !allowed.contains(&dir)
            {
                allowed.push(dir);
            }
            allowed.push(driver.clone());
        }
        // `rustc` (all modes) inspects virtual `/rustc/<commit>/...` and `/xq/...`
        // remap prefixes for stdlib/proc-macro/remapped spans; exempt them only
        // when no real directory or symlink exists at those paths on the host.
        if !is_run {
            let virtual_rustc = PathBuf::from("/rustc");
            if !virtual_rustc.exists() {
                allowed.push(virtual_rustc);
            }
            let virtual_xq = PathBuf::from("/xq");
            if std::fs::symlink_metadata(&virtual_xq).is_err() {
                allowed.push(virtual_xq);
            }
        }
        // `clippy-driver` walks upward from `CARGO_MANIFEST_DIR` to `/` probing
        // `.clippy.toml` and `clippy.toml`. Candidates inside `[pkg_dir ..= stop_root]`
        // are tracked by `CLIPPY_WRAPPER`, so start exemptions strictly above `stop_root`.
        if self.graph().units[unit].key.mode == UnitMode::Clippy {
            let pkg_dir = &self.graph().pkg(unit).manifest.dir;
            let ws_root = &self.plan.inputs.workspace_root;
            let ceiling = &self.plan.inputs.toolchain_ceiling;
            let stop_root = clippy_stop_root(pkg_dir, ws_root, ceiling);
            let canon_stop = xqua_os::simplify_windows_verbatim(
                self.host
                    .fs
                    .canonicalize(stop_root)
                    .unwrap_or_else(|_| stop_root.to_path_buf()),
            );
            let mut anc = canon_stop.parent();
            while let Some(dir) = anc {
                for name in [".clippy.toml", "clippy.toml"] {
                    let cand = dir.join(name);
                    if !cand.exists() {
                        allowed.push(cand);
                    }
                }
                anc = dir.parent();
            }
        }
        for root in self.external_ro_roots(unit, is_run).roots {
            if !allowed.contains(&root) {
                allowed.push(root);
            }
        }
        allowed
    }

    fn external_ro_roots(&self, unit: usize, is_run: bool) -> flags::ExternalRoots {
        let graph = self.graph();
        let u = &graph.units[unit];
        let linker_arg = if is_run {
            None
        } else {
            let explicit = flags::effective_linker_arg(
                self.plan.linker_for(u.key.kind),
                self.plan.rustflags_for(u.key.kind),
                &u.key.extra_rustc_args,
            );
            #[cfg(unix)]
            let explicit = explicit.or_else(|| rustc_args::links(graph, unit).then_some("cc"));
            explicit
        };
        let empty_env = BTreeMap::new();
        let cross_env = if is_run {
            &self.plan.flags.cross_script_env
        } else {
            &empty_env
        };
        let inv = self.invocations[unit].as_ref();
        let path_env = inv
            .and_then(|i| xqua_os::env_get(&i.env, "PATH"))
            .or_else(|| xqua_os::env_get(&self.plan.caller_env, "PATH"))
            .unwrap_or_default();
        let cwd = inv
            .map(|i| i.cwd.as_path())
            .unwrap_or(self.plan.inputs.workspace_root.as_path());
        flags::collect_safe_external_ro_roots(
            self.plan.ctx.purpose,
            linker_arg,
            cross_env,
            path_env,
            cwd,
            &self.home_root,
        )
    }

    /// Roots the caller's tool and SDK variables name that the sandbox kept
    /// closed to this build script, less those another rule opens anyway.
    fn dropped_ro_roots(&self, unit: usize) -> Vec<DroppedRoot> {
        let mut dropped = self.external_ro_roots(unit, true).dropped;
        if !dropped.is_empty() {
            let policy = self.unit_policy(unit, true);
            let open: Vec<PathBuf> = [policy.ro_paths, policy.rw_paths, policy.optional_ro_paths]
                .into_iter()
                .flatten()
                .filter_map(|path| std::fs::canonicalize(path).ok())
                .map(xqua_os::simplify_windows_verbatim)
                .collect();
            dropped.retain(|root| !open.iter().any(|path| root.path.starts_with(path)));
        }
        dropped
    }

    fn read_patch_backend(&mut self) -> ReadPatchBackend {
        if self.cached_read_patch_probe.is_none() {
            let probe = self.host.fs.read_patch_probe();
            if self.observed_read_patch_backend.is_none() {
                self.observed_read_patch_backend = Some(probe.backend.label().to_string());
            }
            self.cached_read_patch_probe = Some(probe);
        }
        self.cached_read_patch_probe
            .as_ref()
            .expect("cached probe")
            .backend
    }

    fn unit_git_config_paths(&self, unit: usize) -> Vec<String> {
        let mut env = self.plan.caller_env.clone();
        if let Some(inv) = &self.invocations[unit] {
            for (k, v) in &inv.env {
                xqua_os::env_upsert(&mut env, k, v.clone());
            }
        }
        xqua_build::user_git_config_paths(&env)
    }

    fn verify_patch(
        &mut self,
        unit: usize,
        root: &Path,
        patch: &ReadPatch,
    ) -> Result<ReadPatchVerification> {
        let policy = patch
            .is_root_bound()
            .then(|| self.unit_policy(unit, self.kind(unit) == Kind::Run));
        let git_configs = if patch.v >= xqua_build::READ_PATCH_GIT_CONFIG_VERSION {
            self.unit_git_config_paths(unit)
        } else {
            Vec::new()
        };
        let worktree_git_dirs = if patch.v >= xqua_build::READ_PATCH_GIT_CONFIG_VERSION {
            xqua_build::worktree_git_dirs(root)
        } else {
            Vec::new()
        };
        let graph = &self.plan.graph;
        let stat = std::cell::RefCell::new(&mut self.stat);
        let mut hash_file = |path: &Path| -> Result<Option<String>> {
            stat.borrow_mut()
                .file(path)
                .map(|opt| opt.map(|h| h.blob))
                .map_err(hash_error(graph, unit))
        };
        let mut hash_dir = |path: &Path| -> Result<Option<String>> {
            stat.borrow_mut()
                .dir_digest(path)
                .map_err(hash_error(graph, unit))
        };
        verify_read_patch_sandboxed(
            root,
            patch,
            UnitSandbox {
                label: &self.sandbox_label,
                policy: policy.as_ref(),
                git_configs: &git_configs,
                worktree_git_dirs: &worktree_git_dirs,
            },
            &mut hash_file,
            &mut hash_dir,
        )
    }

    fn verify_patch_freshness(
        &mut self,
        unit: usize,
        root: &Path,
        patch: &ReadPatch,
    ) -> Result<Freshness> {
        match self.verify_patch(unit, root, patch)? {
            ReadPatchVerification::Fresh => Ok(Freshness::Fresh),
            ReadPatchVerification::Stale { reason, path } => {
                let detail = match path {
                    Some(p) => format!("{reason}:{p}"),
                    None => reason,
                };
                Ok(Freshness::Stale(RerunReason {
                    code: "read_patch_stale".to_string(),
                    details: vec![detail],
                }))
            }
        }
    }

    fn check_slot_read_patch(&mut self, unit: usize, slot: &Slot) -> Result<Freshness> {
        if self.read_patch_mode == ReadPatchMode::Off {
            return Ok(Freshness::Fresh);
        }
        let needs_trace = self.unit_needs_trace(unit);
        match slot.read_patch_status.as_str() {
            "off" => Ok(Freshness::Stale(RerunReason {
                code: "read_patch_off".to_string(),
                details: Vec::new(),
            })),
            "truncated" => Ok(Freshness::Stale(RerunReason {
                code: "read_patch_truncated".to_string(),
                details: Vec::new(),
            })),
            "verified" => {
                let Some(patch) = &slot.read_patch else {
                    return Ok(Freshness::Stale(RerunReason {
                        code: "read_patch_stale".to_string(),
                        details: vec!["missing_patch".to_string()],
                    }));
                };
                let root = self.unit_read_patch_root(unit);
                self.verify_patch_freshness(unit, &root, patch)
            }
            "untraced" | "" => {
                if !needs_trace {
                    if let Some(patch) = &slot.read_patch {
                        let root = self.unit_read_patch_root(unit);
                        return self.verify_patch_freshness(unit, &root, patch);
                    }
                    return Ok(Freshness::Fresh);
                }
                let backend = self.read_patch_backend();
                match read_patch_status_allows_replay(
                    &slot.read_patch_status,
                    self.read_patch_mode,
                    backend,
                    false,
                ) {
                    ReplayPolicy::SkipPhase2 => Ok(Freshness::Fresh),
                    ReplayPolicy::MustReexecute => Ok(Freshness::Stale(RerunReason {
                        code: "read_patch_untraced".to_string(),
                        details: Vec::new(),
                    })),
                    ReplayPolicy::VerifyBlob => {
                        let Some(patch) = &slot.read_patch else {
                            return Ok(Freshness::Stale(RerunReason {
                                code: "read_patch_stale".to_string(),
                                details: vec!["missing_patch".to_string()],
                            }));
                        };
                        let root = self.unit_read_patch_root(unit);
                        self.verify_patch_freshness(unit, &root, patch)
                    }
                }
            }
            _ => Ok(Freshness::Stale(RerunReason {
                code: "read_patch_stale".to_string(),
                details: vec!["unknown_status".to_string()],
            })),
        }
    }

    fn shared_patch_reject(
        &mut self,
        unit: usize,
        patch: &ReadPatch,
    ) -> Result<Option<SharedReject>> {
        let mut root = self.unit_shared_read_patch_root(unit);
        let mut expanded = None;
        let pkg_idx = self.graph().units[unit].key.pkg;
        if self.graph().pkg(unit).registry.is_none() {
            if !self.plan.is_external_path_pkg(pkg_idx) {
                let ws_root = self.plan.inputs.workspace_root.clone();
                expanded = expand_pkg_patch_to_ws(patch, &root, &ws_root);
                if expanded.is_some() {
                    root = ws_root;
                }
            }
            if expanded.is_none()
                && let Some(entry) = patch.entries.iter().find(|e| e.path().starts_with("<WS>/"))
            {
                let path = Some(entry.path().to_string());
                return Ok(Some(SharedReject::new("outside_package", path)));
            }
        }
        let patch = expanded.as_ref().unwrap_or(patch);
        Ok(match self.verify_patch(unit, &root, patch)? {
            ReadPatchVerification::Fresh => None,
            ReadPatchVerification::Stale { reason, path } => Some(SharedReject { reason, path }),
        })
    }

    /// Why this run may not use `entry`, whose key already matches; `None`
    /// when its recorded reads are unchanged.
    fn shared_entry_reject(&mut self, unit: usize, entry: &Entry) -> Result<Option<SharedReject>> {
        let unusable = || Some(SharedReject::new("trace_unusable", None));
        // Facts of one machine are never published, so this entry is forged.
        if entry
            .read_patch()
            .is_some_and(|patch| !patch.is_shareable())
        {
            return Ok(unusable());
        }
        let (label, network) = entry.sandbox();
        if self.sandbox_unenforced(unit, label, network) {
            return Ok(Some(SharedReject::new("sandbox_unenforced", None)));
        }
        if self.read_patch_mode == ReadPatchMode::Off {
            return Ok(None);
        }
        let status = entry.read_patch_status();
        match (status, entry.read_patch()) {
            ("verified", Some(patch)) => self.shared_patch_reject(unit, patch),
            ("verified", None) => Ok(unusable()),
            ("untraced" | "", patch) => {
                if self.unit_needs_trace(unit) {
                    let backend = self.read_patch_backend();
                    match read_patch_status_allows_replay(
                        status,
                        self.read_patch_mode,
                        backend,
                        false,
                    ) {
                        ReplayPolicy::SkipPhase2 => return Ok(None),
                        ReplayPolicy::MustReexecute => {
                            return Ok(Some(SharedReject::new("untraced", None)));
                        }
                        ReplayPolicy::VerifyBlob if patch.is_none() => return Ok(unusable()),
                        ReplayPolicy::VerifyBlob => {}
                    }
                }
                match patch {
                    Some(patch) => self.shared_patch_reject(unit, patch),
                    None => Ok(None),
                }
            }
            _ => Ok(unusable()),
        }
    }

    /// Look a shared unit's pre up, re-keying each entry against current
    /// inputs and the unit's own environment, and verifying any recorded
    /// `ReadPatch` against `pkg_dir` / `vendor_pkg_dir` before fetch/hit.
    ///
    /// A compile entry refused only as `untraced` is a `Miss`: the unit
    /// executes traced under the shared key and its publication adds the trace,
    /// so later runs that need one reuse the entry.
    fn lookup(&mut self, unit: usize) -> Result<Lookup> {
        let kind = self.kind(unit);
        let pre = self.pre[unit].clone();
        let store = self.store;
        let mut changed = None;
        let mut found = store.lookup(kind, &pre, &mut |entry| {
            let (key, manifest, env_deps) = self.rekey(unit, entry)?;
            if key != entry.key() && changed.is_none() {
                changed = Some(SharedReject::changed(entry, &manifest, &env_deps));
            }
            Ok(key)
        })?;
        let reject = match &found {
            Lookup::Hit(entry) => self.shared_entry_reject(unit, entry)?,
            Lookup::Miss => changed,
            Lookup::OtherKey => {
                changed.or_else(|| Some(SharedReject::new("entry_unreadable", None)))
            }
            Lookup::Poisoned => Some(SharedReject::new("poisoned", None)),
            Lookup::Local => Some(SharedReject::new("local", None)),
        };
        if let (Lookup::Hit(_), Some(reject)) = (&found, &reject) {
            found = if kind == Kind::Compile && reject.reason == "untraced" {
                Lookup::Miss
            } else {
                Lookup::OtherKey
            };
        }
        self.facts[unit].lookup = Some(match (&found, &reject) {
            (Lookup::Hit(_), _) => "hit",
            (_, Some(_)) => "rejected",
            (_, None) => "miss",
        });
        self.facts[unit].reject = reject;
        Ok(found)
    }

    fn kind(&self, unit: usize) -> Kind {
        if self.graph().units[unit].key.target == Target::Run {
            Kind::Run
        } else {
            Kind::Compile
        }
    }

    /// An entry's key recomputed from its manifest names against current
    /// inputs and from its env-dep names against the unit's own map.
    #[allow(clippy::type_complexity)]
    fn rekey(
        &mut self,
        unit: usize,
        entry: &Entry,
    ) -> Result<(String, BTreeMap<String, String>, BTreeMap<String, String>)> {
        let mut manifest = BTreeMap::new();
        for name in entry.manifest().keys() {
            let digest = self.current(unit, name)?;
            manifest.insert(name.clone(), digest);
        }
        let env_deps: BTreeMap<String, String> = entry
            .env_deps()
            .keys()
            .map(|name| (name.clone(), self.env_value(unit, name)))
            .collect();
        let domain = match self.kind(unit) {
            Kind::Run => BS_KEY,
            Kind::Compile => RUSTC_KEY,
        };
        let key = keys::key(
            domain,
            &[
                self.pre[unit].as_bytes(),
                &keys::canon(&manifest),
                &keys::canon(&env_deps),
            ],
        );
        Ok((key, manifest, env_deps))
    }

    /// Re-prepare a portable unit as `Fallback`: checkout scope and paths,
    /// fixed environment kept.
    fn fall_back(&mut self, unit: usize, why: FallbackWhy) -> Result<()> {
        if matches!(why, FallbackWhy::Poisoned | FallbackWhy::Local) {
            self.facts[unit].result = Some(why.as_str().to_string());
        }
        self.claims[unit] = None;
        self.deferred[unit] = None;
        self.prepare_placed(unit, Some(why))
    }

    /// Poison a `(pre, key)` or `pre` after a destination or root failed its
    /// hash, and fall back.
    fn corrupt(
        &mut self,
        unit: usize,
        kind: Kind,
        entry_key: Option<&str>,
        corrupt: &Corrupt,
    ) -> Result<()> {
        let pre = self.pre[unit].clone();
        match entry_key {
            Some(key) => self.store.poison_key(kind, &pre, key)?,
            None => self.store.poison(kind, &pre)?,
        }
        self.notes.push(Note {
            kind: "build.shared_corrupt",
            data: json!({
                "pre": pre,
                "key": entry_key,
                "unit": self.graph().label(unit),
                "file": corrupt.file,
                "want": corrupt.want,
                "got": corrupt.got,
            }),
        });
        eprintln!(
            "warning: {}: shared store file {} is corrupt; building in this checkout",
            self.graph().label(unit),
            corrupt.file
        );
        self.facts[unit].result = Some("poisoned".to_string());
        self.fall_back(unit, FallbackWhy::Corrupt)
    }

    /// Whether units are not published to the shared store because their reads
    /// are not traced (`--read-patch off`). They run in the checkout, which can
    /// reuse the local slot on subsequent `--read-patch off` runs without
    /// polluting the shared store.
    fn stays_local_without_trace(&self) -> bool {
        self.read_patch_mode == ReadPatchMode::Off
    }

    fn claim_key(&mut self, unit: usize) -> Result<String> {
        if self.graph().pkg(unit).registry.is_some() || self.kind(unit) == Kind::Run {
            return Ok(self.pre[unit].clone());
        }
        let tree = self.package_tree(unit, &mut |_, _, _| {})?;
        let fp16 = tree.strip_prefix("t:").unwrap_or(&tree);
        let fp16 = &fp16[..16.min(fp16.len())];
        Ok(format!("{}-{fp16}", self.pre[unit]))
    }

    fn dispatch_resolved(
        &mut self,
        unit: usize,
        job: Option<Job>,
        jobs: &Sender<Job>,
        ensure: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        match job {
            Some(job) => {
                if matches!(job, Job::Exec(_)) {
                    self.emit_unit_start(unit);
                }
                self.send(jobs, job, ensure)
            }
            None => self.end_dispatch(unit),
        }
    }

    fn handle_remote_error(
        &mut self,
        unit: usize,
        error: Error,
        jobs: &Sender<Job>,
        ensure: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        if let Some(ref mut stats) = self.remote_stats {
            stats.errors += 1;
        }
        let required = self.remote.as_ref().is_some_and(|r| r.is_required());
        if required {
            self.end_dispatch(unit)?;
            let code = error.code;
            self.fail(
                unit,
                error.exit,
                "exited",
                Some(code.clone()),
                UnitOutcome::FailedCode(&code),
                None,
            )?;
            eprintln!(
                "error[{}]: {}: {}",
                code,
                self.graph().label(unit),
                error.message
            );
            return Ok(());
        }
        let note_kind = if error.code == "remote.hash_mismatch" || error.code == "remote.corrupt" {
            "remote.hash_mismatch"
        } else {
            "remote.degraded"
        };
        eprintln!(
            "warning[{}]: {}: {}; falling back to local build",
            error.code,
            self.graph().label(unit),
            error.message
        );
        self.notes.push(Note {
            kind: note_kind,
            data: json!({
                "unit": self.graph().label(unit),
                "code": error.code,
                "message": error.message,
            }),
        });
        let job = self.resolve(unit, Lookup::Miss)?;
        self.dispatch_resolved(unit, job, jobs, ensure)
    }

    fn defer_claim_busy(&mut self, unit: usize, now: u64) -> Result<Option<Job>> {
        if self.deferred[unit].is_none() {
            // As cargo's "Blocking waiting for file lock": the run
            // is waiting on another producer, once per unit.
            eprintln!(
                "    Blocking waiting for the shared claim on {} (another run is building it)",
                self.graph().label(unit)
            );
        }
        let defer = self.deferred[unit].unwrap_or(Defer {
            since_ns: now,
            until_ns: now,
            backoff_ms: 25,
        });
        let waited = now.saturating_sub(defer.since_ns);
        if waited >= self.claim_wait_ns {
            self.deferred[unit] = None;
            self.facts[unit].claim_wait_ms = waited / 1_000_000;
            if self.kind(unit) == Kind::Run {
                // A run never bypasses: two producers never write one
                // root.
                self.fall_back(unit, FallbackWhy::ClaimWait)?;
            } else {
                // Duplicate work, never unsoundness: publication
                // still renames onto an absent name only.
                self.facts[unit].bypassed = true;
            }
            return self.job(unit).map(Some);
        }
        let backoff_ms = (defer.backoff_ms * 2).clamp(50, 1000);
        self.deferred[unit] = Some(Defer {
            since_ns: defer.since_ns,
            until_ns: now + backoff_ms * 1_000_000,
            backoff_ms,
        });
        self.set(unit, Ev::ClaimBusy)?;
        Ok(None)
    }

    /// Continue a dispatched shared unit after its first lookup: fetch a
    /// hit, or claim the pre, look up again under the claim, and execute.
    /// `None` when the unit finished here or was deferred.
    fn resolve(&mut self, unit: usize, found: Lookup) -> Result<Option<Job>> {
        if let Lookup::Hit(entry) = found {
            return self.hit(unit, entry);
        }
        if matches!(found, Lookup::Miss) && self.stays_local_without_trace() {
            self.fall_back(unit, FallbackWhy::ReadPatchOff)?;
            return self.start(unit).map(Some);
        }
        let now = self.host.clock.mono_ns();
        let claim_key = self.claim_key(unit)?;
        match self.store.try_claim_keyed(&claim_key)? {
            Some(claim) => {
                if let Some(defer) = self.deferred[unit].take() {
                    self.facts[unit].claim_wait_ms = now.saturating_sub(defer.since_ns) / 1_000_000;
                }
                match self.lookup(unit)? {
                    Lookup::Hit(entry) => {
                        drop(claim);
                        self.hit(unit, entry)
                    }
                    Lookup::Miss => {
                        self.claims[unit] = Some(claim);
                        self.start(unit).map(Some)
                    }
                    Lookup::Poisoned => {
                        self.fall_back(unit, FallbackWhy::Poisoned)?;
                        self.start(unit).map(Some)
                    }
                    Lookup::Local => {
                        self.fall_back(unit, FallbackWhy::Local)?;
                        self.start(unit).map(Some)
                    }
                    Lookup::OtherKey => {
                        self.fall_back(unit, FallbackWhy::OtherKey)?;
                        self.start(unit).map(Some)
                    }
                }
            }
            None => self.defer_claim_busy(unit, now),
        }
    }

    /// A verified-key hit: a compile fetches through a worker; a run is
    /// checked here (its root is read in place).
    fn hit(&mut self, unit: usize, entry: Entry) -> Result<Option<Job>> {
        match entry {
            Entry::Compile(entry) => {
                let dest = self.output_paths(unit);
                self.fetching[unit] = Some((*entry).clone());
                Ok(Some(Job::Fetch { unit, entry, dest }))
            }
            Entry::Run(entry) => self.run_hit(unit, *entry),
        }
    }

    fn shared_from(&self, unit: usize, key: &str, producer: &Producer, remote: bool) -> Value {
        let mut val = json!({
            "unit": self.graph().label(unit),
            "key": key,
            "checkout_id": producer.checkout_id,
            "session": producer.session,
            "purpose": producer.purpose,
        });
        if remote && let Some(obj) = val.as_object_mut() {
            obj.insert("source".to_string(), json!("remote"));
        }
        val
    }

    /// A shared run hit: the root's `OUT_DIR` digest re-verifies through the
    /// stat cache, the directives are copied to the checkout side path, and the
    /// slot records the shared `out_dir`.
    fn run_hit(&mut self, unit: usize, entry: RunEntry) -> Result<Option<Job>> {
        self.run_hit_with_source(unit, entry, false)
    }

    fn run_hit_with_source(
        &mut self,
        unit: usize,
        entry: RunEntry,
        remote: bool,
    ) -> Result<Option<Job>> {
        self.dispatched_at_ns[unit].get_or_insert_with(|| self.host.clock.mono_ns());
        let out = self.run_out[unit].clone();
        let tree = self
            .stat
            .out_dir_tree(&out)
            .map_err(hash_error(&self.plan.graph, unit))?;
        let side = self.side_path(unit, "directives");
        let source = self.store.run_directives(&entry.bs_pre);
        // Bytes only: a copy would carry the store's 0444 mode onto the
        // side file, which a later local execution rewrites.
        let copied = std::fs::read(&source)
            .and_then(|bytes| std::fs::write(&side, bytes))
            .ok()
            .and_then(|_| shared::blob_of(&side).ok());
        let corrupt = if tree != entry.out_dir {
            Some(Corrupt {
                file: out.to_string_lossy().into_owned(),
                want: entry.out_dir.clone(),
                got: tree.clone(),
            })
        } else if copied.as_deref() != Some(entry.directives.blob.as_str()) {
            Some(Corrupt {
                file: source.to_string_lossy().into_owned(),
                want: entry.directives.blob.clone(),
                got: copied.unwrap_or_else(|| ABSENT.to_string()),
            })
        } else {
            None
        };
        if let Some(corrupt) = corrupt {
            self.corrupt(unit, Kind::Run, None, &corrupt)?;
            return self.job(unit).map(Some);
        }
        let text = std::fs::read(&side).unwrap_or_default();
        let pkg = self.graph().pkg(unit).manifest.name.clone();
        let directives = self.parse_run(unit, &String::from_utf8_lossy(&text), &pkg)?;
        if self.script_errors(unit, &directives)? {
            return Ok(None);
        }
        let (key, manifest, env_deps) = self.rekey(unit, &Entry::Run(Box::new(entry.clone())))?;
        let slot = Slot {
            v: 1,
            pre: self.pre[unit].clone(),
            pre_parts: Some(self.pre_parts[unit].clone()),
            manifest,
            env_deps,
            key: key.clone(),
            outputs: [
                ("directives".to_string(), entry.directives.blob.clone()),
                ("out_dir".to_string(), entry.out_dir.clone()),
            ]
            .into_iter()
            .collect(),
            action_key: format!("shared:{key}"),
            read_patch_status: entry.read_patch_status.clone(),
            read_patch_backend: entry.read_patch_backend.clone(),
            read_patch: entry.read_patch.clone(),
            sandbox: entry.sandbox.clone(),
            sandbox_network: entry.sandbox_network,
            origin: Origin::of(self.local(unit)),
            outline: None,
            outline_pre: None,
        };
        self.write_slot(unit, &slot)?;
        self.directives[unit] = Some(directives);
        self.runs[unit] = Some(RunProduced {
            directives_blob: entry.directives.blob.clone(),
            out_dir: entry.out_dir.clone(),
            bs_key: key.clone(),
            upstream: self.upstream[unit].clone(),
        });
        self.store.touch_used(Kind::Run, &entry.bs_pre, &key);
        self.key[unit] = key.clone();
        self.reports[unit].key = key.clone();
        self.reports[unit].read_patch_status = if self.read_patch_mode == ReadPatchMode::Off {
            "off".to_string()
        } else {
            entry.read_patch_status.clone()
        };
        self.reports[unit].read_patch_entries = if self.read_patch_mode == ReadPatchMode::Off {
            0
        } else {
            entry
                .read_patch
                .as_ref()
                .map_or(0, |p| p.entries.len() as u32)
        };
        if !entry.read_patch_backend.is_empty() {
            self.observed_read_patch_backend
                .get_or_insert_with(|| entry.read_patch_backend.clone());
        }
        self.facts[unit].result = Some("hit".to_string());
        self.facts[unit].from = Some(self.shared_from(unit, &key, &entry.producer, remote));
        self.set(unit, Ev::SharedHit)?;
        Ok(None)
    }

    /// A compile whose every destination byte was verified: write the slot
    /// (action key `shared:<key>`) and release its consumers at once.
    fn compile_hit(&mut self, unit: usize, entry: &CompileEntry) -> Result<()> {
        self.compile_hit_with_source(unit, entry, false)
    }

    fn compile_hit_with_source(
        &mut self,
        unit: usize,
        entry: &CompileEntry,
        remote: bool,
    ) -> Result<()> {
        let (key, manifest, env_deps) =
            self.rekey(unit, &Entry::Compile(Box::new(entry.clone())))?;
        let stable = self.stable_eligible(unit, &manifest);
        let mut outputs: BTreeMap<String, String> = entry
            .outputs
            .iter()
            .map(|(name, file)| (name.clone(), file.blob.clone()))
            .collect();
        outputs.insert("diagnostics".to_string(), entry.diagnostics.blob.clone());
        let pkg_idx = self.graph().units[unit].key.pkg;
        let is_ext = self.plan.is_external_path_pkg(pkg_idx);
        let slot_read_patch = match (&entry.read_patch, &self.graph().pkg(unit).registry) {
            (Some(patch), None) if is_ext => Some(patch.clone()),
            (Some(patch), None) => expand_pkg_patch_to_ws(
                patch,
                &self.graph().pkg(unit).manifest.dir,
                &self.plan.inputs.workspace_root,
            ),
            (patch, Some(_)) => patch.clone(),
            (None, None) => None,
        };
        let unit_outline = self.compute_unit_outline(unit, &manifest);
        if unit_outline.is_some() {
            self.produced_outline[unit] = unit_outline.clone();
        }
        let slot = Slot {
            v: 1,
            pre: self.pre[unit].clone(),
            pre_parts: Some(self.pre_parts[unit].clone()),
            manifest,
            env_deps,
            key: key.clone(),
            outputs,
            action_key: format!("shared:{key}"),
            read_patch_status: entry.read_patch_status.clone(),
            read_patch_backend: entry.read_patch_backend.clone(),
            read_patch: slot_read_patch,
            sandbox: entry.sandbox.clone(),
            sandbox_network: entry.sandbox_network,
            origin: Origin::of(self.local(unit)),
            outline: unit_outline,
            outline_pre: self.outline_pre[unit].clone(),
        };
        self.write_slot(unit, &slot)?;
        self.produced[unit] = Some(Produced {
            rmeta: entry.outputs.get("rmeta").map(|f| f.blob.clone()),
            link: entry.outputs.get("link").map(|f| f.blob.clone()),
        });
        if !entry.diagnostics.blob.is_empty() && entry.diagnostics.blob != empty_diag_blob() {
            self.replay_diagnostics(unit);
        }
        self.store.touch_used(Kind::Compile, &entry.pre, &key);
        self.key[unit] = key.clone();
        self.reports[unit].key = key.clone();
        self.reports[unit].stable_path_eligible = stable;
        self.reports[unit].read_patch_status = if self.read_patch_mode == ReadPatchMode::Off {
            "off".to_string()
        } else {
            entry.read_patch_status.clone()
        };
        self.reports[unit].read_patch_entries = if self.read_patch_mode == ReadPatchMode::Off {
            0
        } else {
            entry
                .read_patch
                .as_ref()
                .map_or(0, |p| p.entries.len() as u32)
        };
        if !entry.read_patch_backend.is_empty() {
            self.observed_read_patch_backend
                .get_or_insert_with(|| entry.read_patch_backend.clone());
        }
        self.facts[unit].result = Some("hit".to_string());
        self.facts[unit].from = Some(self.shared_from(unit, &key, &entry.producer, remote));
        self.set(unit, Ev::SharedHit)
    }

    fn write_slot(&self, unit: usize, slot: &Slot) -> Result<()> {
        let path = self.slot_path(unit);
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, keys::canon(slot)).map_err(io("engine.slot"))?;
        xqua_os::replace_file(&tmp, &path).map_err(io("engine.slot"))
    }

    /// The value an env-dep or `rerun-if-env-changed` name has for a unit. A
    /// portable unit reads only the map its process received; a
    /// checkout unit reads the forwarded caller environment.
    fn env_value(&self, unit: usize, name: &str) -> String {
        let empty = BTreeMap::new();
        let env = self.invocations[unit]
            .as_ref()
            .map(|i| &i.env)
            .unwrap_or(&empty);
        if self.scope[unit] == Scope::Portable {
            return xqua_os::env_get(env, name)
                .map(|v| self.tokens.apply(v))
                .unwrap_or_else(|| UNSET.to_string());
        }
        if self.graph().units[unit].key.target == Target::Run {
            rerun_env(self.plan, name)
        } else {
            env_dep(self.plan, env, name)
        }
    }

    /// The read set: every run a unit reads. A compile reads
    /// its own run (`--cfg`, `rustc-env`, `OUT_DIR`) and every run whose
    /// link directives reach it or its host dependencies (proc-macro `.so`
    /// units, script binaries); a run reads the `DEP_*` runs of its direct
    /// dependencies and everything its script binary reads.
    fn reads(&self, unit: usize) -> Vec<usize> {
        let graph = self.graph();
        let u = &graph.units[unit];
        let mut out: BTreeSet<usize> = BTreeSet::new();
        if u.key.target == Target::Run {
            for dep in &u.deps {
                let d = &graph.units[dep.unit];
                if d.key.target == Target::Run && d.key.pkg != u.key.pkg {
                    out.insert(dep.unit);
                }
            }
            let compile = graph.script_compile(unit);
            if compile != unit {
                out.extend(self.reads(compile));
            }
        } else {
            if u.key.target != Target::BuildScript
                && let Some(run) = graph.own_run(unit)
            {
                out.insert(run);
            }
            out.extend(self.map.to_link[unit].iter().copied());
            out.extend(self.map.plugins[unit].iter().copied());
        }
        out.into_iter().collect()
    }

    /// Mark the units that a test wants to be local.
    fn mark_local_units(&mut self) {
        for unit in 0..self.origin.len() {
            if self.marks.args(self.graph(), unit).is_some() {
                self.origin[unit] = Origin::Local;
            }
        }
    }

    /// True when a unit's result is local: its own compile was, or anything it was built
    /// on is. Asked only when the origins of all units below are final, so when it is
    /// prepared or later.
    fn local(&mut self, unit: usize) -> bool {
        // Only an attempt that is on can have one.
        self.incremental.is_on() && (self.origin[unit] == Origin::Local || self.on_local(unit))
    }

    /// True when any unit below is local. This follows every edge, unlike `closure`,
    /// which leaves out that from a script run to its program and that from an
    /// integration test to the programs it starts.
    fn on_local(&mut self, unit: usize) -> bool {
        if let Some(known) = self.on_local[unit] {
            return known;
        }
        let found = {
            let graph = &self.plan.graph;
            graph.units[unit]
                .deps
                .iter()
                .any(|dep| self.local(dep.unit))
        };
        self.on_local[unit] = Some(found);
        found
    }

    /// Which units are local. The key of a finished one becomes a digest of its bytes,
    /// too, and of the local units below: other bytes can come from the same inputs, and
    /// a doctest is keyed by the keys of the libraries it links.
    fn seal_local(&mut self) -> Vec<bool> {
        let mut local = vec![false; self.states.len()];
        if !self.incremental.is_on() {
            return local;
        }
        let plan = self.plan;
        for &unit in &plan.graph.order {
            local[unit] = self.local(unit);
            if !local[unit] || self.states[unit] != State::Done {
                continue;
            }
            // The keys of these cover what is below them.
            let deps = plan.graph.units[unit].deps.iter().map(|dep| dep.unit);
            let below: BTreeSet<&str> = deps
                .filter(|&dep| local[dep])
                .map(|dep| self.key[dep].as_str())
                .collect();
            let bytes = match (&self.produced[unit], &self.runs[unit]) {
                (Some(made), _) => [made.rmeta.clone(), made.link.clone()],
                (None, Some(run)) => [Some(run.digest()), None],
                (None, None) => [None, None],
            };
            let key = local_key(&self.key[unit], &bytes, &below);
            self.key[unit] = key.clone();
            self.reports[unit].key = key;
        }
        local
    }

    /// Static portability: registry units (non-clippy `Lib`, `BuildScript`,
    /// `Run`) and path compile units (`Lib`, `Bin`, `BuildScript` across
    /// `Check`, `Build`, `Clippy`) whose closure, read runs, and flags stay portable.
    fn static_portable(&self, unit: usize) -> bool {
        let graph = self.graph();
        let u = &graph.units[unit];
        let target_ok = if graph.pkg(unit).registry.is_some() {
            u.key.mode != UnitMode::Clippy
                && matches!(
                    u.key.target,
                    Target::Lib | Target::BuildScript | Target::Run
                )
        } else {
            matches!(
                u.key.target,
                Target::Lib | Target::Bin(_) | Target::BuildScript
            )
        };
        if !target_ok || self.plan.unit_forces_checkout(unit) {
            return false;
        }
        if u.key.target == Target::Run {
            if !self.plan.flags.cross_script_env.is_empty() {
                return false;
            }
            let compile = graph.script_compile(unit);
            if compile == unit || self.scope[compile] != Scope::Portable {
                return false;
            }
        } else if !self
            .closure(unit)
            .iter()
            .all(|&dep| self.scope[dep] == Scope::Portable)
        {
            return false;
        }
        self.reads(unit)
            .iter()
            .all(|&run| self.scope[run] == Scope::Portable)
    }

    /// True when a run this unit reads is not shared this run.
    fn reads_fallback(&self, unit: usize) -> bool {
        self.reads(unit).iter().any(|&run| {
            self.unpublished[run] || matches!(self.placement[run], Some(Placement::Fallback(_)))
        })
    }

    /// `scope` as the pre keys fold it: unchanged without a `sandbox_scope`,
    /// so those runs keep their keys.
    fn keyed_scope(&self, scope: &str) -> String {
        match self.sandbox_scope {
            Some(mode) => format!("{scope}+sandbox={mode}"),
            None => scope.to_string(),
        }
    }

    /// Build the invocation, scope, placement, and pre key of a unit whose
    /// producers are ready. Scope is static; placement decides only paths
    /// and the key's scope, never the environment.
    fn prepare_unit(&mut self, unit: usize) -> Result<()> {
        self.prepare_placed(unit, None)
    }

    /// `prepare_unit`, or with `force` a re-preparation as `Fallback`.
    fn prepare_placed(&mut self, unit: usize, force: Option<FallbackWhy>) -> Result<()> {
        let graph = &self.plan.graph;
        let u = &graph.units[unit];
        let pkg = graph.pkg(unit);
        let is_ext = self.plan.is_external_path_pkg(u.key.pkg);
        let ext_tokens: Option<Tokens> =
            is_ext.then(|| self.tokens.with(&pkg.manifest.dir, "<PKG>"));
        let lock_scoped = self.lock_scoped(unit);
        let vendor_key = pkg
            .registry
            .as_ref()
            .map(|r| {
                let lock = lock_scoped.then_some(self.plan.inputs.vendor_id.as_str());
                vendor_key(&r.crate_id, &r.dir_name(), lock)
            })
            .unwrap_or_default();
        let checkout = self.keyed_scope(&self.plan.ctx.checkout_id);
        let shared_scope = self.keyed_scope(PORTABLE_SCOPE);
        let static_portable = self.static_portable(unit);
        let local_input = self.local(unit) && self.marks.stands(Barrier::Place);
        if u.key.target == Target::Run {
            let compile = graph.script_compile(unit);
            let script_digest = self.produced[compile]
                .as_ref()
                .and_then(|p| p.link.clone())
                .unwrap_or_default();
            let cc_eligible = (u.key.kind == CompileKind::Host
                || self.plan.target == xqua_eco_rust::HOST_TRIPLE)
                && self.layout.naming_for(u.key.kind).env != "msvc";
            let cc_overlay = if cc_eligible {
                self.ensure_cc_overlay()?
            } else {
                None
            };
            let unit_tokens = ext_tokens.as_ref().unwrap_or(&self.tokens);
            let target_triple = if u.key.kind == CompileKind::Host {
                xqua_eco_rust::HOST_TRIPLE
            } else {
                self.plan.target.as_str()
            };
            let unit_cc_cache = self
                .layout
                .target_profile_dir
                .join("cc-cache")
                .join(format!("{}-{}", graph.pkg(unit).manifest.name, u.metadata));
            let checkout_out = rustc_args::out_dir(graph, &self.layout, unit);
            let mut local_env = rustc_args::script_env(
                self.plan,
                &self.layout,
                unit,
                &self.directives,
                &checkout_out,
                self.plan.jobs,
            );
            if let Some(overlay) = &cc_overlay {
                let cache_for_local =
                    (!self.gate && !static_portable).then_some(unit_cc_cache.as_path());
                rustc_args::apply_script_cc_overlay(
                    &mut local_env,
                    overlay,
                    target_triple,
                    cache_for_local,
                );
            }
            // The script can read below the `OUT_DIR` of a dependency that
            // gave it `DEP_*` values and of every crate linked into it, so it
            // reruns when such an output changed. The name cannot be a
            // variable's.
            let links = u
                .deps
                .iter()
                .map(|dep| dep.unit)
                .filter(|&dep| graph.units[dep].key.pkg != u.key.pkg);
            let linked = self
                .closure(compile)
                .into_iter()
                .filter_map(|dep| graph.own_run(dep));
            let dep_outputs: BTreeMap<String, String> = links
                .chain(linked)
                .filter_map(|run| {
                    let out = self.runs[run].as_ref()?;
                    let name = format!("DEP={}", graph.units[run].metadata);
                    Some((name, out.digest()))
                })
                .collect();
            self.upstream[unit] = if dep_outputs.is_empty() {
                String::new()
            } else {
                keys::key(SCRIPT_OUT, &[&keys::canon(&dep_outputs)])
            };
            let keyed_norm = |env: &rustc_args::ScriptEnv, tokens: &Tokens| {
                let mut norm = env.keyed_norm(tokens);
                norm.extend(dep_outputs.clone());
                norm
            };
            let local_norm = keyed_norm(&local_env, unit_tokens);
            let portable = static_portable
                && !local_norm
                    .values()
                    .any(|v| v.contains("<WS>") || v.contains("<PKG>"));
            let (pre, parts, env, out, scope, placement) = if portable {
                let mut env = rustc_args::script_env(
                    self.plan,
                    &self.layout,
                    unit,
                    &self.directives,
                    &checkout_out,
                    self.home_cpu,
                );
                if let Some(overlay) = &cc_overlay {
                    rustc_args::apply_script_cc_overlay(&mut env, overlay, target_triple, None);
                }
                let mut norm = keyed_norm(&env, &unit_tokens.with(&checkout_out, "<OUT_DIR>"));
                xqua_os::env_remove(&mut norm, "OUT_DIR");
                let meta16 = u.metadata.clone();
                let profile_dir = self.plan.profile.dir();
                let shared_bs = BsPre {
                    script_digest: &script_digest,
                    env_norm: &norm,
                    scope: &shared_scope,
                    vendor_pkg_dir: &vendor_key,
                    portable_run: Some((&meta16, profile_dir)),
                };
                let shared_pre = shared_bs.key();
                let placement = match force {
                    Some(why) => Placement::Fallback(why),
                    None => shared::place(
                        true,
                        self.gate,
                        self.reads_fallback(unit),
                        self.store.poisoned(Kind::Run, &shared_pre),
                        self.store.local(&shared_pre),
                        local_input,
                    ),
                };
                if placement == Placement::Shared {
                    let parts = shared_bs.parts();
                    let out = self
                        .store
                        .run_root(&shared_pre)
                        .join(profile_dir)
                        .join("build")
                        .join(format!("{}-{meta16}", graph.pkg(unit).manifest.name))
                        .join("out");
                    let mut env = rustc_args::script_env(
                        self.plan,
                        &self.layout,
                        unit,
                        &self.directives,
                        &out,
                        self.home_cpu,
                    );
                    if let Some(overlay) = &cc_overlay {
                        rustc_args::apply_script_cc_overlay(&mut env, overlay, target_triple, None);
                    }
                    (
                        shared_pre,
                        parts,
                        env,
                        out,
                        Scope::Portable,
                        Some(placement),
                    )
                } else {
                    if let Some(overlay) = &cc_overlay
                        && !self.gate
                    {
                        rustc_args::apply_script_cc_overlay(
                            &mut env,
                            overlay,
                            target_triple,
                            Some(unit_cc_cache.as_path()),
                        );
                    }
                    let norm = keyed_norm(&env, unit_tokens);
                    let bs = BsPre {
                        script_digest: &script_digest,
                        env_norm: &norm,
                        scope: &checkout,
                        vendor_pkg_dir: &vendor_key,
                        portable_run: None,
                    };
                    (
                        bs.key(),
                        bs.parts(),
                        env,
                        checkout_out,
                        Scope::Portable,
                        Some(placement),
                    )
                }
            } else {
                let bs = BsPre {
                    script_digest: &script_digest,
                    env_norm: &local_norm,
                    scope: &checkout,
                    vendor_pkg_dir: &vendor_key,
                    portable_run: None,
                };
                (
                    bs.key(),
                    bs.parts(),
                    local_env,
                    checkout_out,
                    Scope::Checkout,
                    None,
                )
            };
            self.cc_cache_dir[unit] =
                (cc_overlay.is_some() && !self.gate && placement != Some(Placement::Shared))
                    .then_some(unit_cc_cache);
            let program = rustc_args::script_bin(graph, &self.layout, compile);
            self.invocations[unit] = Some(Invocation {
                argv: vec![program.to_string_lossy().into_owned()],
                program,
                cwd: graph.pkg(unit).manifest.dir.clone(),
                env: env.exec,
            });
            self.scope[unit] = scope;
            self.placement[unit] = placement;
            self.run_out[unit] = out;
            self.reports[unit].pre = pre.clone();
            self.pre[unit] = pre;
            self.pre_parts[unit] = parts;
            return Ok(());
        }
        let invocation = rustc_args::compile(
            self.plan,
            &self.layout,
            &self.map,
            unit,
            &self.directives,
            &self.run_out,
        );
        let vendor_key = if !lock_scoped && self.links_with_project(unit, &invocation) {
            format!("{vendor_key}#lock={}", self.plan.inputs.vendor_id.as_str())
        } else {
            vendor_key
        };
        let link = rustc_args::links(graph, unit);
        let mut closure_digests: BTreeMap<String, String> = BTreeMap::new();
        let mut script_digests: BTreeMap<String, String> = BTreeMap::new();
        let closure = self.closure(unit);
        for &dep in &closure {
            let produced = self.produced[dep].clone().unwrap_or_default();
            let digest = if link || graph.pkg(dep).is_proc_macro() || produced.rmeta.is_none() {
                produced.link.or(produced.rmeta)
            } else {
                produced.rmeta
            };
            closure_digests.insert(
                graph.units[dep].metadata.clone(),
                digest.unwrap_or_default(),
            );
            if let Some(run) = graph.own_run(dep)
                && let Some(out) = &self.runs[run]
            {
                script_digests.insert(graph.units[run].metadata.clone(), out.digest());
            }
        }
        if u.key.target != Target::BuildScript
            && let Some(run) = graph.own_run(unit)
            && let Some(out) = &self.runs[run]
        {
            script_digests.insert(
                graph.units[run].metadata.clone(),
                keys::key(
                    SCRIPT_OUT,
                    &[
                        out.bs_key.as_bytes(),
                        out.directives_blob.as_bytes(),
                        out.out_dir.as_bytes(),
                    ],
                ),
            );
        }
        // A -L directory outside the engine dir and the shared run roots is
        // digested, also when a link in `OUT_DIR` leads there. Libraries lie
        // directly in it, except frameworks and a library name with a folder,
        // which rustc or the linker joins to the directory.
        let to_link = &self.map.to_link[unit];
        let nested_name = to_link
            .iter()
            .filter_map(|&run| self.directives[run].as_ref())
            .flat_map(|directives| &directives.link_libs)
            .any(|lib| lib.contains(['/', '\\']))
            || flags::names_nested_lib(&u.key.extra_rustc_args)
            || flags::names_nested_lib(self.plan.rustflags_for(u.key.kind));
        for &run in to_link {
            if let Some(directives) = &self.directives[run] {
                for value in &directives.link_search {
                    let path = if self.layout.is_artifact(value) {
                        let Some(path) = self.layout.linked_out(value) else {
                            continue;
                        };
                        path
                    } else {
                        PathBuf::from(script::search_path(value))
                    };
                    let name = format!("native:{}", path.display());
                    let digest = if nested_name || value.starts_with("framework=") {
                        self.stat.path(&path, &mut |_, _, _| {})
                    } else if script_digests.contains_key(&name) {
                        continue;
                    } else {
                        self.stat.search_dir(&path)
                    };
                    let digest = digest.map_err(hash_error(&self.plan.graph, unit))?;
                    script_digests.insert(name, digest);
                }
            }
        }
        let user_inputs = flags::digest_user_linker_inputs(
            &mut self.stat,
            &invocation.cwd,
            self.plan.rustflags_for(u.key.kind),
            &u.key.extra_rustc_args,
        )
        .map_err(hash_error(&self.plan.graph, unit))?;
        if let Some(ref digest) = user_inputs {
            script_digests.insert("user:linker-inputs".to_string(), digest.clone());
        }
        let linker = if link {
            self.linker_id(unit, &invocation, user_inputs.as_deref())?
        } else {
            String::new()
        };
        let unit_tokens = ext_tokens.as_ref().unwrap_or(&self.tokens);
        let argv_norm = unit_tokens.argv(&invocation.argv[1..]);
        let mut env_norm = unit_tokens.env(&invocation.env, ENV_UNKEYED);
        let is_path = pkg.registry.is_none();
        if is_path
            && !matches!(u.key.target, Target::Run | Target::BuildScript)
            && !unit_has_version_reading_ws_proc_macro(graph, unit)
        {
            for var in keys::PKG_VERSION_UNKEYED {
                xqua_os::env_remove(&mut env_norm, var);
            }
        }
        let manifest_dir = pkg.manifest.dir.to_string_lossy();
        let manifest_path = pkg.manifest.manifest_path.to_string_lossy();
        let has_ws_env = env_norm.iter().any(|(k, v)| {
            if !(v.contains("<WS>") || v.contains("<PKG>")) {
                return false;
            }
            if is_path && k.eq_ignore_ascii_case("CARGO_MANIFEST_DIR") {
                return xqua_os::env_get(&invocation.env, k) != Some(manifest_dir.as_ref());
            }
            if is_path && k.eq_ignore_ascii_case("CARGO_MANIFEST_PATH") {
                return xqua_os::env_get(&invocation.env, k) != Some(manifest_path.as_ref());
            }
            true
        });
        let uses_cranelift = rustc_args::uses_cranelift(self.plan, unit);
        let require_splice_checkout = self.plan.link_splice.active
            == xqua_home::LinkSplice::Require
            && !self.gate
            && u.key.mode == UnitMode::Build
            && !u.key.profile.base_release
            && u.key.profile.opt_level == "0"
            && matches!(
                u.lto,
                crate::graph::Lto::Off
                    | crate::graph::Lto::OnlyObject
                    | crate::graph::Lto::ObjectAndBitcode
            )
            && matches!(
                u.key.target,
                Target::Bin(_)
                    | Target::Example(_)
                    | Target::LibTest
                    | Target::BinTest(_)
                    | Target::Test(_)
                    | Target::ExampleTest(_)
            );
        let portable = static_portable
            && !uses_cranelift
            && !require_splice_checkout
            && !argv_norm.iter().any(|a| a.contains("<WS>"))
            && !has_ws_env;
        // A portable unit's process sees no caller name, so its key folds
        // none; a checkout unit folds the caller names it reads (none in a gate).
        let caller_reads: BTreeMap<String, String> = if portable {
            BTreeMap::new()
        } else {
            self.plan
                .rustc_reads
                .iter()
                .filter(|(name, _)| xqua_os::env_get(&invocation.env, name).is_none())
                .map(|(name, value)| (name.clone(), unit_tokens.apply(value)))
                .collect()
        };
        let raw_crate_root = invocation
            .argv
            .iter()
            .position(|a| a.starts_with("--edition="))
            .and_then(|i| invocation.argv.get(i + 1))
            .cloned()
            .unwrap_or_default();
        let crate_root = if is_ext || pkg.registry.is_some() {
            unit_tokens.apply(&raw_crate_root)
        } else {
            raw_crate_root
        };
        let wrapper_key = if u.key.mode == UnitMode::Clippy {
            let tool = self
                .clippy_tool
                .as_ref()
                .expect("clippy_tool resolved for Clippy mode");
            let mut clippy_configs: BTreeMap<String, String> = BTreeMap::new();
            let pkg_dir = &graph.pkg(unit).manifest.dir;
            let ws_root = &self.plan.inputs.workspace_root;
            let ceiling = &self.plan.inputs.toolchain_ceiling;
            for candidate in clippy_config_candidates(pkg_dir, ws_root, ceiling) {
                let key_path = ext_tokens
                    .as_ref()
                    .unwrap_or(&self.tokens)
                    .apply(&candidate.to_string_lossy());
                let digest = match clock::stat(&candidate)
                    .map_err(|e| hash_error(graph, unit)(at(&candidate, e)))?
                {
                    Some(st) if !st.is_dir => self
                        .stat
                        .file(&candidate)
                        .map_err(hash_error(&self.plan.graph, unit))?
                        .map(|h| h.blob)
                        .unwrap_or_else(|| ABSENT.to_string()),
                    _ => ABSENT.to_string(),
                };
                clippy_configs.insert(key_path, digest);
            }
            Some(keys::key(
                keys::CLIPPY_WRAPPER,
                &[
                    tool.file_hash.as_bytes(),
                    &keys::canon(&self.plan.args.clippy_args),
                    &[u8::from(u.primary)],
                    &keys::canon(&clippy_configs),
                ],
            ))
        } else {
            None
        };
        let wrapper_bytes_owned: Option<String> = if let Some(k) = &wrapper_key {
            Some(k.clone())
        } else if uses_cranelift {
            Some(format!(
                "cranelift:{}",
                self.plan
                    .dev_codegen
                    .backend_digest
                    .as_deref()
                    .unwrap_or("unknown")
            ))
        } else {
            None
        };
        let wrapper_bytes: &[u8] = match &wrapper_bytes_owned {
            Some(k) => k.as_bytes(),
            None => b"none",
        };
        let pre_domain = if uses_cranelift {
            keys::RUSTC_PRE_CRANELIFT
        } else {
            keys::RUSTC_PRE
        };
        let effective_target = unit_target(self.plan, unit);
        let pre_in = |domain: &str, scope: &str| {
            let rp = RustcPre {
                toolchain_id: &self.plan.inputs.toolchain.identity.id,
                target: effective_target,
                emit: u.emit,
                argv_norm: &argv_norm,
                env_norm: &env_norm,
                wrapper: wrapper_bytes,
                scope,
                closure_digests: &closure_digests,
                script_digests: &script_digests,
                linker_id: &linker,
                crate_root: &crate_root,
                vendor_pkg_dir: &vendor_key,
                caller_reads: &caller_reads,
            };
            (rp.key_in(domain), rp.parts())
        };
        let incremental = self.incr_dir[unit].is_some();
        self.pre_incr[unit] = incremental.then(|| pre_in(keys::RUSTC_PRE_INCR, &checkout));
        let (pre, parts, scope, placement) = if portable {
            let (shared_pre, shared_parts) = pre_in(pre_domain, &shared_scope);
            let placement = match force {
                Some(why) => Placement::Fallback(why),
                None => shared::place(
                    false,
                    self.gate,
                    self.reads_fallback(unit),
                    self.store.poisoned(Kind::Compile, &shared_pre),
                    false,
                    local_input,
                ),
            };
            if placement == Placement::Shared {
                (shared_pre, shared_parts, Scope::Portable, Some(placement))
            } else {
                let (fb_pre, fb_parts) = pre_in(pre_domain, &checkout);
                (fb_pre, fb_parts, Scope::Portable, Some(placement))
            }
        } else {
            let (co_pre, co_parts) = pre_in(pre_domain, &checkout);
            (co_pre, co_parts, Scope::Checkout, None)
        };
        self.invocations[unit] = Some(invocation);
        self.scope[unit] = scope;
        self.placement[unit] = placement;
        self.outline_pre[unit] = if self.outline_eligible_unit(unit) {
            let mut outline_closure = closure_digests.clone();
            for &dep in &closure {
                if let Some(out_digest) = &self.produced_outline[dep] {
                    outline_closure.insert(graph.units[dep].metadata.clone(), out_digest.clone());
                }
            }
            let effective_scope = if placement == Some(Placement::Shared) {
                &shared_scope
            } else {
                &checkout
            };
            let rp_out = RustcPre {
                toolchain_id: &self.plan.inputs.toolchain.identity.id,
                target: effective_target,
                emit: u.emit,
                argv_norm: &argv_norm,
                env_norm: &env_norm,
                wrapper: wrapper_bytes,
                scope: effective_scope,
                closure_digests: &outline_closure,
                script_digests: &script_digests,
                linker_id: &linker,
                crate_root: &crate_root,
                vendor_pkg_dir: &vendor_key,
                caller_reads: &caller_reads,
            };
            Some(rp_out.key_in(keys::RUSTC_PRE))
        } else {
            None
        };
        self.reports[unit].pre = pre.clone();
        self.pre[unit] = pre;
        self.pre_parts[unit] = parts;
        Ok(())
    }

    fn outline_eligible_unit(&self, unit: usize) -> bool {
        if self.gate || !matches!(self.plan.args.mode, Mode::Check | Mode::Clippy) {
            return false;
        }
        let graph = self.graph();
        let u = &graph.units[unit];
        matches!(u.key.mode, UnitMode::Check | UnitMode::Clippy)
            && !matches!(u.key.target, Target::BuildScript | Target::Run)
            && graph.pkg(unit).registry.is_none()
            && !graph.pkg(unit).is_proc_macro()
            && !rustc_args::links(graph, unit)
    }

    fn compute_unit_outline(
        &self,
        unit: usize,
        manifest: &BTreeMap<String, String>,
    ) -> Option<String> {
        if !self.outline_eligible_unit(unit) {
            return None;
        }
        let mut owned: Vec<(String, Vec<u8>)> = Vec::new();
        let mut non_rs: BTreeMap<String, String> = BTreeMap::new();
        for (key, digest) in manifest {
            if key.ends_with(".rs")
                && let Some(path) = self.manifest_path(unit, key)
            {
                let bytes = std::fs::read(&path).ok()?;
                owned.push((key.clone(), bytes));
            } else {
                non_rs.insert(key.clone(), digest.clone());
            }
        }
        if owned.is_empty() {
            return None;
        }
        let refs: Vec<(&str, &[u8])> = owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        let src_outline = xqua_eco_rust::outline::crate_outline_digest(&refs)?;
        let out_pre = self.outline_pre[unit].as_deref().unwrap_or("");
        Some(keys::key(
            "xqua/outline/v1",
            &[
                out_pre.as_bytes(),
                src_outline.as_bytes(),
                &keys::canon(&non_rs),
            ],
        ))
    }

    fn promote_outline_deps(&mut self, unit: usize) -> Result<bool> {
        let closure = self.closure(unit);
        let skipped: Vec<usize> = closure
            .into_iter()
            .filter(|&d| self.outline_skipped[d])
            .collect();
        if skipped.is_empty() {
            return Ok(false);
        }
        for d in skipped {
            self.forbid_outline_skip[d] = true;
            self.outline_skipped[d] = false;
            self.produced[d] = None;
            self.produced_outline[d] = None;
            self.reports[d].fresh = false;
            self.reports[d].outline_cutoff = false;
            self.facts[d].result = None;
            self.set(d, Ev::OutlinePromote)?;
        }
        self.set(unit, Ev::OutlinePromote)?;
        Ok(true)
    }

    /// `linker_id`: explicit user/config/env linker hashed purely via filesystem
    /// (`ABSENT` when missing, zero unsandboxed `spawn_probe`); else for wasm
    /// targets `rust-lld` + toolchain id + target; else the host linker probe,
    /// which never runs a program the project chose.
    fn linker_id(
        &mut self,
        unit: usize,
        invocation: &Invocation,
        user_inputs: Option<&str>,
    ) -> Result<String> {
        let plan = self.plan;
        let u = &plan.graph.units[unit];
        let kind = u.key.kind;
        let flags = plan.rustflags_for(kind);
        let extra = &u.key.extra_rustc_args;
        let target = unit_target(plan, unit);
        let explicit = flags::effective_linker_arg(plan.linker_for(kind), flags, extra);
        let base = if let Some(raw_linker) = explicit {
            let path_env = xqua_os::env_get(&invocation.env, "PATH").unwrap_or_default();
            let env_fp = keys::key(
                keys::LINKER,
                &[
                    b"explicit-linker",
                    raw_linker.as_bytes(),
                    invocation.cwd.to_string_lossy().as_bytes(),
                    path_env.as_bytes(),
                ],
            );
            let cache_key = (target.to_string(), env_fp);
            if let Some(cached) = self.linker.get(&cache_key) {
                cached.clone()
            } else {
                let resolved = resolve_explicit_linker(raw_linker, path_env, &invocation.cwd);
                let base_key = match resolved {
                    Some(path) => {
                        let canon = self
                            .host
                            .fs
                            .canonicalize(&path)
                            .map(xqua_os::simplify_windows_verbatim)
                            .unwrap_or_else(|_| xqua_os::simplify_windows_verbatim(path));
                        let digest = self
                            .stat
                            .file(&canon)
                            .map_err(io("engine.linker"))?
                            .map(|h| h.blob)
                            .unwrap_or_else(|| ABSENT.to_string());
                        keys::key(
                            keys::LINKER,
                            &[
                                b"explicit-linker",
                                raw_linker.as_bytes(),
                                canon.to_string_lossy().as_bytes(),
                                digest.as_bytes(),
                            ],
                        )
                    }
                    None => keys::key(
                        keys::LINKER,
                        &[b"explicit-linker", raw_linker.as_bytes(), ABSENT.as_bytes()],
                    ),
                };
                self.linker.insert(cache_key, base_key.clone());
                base_key
            }
        } else if target.starts_with("wasm32-") || target.starts_with("wasm64-") {
            keys::key(
                keys::LINKER,
                &[
                    b"rust-lld",
                    plan.inputs.toolchain.identity.id.as_bytes(),
                    target.as_bytes(),
                ],
            )
        } else {
            self.probe_host_linker(target, &invocation.env)?
        };
        let link_args = collect_link_args(&invocation.argv);
        let link_args_canon = keys::canon(&link_args);
        let mut parts: Vec<&[u8]> = vec![base.as_bytes(), &link_args_canon];
        if let Some(inputs_digest) = user_inputs {
            parts.push(inputs_digest.as_bytes());
        }
        Ok(keys::key(keys::LINKER, &parts))
    }

    fn file_blob(&mut self, path: &Path) -> Result<String> {
        Ok(self
            .stat
            .file(path)
            .map_err(io("engine.linker"))?
            .map(|h| h.blob)
            .unwrap_or_default())
    }

    /// Digest and `--version` text of the C compiler driver a unit links with.
    ///
    /// A build script or `[env]` can put its own `cc` first on the unit's
    /// `PATH`. rustc runs that one inside the sandbox, but a version probe runs
    /// outside it, so only the `cc` found on the engine's own `PATH` is ever
    /// executed, with the engine's own environment. Any other is keyed by
    /// content, like an explicit `linker`.
    ///
    /// `ceiling: a project-chosen cc that forwards to another program does not
    /// rekey when that program changes, revisit: when probes run sandboxed`.
    fn cc_identity(
        &mut self,
        cc: Option<&Path>,
        names: &[&str],
        project_env: bool,
    ) -> Result<(String, Vec<u8>)> {
        let Some(cc) = cc else {
            return Ok((ABSENT.to_string(), Vec::new()));
        };
        let digest = self.file_blob(cc)?;
        let own_env = &self.plan.default_env;
        let own_path = xqua_os::env_get(own_env, "PATH").unwrap_or_default();
        if project_env || find_in_path(own_path, names).as_deref() != Some(cc) {
            return Ok((digest, b"unprobed".to_vec()));
        }
        let mut cmd = std::process::Command::new(cc);
        cmd.arg("--version").env_clear().envs(own_env);
        let version = xqua_os::spawn_probe(&mut cmd)
            .map(|out| out.stdout)
            .unwrap_or_default();
        Ok((digest, version))
    }

    #[cfg(target_os = "macos")]
    fn probe_host_linker(
        &mut self,
        target: &str,
        env: &BTreeMap<String, String>,
    ) -> Result<String> {
        let path = xqua_os::env_get(env, "PATH").unwrap_or_default();
        let sdkroot = xqua_os::env_get(env, "SDKROOT").unwrap_or_default();
        let dev_dir = xqua_os::env_get(env, "DEVELOPER_DIR").unwrap_or_default();
        let deploy = xqua_os::env_get(env, "MACOSX_DEPLOYMENT_TARGET").unwrap_or_default();
        let iphone_deploy = xqua_os::env_get(env, "IPHONEOS_DEPLOYMENT_TARGET").unwrap_or_default();
        let tv_deploy = xqua_os::env_get(env, "TVOS_DEPLOYMENT_TARGET").unwrap_or_default();
        let watch_deploy = xqua_os::env_get(env, "WATCHOS_DEPLOYMENT_TARGET").unwrap_or_default();
        let xr_deploy = xqua_os::env_get(env, "XROS_DEPLOYMENT_TARGET").unwrap_or_default();
        let env_fp = keys::key(
            keys::LINKER,
            &[
                path.as_bytes(),
                sdkroot.as_bytes(),
                dev_dir.as_bytes(),
                deploy.as_bytes(),
                iphone_deploy.as_bytes(),
                tv_deploy.as_bytes(),
                watch_deploy.as_bytes(),
                xr_deploy.as_bytes(),
            ],
        );
        let cache_key = (target.to_string(), env_fp);
        if let Some(base) = self.linker.get(&cache_key) {
            return Ok(base.clone());
        }
        let cc = find_in_path(path, &["cc", "clang"]);
        // `cc` and `xcrun` are shims that run the tool these variables select.
        let project_sdk = ["SDKROOT", "DEVELOPER_DIR", "TOOLCHAINS"]
            .iter()
            .any(|name| {
                xqua_os::env_get(env, name) != xqua_os::env_get(&self.plan.default_env, name)
            });
        let (digest, version) = self.cc_identity(cc.as_deref(), &["cc", "clang"], project_sdk)?;
        let (sdk_path, sdk_version) = if project_sdk {
            let clang =
                Path::new(dev_dir).join("Toolchains/XcodeDefault.xctoolchain/usr/bin/clang");
            let settings = Path::new(sdkroot).join("SDKSettings.json");
            (
                self.file_blob(&clang)?.into_bytes(),
                self.file_blob(&settings)?.into_bytes(),
            )
        } else {
            let own_env = &self.plan.default_env;
            let own_path = xqua_os::env_get(own_env, "PATH").unwrap_or_default();
            let cached = self.macos_sdk_cached(dev_dir, sdkroot, "", own_path);
            (
                cached.sdk_path.into_bytes(),
                cached.sdk_version.into_bytes(),
            )
        };
        let base = keys::key(
            keys::LINKER,
            &[
                digest.as_bytes(),
                &version,
                &sdk_path,
                &sdk_version,
                sdkroot.as_bytes(),
                dev_dir.as_bytes(),
                deploy.as_bytes(),
                iphone_deploy.as_bytes(),
                tv_deploy.as_bytes(),
                watch_deploy.as_bytes(),
                xr_deploy.as_bytes(),
                &keys::canon(&path),
            ],
        );
        self.linker.insert(cache_key, base.clone());
        Ok(base)
    }

    #[cfg(target_os = "macos")]
    fn macos_sdk_cached(
        &self,
        dev_dir: &str,
        sdkroot: &str,
        toolchains: &str,
        own_path: &str,
    ) -> crate::cc_shim::MacosSdkCache {
        let cfg_dir = self.home_root.join("build/engine/cfg");
        let cache_path =
            crate::cc_shim::MacosSdkCache::cache_path(&cfg_dir, dev_dir, sdkroot, toolchains);
        let xcrun =
            find_in_path(own_path, &["xcrun"]).unwrap_or_else(|| PathBuf::from("/usr/bin/xcrun"));
        let xcrun_stat = crate::cc_shim::stat_stamp(&xcrun);
        let xcode_select_target = std::fs::read_link("/var/db/xcode_select_link")
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        if let Some(hit) = crate::cc_shim::MacosSdkCache::load_if_fresh(
            &cache_path,
            dev_dir,
            sdkroot,
            toolchains,
            xcrun_stat.as_ref(),
            xcode_select_target.as_deref(),
        ) {
            return hit;
        }
        let own_env = &self.plan.default_env;
        let sdk_path_bytes = probe_xcrun(&xcrun, &["--show-sdk-path"], own_env);
        let sdk_ver_bytes = probe_xcrun(&xcrun, &["--show-sdk-version"], own_env);
        let sdk_path = String::from_utf8_lossy(&sdk_path_bytes).trim().to_string();
        let sdk_version = String::from_utf8_lossy(&sdk_ver_bytes).trim().to_string();
        let real_clang = probe_xcrun(&xcrun, &["--find", "clang"], own_env);
        let real_clang = {
            let s = String::from_utf8_lossy(&real_clang).trim().to_string();
            if s.is_empty() {
                find_in_path(own_path, &["clang", "cc"])
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default()
            } else {
                s
            }
        };
        let real_clangxx = {
            let p = Path::new(&real_clang).with_file_name("clang++");
            if p.is_file() {
                p.to_string_lossy().into_owned()
            } else {
                find_in_path(own_path, &["clang++", "c++"])
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default()
            }
        };
        let sdk_settings_stat = (!sdk_path.is_empty())
            .then(|| crate::cc_shim::stat_stamp(&Path::new(&sdk_path).join("SDKSettings.json")))
            .flatten();
        let entry = crate::cc_shim::MacosSdkCache {
            v: 1,
            developer_dir: dev_dir.to_string(),
            sdkroot: sdkroot.to_string(),
            toolchains: toolchains.to_string(),
            sdk_path,
            sdk_version,
            real_clang,
            real_clangxx,
            xcrun_stat,
            xcode_select_target,
            sdk_settings_stat,
        };
        let _ = entry.save(&cache_path);
        entry
    }

    fn ensure_cc_overlay(&mut self) -> Result<Option<rustc_args::ScriptCcOverlay>> {
        if let Some(cached) = &self.cc_overlay {
            return Ok(cached.clone());
        }
        let Some(xqua_exe) = self.plan.args.xqua_exe.clone() else {
            self.cc_overlay = Some(None);
            return Ok(None);
        };
        let xqua_exe = std::fs::canonicalize(&xqua_exe).unwrap_or(xqua_exe);
        let own_env = &self.plan.default_env;
        let own_path = xqua_os::env_get(own_env, "PATH").unwrap_or_default();

        #[cfg(target_os = "macos")]
        let (real_cc, real_cxx, macos_sdk_root, skip_probe_dsym) = {
            let dev_dir = xqua_os::env_get(own_env, "DEVELOPER_DIR").unwrap_or_default();
            let sdkroot = xqua_os::env_get(own_env, "SDKROOT").unwrap_or_default();
            let toolchains = xqua_os::env_get(own_env, "TOOLCHAINS").unwrap_or_default();
            let cached = self.macos_sdk_cached(dev_dir, sdkroot, toolchains, own_path);
            let cc = (!cached.real_clang.is_empty())
                .then(|| PathBuf::from(&cached.real_clang))
                .or_else(|| find_in_path(own_path, &["clang", "cc"]));
            let cxx = (!cached.real_clangxx.is_empty())
                .then(|| PathBuf::from(&cached.real_clangxx))
                .or_else(|| find_in_path(own_path, &["clang++", "c++"]));
            let sdk = (!cached.sdk_path.is_empty()).then_some(cached.sdk_path);
            (cc, cxx, sdk, true)
        };
        #[cfg(not(target_os = "macos"))]
        let (real_cc, real_cxx, macos_sdk_root, skip_probe_dsym) = {
            let cc = find_in_path(own_path, &["cc", "gcc", "clang"]);
            let cxx = find_in_path(own_path, &["c++", "g++", "clang++"]);
            (cc, cxx, None, false)
        };

        if real_cc.is_none() && real_cxx.is_none() {
            self.cc_overlay = Some(None);
            return Ok(None);
        }

        let cc_bin_dir = self.layout.target_profile_dir.join("cc-bin");
        self.host
            .fs
            .create_dir_all(&cc_bin_dir)
            .map_err(io("engine.cc_bin"))?;
        let suffix = std::env::consts::EXE_SUFFIX;
        let xqua_cc_bin = if real_cc.is_some() {
            let dst = cc_bin_dir.join(format!("xqua-cc{suffix}"));
            stage_cc_link(&xqua_exe, &dst).map_err(io("engine.cc_bin"))?;
            Some(dst)
        } else {
            None
        };
        let xqua_cxx_bin = if real_cxx.is_some() {
            let dst = cc_bin_dir.join(format!("xqua-c++{suffix}"));
            stage_cc_link(&xqua_exe, &dst).map_err(io("engine.cc_bin"))?;
            Some(dst)
        } else {
            None
        };

        let real_cc_digest = match &real_cc {
            Some(p) => Some(self.file_blob(p)?),
            None => None,
        };
        let real_cxx_digest = match &real_cxx {
            Some(p) => Some(self.file_blob(p)?),
            None => None,
        };
        let overlay = rustc_args::ScriptCcOverlay {
            xqua_cc_bin,
            xqua_cxx_bin,
            real_cc,
            real_cc_digest,
            real_cxx,
            real_cxx_digest,
            macos_sdk_root,
            skip_probe_dsym,
        };
        self.cc_bin_dir = Some(cc_bin_dir);
        self.cc_xqua_exe = Some(xqua_exe);
        self.cc_overlay = Some(Some(overlay.clone()));
        Ok(Some(overlay))
    }

    fn ensure_splice_shim(&mut self) -> Result<Option<SpliceShim>> {
        if let Some(cached) = &self.splice_shim {
            return Ok(cached.clone());
        }
        let Some(xqua_exe) = self.plan.args.xqua_exe.clone() else {
            self.splice_shim = Some(None);
            return Ok(None);
        };
        let xqua_exe = std::fs::canonicalize(&xqua_exe).unwrap_or(xqua_exe);
        let own_env = &self.plan.default_env;
        let own_path = xqua_os::env_get(own_env, "PATH").unwrap_or_default();

        #[cfg(target_os = "macos")]
        let real_ld = {
            let path_cc = find_in_path(own_path, &["cc"]);
            if path_cc
                .as_deref()
                .is_some_and(|p| p != Path::new("/usr/bin/cc"))
            {
                path_cc
            } else {
                let dev_dir = xqua_os::env_get(own_env, "DEVELOPER_DIR").unwrap_or_default();
                let sdkroot = xqua_os::env_get(own_env, "SDKROOT").unwrap_or_default();
                let toolchains = xqua_os::env_get(own_env, "TOOLCHAINS").unwrap_or_default();
                let cached = self.macos_sdk_cached(dev_dir, sdkroot, toolchains, own_path);
                (!cached.real_clang.is_empty())
                    .then(|| PathBuf::from(&cached.real_clang))
                    .or(path_cc)
                    .or_else(|| find_in_path(own_path, &["clang"]))
            }
        };
        #[cfg(all(unix, not(target_os = "macos")))]
        let real_ld = find_in_path(own_path, &["cc", "gcc", "clang"]);
        #[cfg(windows)]
        let real_ld = {
            let host_arch = msvc_arch(xqua_eco_rust::HOST_TRIPLE);
            let mut cands = Vec::new();
            let vc_tools = xqua_os::env_get(own_env, "VCTOOLSINSTALLDIR").unwrap_or_default();
            if !vc_tools.is_empty() {
                cands.push(
                    Path::new(vc_tools)
                        .join("bin")
                        .join(format!("Host{host_arch}"))
                        .join(host_arch)
                        .join("link.exe"),
                );
            }
            cands.extend(
                std::env::split_paths(own_path)
                    .map(|dir| dir.join("link.exe"))
                    .filter(|cand| !is_git_usr_bin_link(cand)),
            );
            let mut found = cands.into_iter().find(|cand| {
                if !cand.is_file() {
                    return false;
                }
                let mut cmd = std::process::Command::new(cand);
                cmd.env_clear().envs(own_env);
                xqua_os::spawn_probe(&mut cmd)
                    .is_ok_and(|out| is_msvc_linker_banner(&out.stdout, &out.stderr))
            });
            if found.is_none() {
                let own_pf86 = xqua_os::env_get(own_env, "ProgramFiles(x86)")
                    .unwrap_or(r"C:\Program Files (x86)");
                found = find_msvc_link_via_vswhere(own_pf86, host_arch, host_arch, own_env);
            }
            found
        };

        let Some(real_ld) = real_ld else {
            self.splice_shim = Some(None);
            return Ok(None);
        };

        let cc_bin_dir = self
            .cc_bin_dir
            .clone()
            .unwrap_or_else(|| self.layout.target_profile_dir.join("cc-bin"));
        self.host
            .fs
            .create_dir_all(&cc_bin_dir)
            .map_err(io("engine.cc_bin"))?;
        #[cfg(windows)]
        let shim_name = "xqua-splice-link.exe";
        #[cfg(not(windows))]
        let shim_name = "xqua-splice-cc";
        let shim_bin = cc_bin_dir.join(shim_name);
        stage_cc_link(&xqua_exe, &shim_bin).map_err(io("engine.cc_bin"))?;

        let shim = SpliceShim { shim_bin, real_ld };
        self.cc_bin_dir = Some(cc_bin_dir);
        self.cc_xqua_exe = Some(xqua_exe);
        self.splice_shim = Some(Some(shim.clone()));
        Ok(Some(shim))
    }

    #[cfg(target_os = "windows")]
    fn probe_host_linker(
        &mut self,
        target: &str,
        env: &BTreeMap<String, String>,
    ) -> Result<String> {
        let path = xqua_os::env_get(env, "PATH").unwrap_or_default();
        if target.ends_with("-msvc") {
            let vc_tools = xqua_os::env_get(env, "VCTOOLSINSTALLDIR").unwrap_or_default();
            let lib = xqua_os::env_get(env, "LIB").unwrap_or_default();
            let libpath = xqua_os::env_get(env, "LIBPATH").unwrap_or_default();
            let sdk_dir = xqua_os::env_get(env, "WINDOWSSDKDIR").unwrap_or_default();
            let sdk_ver = xqua_os::env_get(env, "WINDOWSSDKVER").unwrap_or_default();
            let pf86 =
                xqua_os::env_get(env, "ProgramFiles(x86)").unwrap_or(r"C:\Program Files (x86)");
            let env_fp = keys::key(
                keys::LINKER,
                &[
                    path.as_bytes(),
                    vc_tools.as_bytes(),
                    lib.as_bytes(),
                    libpath.as_bytes(),
                    sdk_dir.as_bytes(),
                    sdk_ver.as_bytes(),
                    pf86.as_bytes(),
                ],
            );
            let cache_key = (target.to_string(), env_fp);
            if let Some(base) = self.linker.get(&cache_key) {
                return Ok(base.clone());
            }
            let host_arch = msvc_arch(xqua_eco_rust::HOST_TRIPLE);
            let target_arch = msvc_arch(target);
            let candidates = |env: &BTreeMap<String, String>| -> Vec<PathBuf> {
                let mut out = Vec::new();
                let vc_tools = xqua_os::env_get(env, "VCTOOLSINSTALLDIR").unwrap_or_default();
                if !vc_tools.is_empty() {
                    out.push(
                        Path::new(vc_tools)
                            .join("bin")
                            .join(format!("Host{host_arch}"))
                            .join(target_arch)
                            .join("link.exe"),
                    );
                }
                let path = xqua_os::env_get(env, "PATH").unwrap_or_default();
                out.extend(
                    std::env::split_paths(path)
                        .map(|dir| dir.join("link.exe"))
                        .filter(|cand| !is_git_usr_bin_link(cand)),
                );
                out
            };
            let own_env = self.plan.default_env.clone();
            let own = candidates(&own_env);
            let mut probe_candidate = |cand: &Path| -> Result<Option<(String, Vec<u8>)>> {
                if !cand.is_file() {
                    return Ok(None);
                }
                let mut cmd = std::process::Command::new(cand);
                cmd.env_clear().envs(&own_env);
                if let Ok(out) = xqua_os::spawn_probe(&mut cmd)
                    && is_msvc_linker_banner(&out.stdout, &out.stderr)
                {
                    let digest = self
                        .stat
                        .file(cand)
                        .map_err(io("engine.linker"))?
                        .map(|h| h.blob)
                        .unwrap_or_default();
                    let mut banner = out.stdout;
                    banner.extend_from_slice(&out.stderr);
                    return Ok(Some((digest, banner)));
                }
                Ok(None)
            };
            let mut found = None;
            let mut unprobed = Vec::new();
            for cand in candidates(env) {
                if !own.contains(&cand) {
                    // Only the project put this one on the search path: it is
                    // keyed by content and never run here.
                    if cand.is_file() {
                        unprobed.push(cand);
                    }
                    continue;
                }
                if let Some(hit) = probe_candidate(&cand)? {
                    found = Some(hit);
                    break;
                }
            }
            if found.is_none() {
                let own_pf86 = xqua_os::env_get(&own_env, "ProgramFiles(x86)")
                    .unwrap_or(r"C:\Program Files (x86)");
                if let Some(vs_link) =
                    find_msvc_link_via_vswhere(own_pf86, host_arch, target_arch, &own_env)
                {
                    found = probe_candidate(&vs_link)?;
                }
            }
            let (digest, mut banner) = found.unwrap_or_else(|| (ABSENT.to_string(), Vec::new()));
            for cand in &unprobed {
                banner.extend_from_slice(b"\0unprobed\0");
                banner.extend_from_slice(self.file_blob(cand)?.as_bytes());
            }
            let base = keys::key(
                keys::LINKER,
                &[
                    digest.as_bytes(),
                    &banner,
                    lib.as_bytes(),
                    libpath.as_bytes(),
                    sdk_dir.as_bytes(),
                    sdk_ver.as_bytes(),
                    &keys::canon(&path),
                ],
            );
            self.linker.insert(cache_key, base.clone());
            return Ok(base);
        }
        let cache_key = (target.to_string(), path.to_string());
        if let Some(base) = self.linker.get(&cache_key) {
            return Ok(base.clone());
        }
        let cc = find_in_path(path, &["gcc.exe", "cc.exe"]);
        let (digest, version) = self.cc_identity(cc.as_deref(), &["gcc.exe", "cc.exe"], false)?;
        let base = keys::key(
            keys::LINKER,
            &[digest.as_bytes(), &version, &keys::canon(&path)],
        );
        self.linker.insert(cache_key, base.clone());
        Ok(base)
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    fn probe_host_linker(
        &mut self,
        target: &str,
        env: &BTreeMap<String, String>,
    ) -> Result<String> {
        let path = xqua_os::env_get(env, "PATH").unwrap_or_default();
        let cache_key = (target.to_string(), path.to_string());
        if let Some(base) = self.linker.get(&cache_key) {
            return Ok(base.clone());
        }
        let cc = find_in_path(path, &["cc"]);
        let (digest, version) = self.cc_identity(cc.as_deref(), &["cc"], false)?;
        let base = keys::key(
            keys::LINKER,
            &[digest.as_bytes(), &version, &keys::canon(&path)],
        );
        self.linker.insert(cache_key, base.clone());
        Ok(base)
    }

    fn slot_path(&self, unit: usize) -> PathBuf {
        let u = &self.graph().units[unit];
        self.layout.units_for(u.key.kind).join(format!(
            "{}-{}.json",
            u.metadata,
            u.key.mode.as_str()
        ))
    }

    fn side_path(&self, unit: usize, ext: &str) -> PathBuf {
        let u = &self.graph().units[unit];
        self.layout.units_for(u.key.kind).join(format!(
            "{}-{}.{ext}",
            u.metadata,
            u.key.mode.as_str()
        ))
    }

    fn vendor_entry(&self, unit: usize) -> Option<(String, String)> {
        self.graph().pkg(unit).registry.as_ref().map(|r| {
            (
                format!("<vendor:{}/{}>", r.crate_id.as_str(), r.dir_name()),
                r.tree.clone(),
            )
        })
    }

    /// The current digest of one manifest entry.
    fn current(&mut self, unit: usize, name: &str) -> Result<String> {
        if let Some((vendor, tree)) = self.vendor_entry(unit)
            && vendor == name
        {
            return Ok(tree);
        }
        if name == "<package-tree>" {
            return self.package_tree(unit, &mut |_, _, _| {});
        }
        let Some(path) = self.manifest_path(unit, name) else {
            return Ok(ABSENT.to_string());
        };
        self.stat
            .path(&path, &mut |_, _, _| {})
            .map_err(hash_error(&self.plan.graph, unit))
    }

    /// The path of one manifest entry. `None` for a malformed name.
    fn manifest_path(&self, unit: usize, name: &str) -> Option<PathBuf> {
        let path = if name == "<PKG>" {
            self.graph().pkg(unit).manifest.dir.clone()
        } else if let Some(rel) = name.strip_prefix("<PKG>/") {
            if rel.is_empty()
                || rel
                    .split('/')
                    .any(|p| p.is_empty() || p == "." || p == "..")
            {
                return None;
            }
            let mut out = self.graph().pkg(unit).manifest.dir.clone();
            for part in rel.split('/') {
                out.push(part);
            }
            out
        } else if let Some(rel) = name.strip_prefix("<STORE_RUNS>/") {
            if rel.is_empty()
                || rel
                    .split('/')
                    .any(|p| p.is_empty() || p == "." || p == "..")
            {
                return None;
            }
            let mut out = self.layout.store_runs.clone();
            for part in rel.split('/') {
                out.push(part);
            }
            out
        } else if let Some(rel) = name.strip_prefix("<WS>/") {
            if rel.is_empty()
                || rel
                    .split('/')
                    .any(|p| p.is_empty() || p == "." || p == "..")
            {
                return None;
            }
            let mut out = self.plan.inputs.workspace_root.clone();
            for part in rel.split('/') {
                out.push(part);
            }
            out
        } else {
            PathBuf::from(name)
        };
        Some(path)
    }

    /// The files and folders that the unit's previous slot names: the worker looks at
    /// the young ones before the unit starts. Of a tree, only files that are young
    /// already are listed. Nothing for a gate, which trusts no look, and for a registry
    /// unit, whose crate is checked as a whole.
    fn known_inputs(&mut self, unit: usize) -> BTreeSet<PathBuf> {
        let mut known = BTreeSet::new();
        let registry = self.graph().pkg(unit).registry.is_some();
        if self.gate || registry || !cfg!(target_os = "linux") {
            return known;
        }
        let slot = std::fs::read(self.slot_path(unit)).ok();
        let Some(slot) = slot.and_then(|bytes| serde_json::from_slice::<Slot>(&bytes).ok()) else {
            return known;
        };
        let sentinels = self.stat.sentinels().to_vec();
        let mut young = BTreeSet::new();
        let mut seen = |path: &Path, stat: &Stat, _: &str| {
            if window_racy(stat, &sentinels) {
                young.insert(path.to_path_buf());
            }
        };
        for name in slot.manifest.keys() {
            // An error here is one of the unit itself, which reports it.
            if name == "<package-tree>" {
                let _ = self.package_tree(unit, &mut seen);
            } else if let Some(path) = self.manifest_path(unit, name) {
                if path.is_dir() {
                    let _ = self.stat.path(&path, &mut seen);
                } else {
                    known.insert(path);
                }
            }
        }
        known.append(&mut young);
        if let Some(patch) = &slot.read_patch {
            let root = self.unit_read_patch_root(unit);
            // The capture names them below the real root.
            let real = canon_simplified(self.host, &root);
            for entry in &patch.entries {
                match entry {
                    ReadPatchEntry::File { path, .. }
                    | ReadPatchEntry::Dir { path, .. }
                    | ReadPatchEntry::DirExists { path } => {
                        known.extend([root.join(path), real.join(path)]);
                    }
                    ReadPatchEntry::Absent { .. } | ReadPatchEntry::Symlink { .. } => {}
                }
            }
        }
        known.retain(|path| {
            !path.starts_with(&self.layout.engine_dir) && !path.starts_with(&self.layout.store_runs)
        });
        known
    }

    fn package_tree(
        &mut self,
        unit: usize,
        seen: &mut dyn FnMut(&Path, &Stat, &str),
    ) -> Result<String> {
        if let Some((_, tree)) = self.vendor_entry(unit) {
            return Ok(tree);
        }
        let pkg_idx = self.graph().units[unit].key.pkg;
        let pkg = &self.graph().packages[pkg_idx];
        let dir = pkg.manifest.dir.clone();
        let mut skip_targets = vec![
            self.plan.inputs.workspace_root.join("target"),
            self.plan.ctx.root.join("target"),
            self.plan.target_dir().to_path_buf(),
        ];
        if let Ok(canon_target) =
            std::fs::canonicalize(self.plan.target_dir()).map(xqua_os::simplify_windows_verbatim)
            && !skip_targets.contains(&canon_target)
        {
            skip_targets.push(canon_target);
        }
        if self.plan.is_external_path_pkg(pkg_idx) {
            skip_targets.push(dir.join("target"));
            if let Some(ext_ws_root) = &pkg.ext_ws_root {
                skip_targets.push(ext_ws_root.join("target"));
            }
        }
        let engine = self.layout.engine_dir.clone();
        let skip = move |path: &Path| -> bool {
            path.file_name().is_some_and(|n| n == ".git")
                || skip_targets.iter().any(|t| path == t)
                || path.starts_with(&engine)
                || path.join("Cargo.toml").is_file()
        };
        self.stat
            .tree(&dir, &skip, seen)
            .map_err(hash_error(&self.plan.graph, unit))
    }

    fn check_fresh(&mut self, unit: usize) -> Result<Freshness> {
        let graph = &self.plan.graph;
        let is_run = graph.units[unit].key.target == Target::Run;
        if self.gate && (is_run || graph.pkg(unit).registry.is_none()) {
            return Ok(Freshness::Stale(RerunReason {
                code: "gate_forced".to_string(),
                details: Vec::new(),
            }));
        }
        let bytes = match std::fs::read(self.slot_path(unit)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if self.placement[unit] != Some(Placement::Shared)
                    && self.kept_eligible(unit)
                    && self.try_kept(unit, None)?
                {
                    return Ok(Freshness::Fresh);
                }
                return Ok(Freshness::Stale(RerunReason {
                    code: "cold_slot".to_string(),
                    details: Vec::new(),
                }));
            }
            Err(_) => {
                return Ok(Freshness::Stale(RerunReason {
                    code: "corrupt_slot".to_string(),
                    details: Vec::new(),
                }));
            }
        };
        let Ok(slot) = serde_json::from_slice::<Slot>(&bytes) else {
            return Ok(Freshness::Stale(RerunReason {
                code: "corrupt_slot".to_string(),
                details: Vec::new(),
            }));
        };
        if slot.v != 1 {
            return Ok(Freshness::Stale(RerunReason {
                code: "corrupt_slot".to_string(),
                details: Vec::new(),
            }));
        }
        if slot.origin == Origin::Local && !self.incremental.is_on() {
            return Ok(Freshness::Stale(RerunReason {
                code: "local_off".to_string(),
                details: Vec::new(),
            }));
        }
        let active_key = slot.key.clone();
        let pre_incr = self.pre_incr[unit].as_ref();
        let checked = if pre_incr.is_none_or(|(pre, _)| *pre != slot.pre) {
            self.check_slot(unit, slot)
        } else {
            let clean = self.place_incremental(unit);
            let checked = self.check_slot(unit, slot);
            if !matches!(checked, Ok(Freshness::Fresh)) {
                // The store is asked with the clean key first.
                self.restore(unit, clean);
            }
            checked
        }?;
        if matches!(checked, Freshness::Fresh) {
            return Ok(Freshness::Fresh);
        }
        if self.placement[unit] != Some(Placement::Shared)
            && self.kept_eligible(unit)
            && self.try_kept(unit, Some(&active_key))?
        {
            return Ok(Freshness::Fresh);
        }
        Ok(checked)
    }

    fn kept_eligible(&mut self, unit: usize) -> bool {
        if self.gate || self.plan.unit_forces_checkout(unit) {
            return false;
        }
        let target = self.plan.graph.units[unit].key.target;
        if matches!(
            target,
            Target::Run
                | Target::Example(_)
                | Target::LibTest
                | Target::BinTest(_)
                | Target::Test(_)
                | Target::ExampleTest(_)
                | Target::Bench(_)
        ) {
            return false;
        }
        let Some(inv) = self.invocations[unit].clone() else {
            return false;
        };
        !self.links_with_project(unit, &inv)
    }

    fn try_kept(&mut self, unit: usize, active_key: Option<&str>) -> Result<bool> {
        let pre = self.pre[unit].clone();
        let candidates = crate::kept::list(&self.layout.engine_dir, &pre);
        for cand in candidates {
            if active_key == Some(cand.key.as_str()) {
                continue;
            }
            let Ok(slot) = serde_json::from_slice::<Slot>(&cand.slot_bytes) else {
                continue;
            };
            if slot.v != 1
                || slot.pre != pre
                || slot.key != cand.key
                || (slot.origin == Origin::Local && !self.incremental.is_on())
            {
                continue;
            }
            let Ok((manifest, _)) = self.check_slot_inputs_inner(unit, &slot, false)? else {
                continue;
            };
            let outputs = self.output_paths(unit);
            if !crate::kept::restore(
                &self.layout.engine_dir,
                &pre,
                &slot.key,
                &outputs,
                &slot.outputs,
            )? {
                continue;
            }
            self.write_slot(unit, &slot)?;
            self.apply_fresh_compile_slot(unit, &slot, &manifest);
            return Ok(true);
        }
        Ok(false)
    }

    /// Verify slot `pre` (or `outline_pre` when eligible), sandbox, manifest,
    /// env_deps, key, and ReadPatch without checking outputs on disk.
    /// Returns `Ok((manifest, used_outline_cutoff))` on match.
    #[allow(clippy::type_complexity)]
    fn check_slot_inputs_inner(
        &mut self,
        unit: usize,
        slot: &Slot,
        allow_outline_cutoff: bool,
    ) -> Result<std::result::Result<(BTreeMap<String, String>, bool), Freshness>> {
        let graph = &self.plan.graph;
        let is_run = graph.units[unit].key.target == Target::Run;
        let mut used_outline_cutoff = false;
        if slot.pre != self.pre[unit] {
            let can_outline = allow_outline_cutoff
                && !is_run
                && !self.forbid_outline_skip[unit]
                && self.outline_eligible_unit(unit)
                && self.outline_pre[unit].is_some()
                && slot.outline_pre == self.outline_pre[unit];
            if can_outline {
                used_outline_cutoff = true;
            } else if self.read_patch_mode != ReadPatchMode::Off && slot.read_patch_status == "off"
            {
                return Ok(Err(Freshness::Stale(RerunReason {
                    code: "read_patch_off".to_string(),
                    details: Vec::new(),
                })));
            } else {
                let details = if self.why_rerun {
                    slot.pre_parts
                        .as_ref()
                        .map(|old| self.pre_parts[unit].diff(old, MAX_WHY_DETAILS))
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                return Ok(Err(Freshness::Stale(RerunReason {
                    code: "pre_changed".to_string(),
                    details,
                })));
            }
        }
        if self.sandbox_unenforced(unit, &slot.sandbox, slot.sandbox_network) {
            return Ok(Err(Freshness::Stale(RerunReason {
                code: "sandbox_unenforced".to_string(),
                details: Vec::new(),
            })));
        }
        let mut manifest = BTreeMap::new();
        let mut absent_inputs = Vec::new();
        for name in slot.manifest.keys() {
            let digest = self.current(unit, name)?;
            if digest == ABSENT {
                if !self.why_rerun {
                    return Ok(Err(Freshness::Stale(RerunReason {
                        code: "input_absent".to_string(),
                        details: Vec::new(),
                    })));
                }
                absent_inputs.push(name.clone());
                if absent_inputs.len() >= MAX_WHY_DETAILS {
                    break;
                }
            } else {
                manifest.insert(name.clone(), digest);
            }
        }
        if !absent_inputs.is_empty() {
            return Ok(Err(Freshness::Stale(RerunReason {
                code: "input_absent".to_string(),
                details: absent_inputs,
            })));
        }
        let env_deps: BTreeMap<String, String> = slot
            .env_deps
            .keys()
            .map(|name| (name.clone(), self.env_value(unit, name)))
            .collect();
        let domain = if is_run { BS_KEY } else { RUSTC_KEY };
        let key = keys::key(
            domain,
            &[
                self.pre[unit].as_bytes(),
                &keys::canon(&manifest),
                &keys::canon(&env_deps),
            ],
        );
        if !used_outline_cutoff && key != slot.key {
            let changed_inputs: Vec<String> = slot
                .manifest
                .iter()
                .filter(|(k, v)| manifest.get(*k) != Some(*v))
                .map(|(k, _)| k.clone())
                .take(MAX_WHY_DETAILS)
                .collect();
            if !changed_inputs.is_empty() {
                return Ok(Err(Freshness::Stale(RerunReason {
                    code: "input_changed".to_string(),
                    details: changed_inputs,
                })));
            }
            let changed_envs: Vec<String> = slot
                .env_deps
                .iter()
                .filter(|(k, v)| env_deps.get(*k) != Some(*v))
                .map(|(k, _)| k.clone())
                .take(MAX_WHY_DETAILS)
                .collect();
            if !changed_envs.is_empty() {
                return Ok(Err(Freshness::Stale(RerunReason {
                    code: "env_dep_changed".to_string(),
                    details: changed_envs,
                })));
            }
            return Ok(Err(Freshness::Stale(RerunReason {
                code: "corrupt_slot".to_string(),
                details: Vec::new(),
            })));
        }
        if used_outline_cutoff {
            let changed_inputs: Vec<String> = slot
                .manifest
                .iter()
                .filter(|(k, v)| manifest.get(*k) != Some(*v))
                .map(|(k, _)| k.clone())
                .take(MAX_WHY_DETAILS)
                .collect();
            if !changed_inputs.is_empty() {
                return Ok(Err(Freshness::Stale(RerunReason {
                    code: "input_changed".to_string(),
                    details: changed_inputs,
                })));
            }
            let changed_envs: Vec<String> = slot
                .env_deps
                .iter()
                .filter(|(k, v)| env_deps.get(*k) != Some(*v))
                .map(|(k, _)| k.clone())
                .take(MAX_WHY_DETAILS)
                .collect();
            if !changed_envs.is_empty() {
                return Ok(Err(Freshness::Stale(RerunReason {
                    code: "env_dep_changed".to_string(),
                    details: changed_envs,
                })));
            }
        }
        if is_run
            && self.placement[unit] == Some(Placement::Shared)
            && self.store.run_meta_key(&self.pre[unit]).as_deref() != Some(slot.key.as_str())
        {
            return Ok(Err(Freshness::Stale(RerunReason {
                code: "shared_run_meta_changed".to_string(),
                details: Vec::new(),
            })));
        }
        match self.check_slot_read_patch(unit, slot)? {
            Freshness::Fresh => {
                if let Some(patch) = &slot.read_patch {
                    self.observe_lockfile_reader(unit, patch);
                }
            }
            stale => return Ok(Err(stale)),
        }
        Ok(Ok((manifest, used_outline_cutoff)))
    }

    fn apply_fresh_compile_slot(
        &mut self,
        unit: usize,
        slot: &Slot,
        manifest: &BTreeMap<String, String>,
    ) {
        self.produced[unit] = Some(Produced {
            rmeta: slot.outputs.get("rmeta").cloned(),
            link: slot.outputs.get("link").cloned(),
        });
        self.produced_outline[unit] = slot.outline.clone();
        if slot
            .outputs
            .get("diagnostics")
            .is_some_and(|blob| !blob.is_empty() && blob != empty_diag_blob())
        {
            self.replay_diagnostics(unit);
        }
        if slot.origin == Origin::Local {
            self.origin[unit] = Origin::Local;
        }
        self.key[unit] = slot.key.clone();
        self.reports[unit].key = slot.key.clone();
        self.reports[unit].fresh = true;
        self.reports[unit].stable_path_eligible = self.stable_eligible(unit, manifest);
        self.reports[unit].read_patch_status = if self.read_patch_mode == ReadPatchMode::Off {
            "off".to_string()
        } else {
            slot.read_patch_status.clone()
        };
        self.reports[unit].read_patch_entries = if self.read_patch_mode == ReadPatchMode::Off {
            0
        } else {
            slot.read_patch
                .as_ref()
                .map_or(0, |p| p.entries.len() as u32)
        };
    }

    /// Whether what `slot` records still holds under the unit's present key.
    fn check_slot(&mut self, unit: usize, slot: Slot) -> Result<Freshness> {
        let is_run = self.plan.graph.units[unit].key.target == Target::Run;
        let (manifest, used_outline_cutoff) =
            match self.check_slot_inputs_inner(unit, &slot, true)? {
                Ok(ok) => ok,
                Err(stale) => return Ok(stale),
            };
        // Outputs must still carry their recorded digests.
        let outputs = self.output_paths(unit);
        let mut bad_outputs = Vec::new();
        for (name, recorded) in &slot.outputs {
            let matches = match outputs.get(name) {
                Some(path) if name == "out_dir" => {
                    let current = self
                        .stat
                        .out_dir_tree(path)
                        .map_err(hash_error(&self.plan.graph, unit))?;
                    &current == recorded
                }
                Some(path) => match self
                    .stat
                    .file(path)
                    .map_err(hash_error(&self.plan.graph, unit))?
                {
                    Some(hashed) => &hashed.blob == recorded,
                    None => false,
                },
                None => false,
            };
            if !matches {
                if !self.why_rerun {
                    return Ok(Freshness::Stale(RerunReason {
                        code: "output_missing_or_changed".to_string(),
                        details: Vec::new(),
                    }));
                }
                bad_outputs.push(name.clone());
                if bad_outputs.len() >= MAX_WHY_DETAILS {
                    break;
                }
            }
        }
        if !bad_outputs.is_empty() {
            return Ok(Freshness::Stale(RerunReason {
                code: "output_missing_or_changed".to_string(),
                details: bad_outputs,
            }));
        }
        let graph = &self.plan.graph;
        if is_run {
            let text = std::fs::read(self.side_path(unit, "directives")).unwrap_or_default();
            let pkg = graph.pkg(unit).manifest.name.clone();
            let directives = match self.parse_run(unit, &String::from_utf8_lossy(&text), &pkg) {
                // A refused directive re-executes, which then fails.
                Ok(d) if d.errors.is_empty() => d,
                _ => {
                    return Ok(Freshness::Stale(RerunReason {
                        code: "directives_invalid".to_string(),
                        details: Vec::new(),
                    }));
                }
            };
            self.directives[unit] = Some(directives);
            self.runs[unit] = Some(RunProduced {
                directives_blob: slot.outputs.get("directives").cloned().unwrap_or_default(),
                out_dir: slot.outputs.get("out_dir").cloned().unwrap_or_default(),
                bs_key: slot.key.clone(),
                upstream: self.upstream[unit].clone(),
            });
            if slot.origin == Origin::Local {
                self.origin[unit] = Origin::Local;
            }
            self.key[unit] = slot.key.clone();
            self.reports[unit].key = slot.key;
            self.reports[unit].fresh = true;
            self.reports[unit].stable_path_eligible = self.stable_eligible(unit, &manifest);
            self.reports[unit].read_patch_status = if self.read_patch_mode == ReadPatchMode::Off {
                "off".to_string()
            } else {
                slot.read_patch_status.clone()
            };
            self.reports[unit].read_patch_entries = if self.read_patch_mode == ReadPatchMode::Off {
                0
            } else {
                slot.read_patch
                    .as_ref()
                    .map_or(0, |p| p.entries.len() as u32)
            };
        } else {
            if used_outline_cutoff {
                self.outline_skipped[unit] = true;
                self.reports[unit].outline_cutoff = true;
            }
            self.apply_fresh_compile_slot(unit, &slot, &manifest);
        }
        if !slot.read_patch_backend.is_empty() {
            self.observed_read_patch_backend
                .get_or_insert_with(|| slot.read_patch_backend.clone());
        }
        Ok(Freshness::Fresh)
    }

    /// Parse a run's directives under cargo's `RUSTC_BOOTSTRAP` rule, with
    /// the forwarded caller value (none in a gate).
    fn parse_run(&self, unit: usize, text: &str, pkg: &str) -> Result<script::Directives> {
        let mut directives = script::parse_directives(text, pkg)?;
        let manifest = &self.graph().pkg(unit).manifest;
        let identity = &self.plan.inputs.toolchain.identity;
        let nightly = match &identity.cargo_version {
            Some(cargo) => cargo.contains("-nightly") || cargo.contains("-dev"),
            None => identity.release.contains("-nightly") || identity.release.contains("-dev"),
        };
        script::rustc_bootstrap(
            &mut directives,
            &format!("build script of `{} v{}`", manifest.name, manifest.version),
            manifest.lib.as_ref().map(|lib| lib.name.as_str()),
            xqua_os::env_get(&self.plan.caller_env, "RUSTC_BOOTSTRAP"),
            nightly,
        );
        Ok(directives)
    }

    /// Print a run's script errors and fail it (exit 101, as cargo does).
    fn script_errors(&mut self, unit: usize, directives: &script::Directives) -> Result<bool> {
        if directives.errors.is_empty() {
            return Ok(false);
        }
        self.claims[unit] = None;
        let duration_ms = self.reports[unit]
            .action_key
            .is_some()
            .then_some(self.reports[unit].duration_ms);
        let kind = self.fail(
            unit,
            101,
            "exited",
            None,
            UnitOutcome::FailedExit(101),
            duration_ms,
        )?;
        for error in &directives.errors {
            let manifest = &self.graph().pkg(unit).manifest;
            let line = format!("error: {}@{}: {error}", manifest.name, manifest.version);
            self.say(kind, line);
        }
        Ok(true)
    }

    fn stable_eligible(&self, unit: usize, manifest: &BTreeMap<String, String>) -> bool {
        let graph = self.graph();
        let pkg = graph.pkg(unit);
        if pkg.registry.is_some()
            || !matches!(graph.units[unit].key.target, Target::Lib | Target::Bin(_))
        {
            return false;
        }
        let canon_pkg = xqua_os::simplify_windows_verbatim(
            std::fs::canonicalize(&pkg.manifest.dir).unwrap_or_else(|_| pkg.manifest.dir.clone()),
        );
        manifest.keys().all(|key| {
            key == "<PKG>"
                || key.strip_prefix("<PKG>/").is_some_and(|rel| {
                    !rel.is_empty()
                        && !rel
                            .split('/')
                            .any(|part| part.is_empty() || part == "." || part == "..")
                })
                || resolve_within_pkg(Path::new(key), &canon_pkg).is_some()
        })
    }

    /// The files a unit's slot outputs name.
    fn output_paths(&self, unit: usize) -> BTreeMap<String, PathBuf> {
        let graph = self.graph();
        let mut out = BTreeMap::new();
        if graph.units[unit].key.target == Target::Run {
            out.insert("directives".to_string(), self.side_path(unit, "directives"));
            out.insert("out_dir".to_string(), self.run_out[unit].clone());
            return out;
        }
        let art = rustc_args::artifacts(graph, &self.layout, unit);
        if let Some(rmeta) = art.rmeta {
            out.insert("rmeta".to_string(), rmeta);
        }
        if let Some(link) = art.link {
            out.insert("link".to_string(), link);
        }
        if let Some(cdylib) = art.cdylib {
            out.insert("cdylib".to_string(), cdylib);
        }
        if let Some(staticlib) = art.staticlib {
            out.insert("staticlib".to_string(), staticlib);
        }
        out.insert("diagnostics".to_string(), self.side_path(unit, "diag"));
        out
    }

    /// Refuse a directory that is not below the engine dir or the shared runs. The
    /// names of packages and profiles are part of such paths.
    /// Returns that root.
    fn require_owned(&self, dir: &Path) -> Result<&Path> {
        [&self.layout.engine_dir, &self.layout.store_runs]
            .into_iter()
            .find(|root| lies_below(root, dir))
            .map(PathBuf::as_path)
            .ok_or_else(|| {
                Error::invariant(
                    "engine.out_dir",
                    format!("{} is not a build directory of xqua", dir.display()),
                )
            })
    }

    /// The job of a unit that nothing can give a result for. Once it is built again, it
    /// gets an empty folder and is still compiled clean, so that a first edit is shared.
    /// With a folder, it is compiled incrementally.
    fn start(&mut self, unit: usize) -> Result<Job> {
        if let Some(dir) = self.incr_dir[unit].clone() {
            if dir.path().is_dir() {
                self.claims[unit] = None;
                self.deferred[unit] = None;
                self.place_incremental(unit);
                self.origin[unit] = Origin::Local;
                self.incr[unit] = true;
            } else if self.built_before(unit) {
                let made = self.host.fs.create_dir_all(dir.path());
                made.map_err(io("engine.incremental"))?;
            }
        }
        self.job(unit)
    }

    /// Whether this checkout has a slot or an output of the unit. A racy result has no
    /// slot.
    fn built_before(&self, unit: usize) -> bool {
        self.slot_path(unit).exists() || self.output_paths(unit).values().any(|path| path.exists())
    }

    /// Give a prepared unit the key and placement of an incremental compile. Returns
    /// what it had.
    fn place_incremental(&mut self, unit: usize) -> Placed {
        let (pre, parts) = self.pre_incr[unit].clone().unwrap_or_default();
        let placement = self.placement[unit];
        let portable = placement.map(|_| Placement::Fallback(FallbackWhy::Incremental));
        let new = Placed {
            pre,
            parts,
            placement: portable,
        };
        self.restore(unit, new)
    }

    fn restore(&mut self, unit: usize, placed: Placed) -> Placed {
        self.reports[unit].pre = placed.pre.clone();
        Placed {
            pre: std::mem::replace(&mut self.pre[unit], placed.pre),
            parts: std::mem::replace(&mut self.pre_parts[unit], placed.parts),
            placement: std::mem::replace(&mut self.placement[unit], placed.placement),
        }
    }

    /// The action spec of a unit about to run. A shared unit gets its fixed
    /// scratch and, when it holds one, a duplicate of its claim for the
    /// supervisor group.
    fn job(&mut self, unit: usize) -> Result<Job> {
        let mut invocation = self.invocations[unit].clone().ok_or_else(|| {
            Error::invariant("engine.invalid_transition", "dispatch before prepare")
        })?;
        let is_run = self.plan.graph.units[unit].key.target == Target::Run;
        let shared = self.placement[unit] == Some(Placement::Shared);
        let splice_eligible = !is_run
            && !self.gate
            && !shared
            && self.plan.link_splice.active != xqua_home::LinkSplice::Off
            && {
                let u = &self.plan.graph.units[unit];
                u.key.mode == UnitMode::Build
                    && (!self.plan.explicit_target || u.key.kind == CompileKind::Target)
                    && !u.key.profile.base_release
                    && u.key.profile.opt_level == "0"
                    && matches!(
                        u.lto,
                        crate::graph::Lto::Off
                            | crate::graph::Lto::OnlyObject
                            | crate::graph::Lto::ObjectAndBitcode
                    )
                    && matches!(
                        u.key.target,
                        Target::Bin(_)
                            | Target::Example(_)
                            | Target::LibTest
                            | Target::BinTest(_)
                            | Target::Test(_)
                            | Target::ExampleTest(_)
                    )
                    && self.plan.linker_for(u.key.kind).is_none()
            }
            && !invocation
                .argv
                .iter()
                .any(|a| a.starts_with("-Clinker=") || a.starts_with("linker="));
        if splice_eligible && let Some(shim) = self.ensure_splice_shim()? {
            let sdir = self.layout.target_profile_dir.join("splice").join(format!(
                "{}-{}",
                self.plan.graph.pkg(unit).manifest.name,
                self.plan.graph.units[unit].metadata
            ));
            invocation.argv.push("-C".into());
            invocation
                .argv
                .push(format!("linker={}", shim.shim_bin.display()));
            xqua_os::env_upsert(
                &mut invocation.env,
                "XQUA_LD_REAL",
                shim.real_ld.to_string_lossy().into_owned(),
            );
            xqua_os::env_upsert(
                &mut invocation.env,
                "XQUA_LD_SPLICE_DIR",
                sdir.to_string_lossy().into_owned(),
            );
            xqua_os::env_upsert(
                &mut invocation.env,
                "XQUA_LD_MODE",
                self.plan.link_splice.active.as_str().to_string(),
            );
            self.splice_dir[unit] = Some(sdir);
        }
        let thinlto_eligible = !is_run
            && !self.gate
            && self.incr_dir[unit].is_none()
            && self.plan.graph.units[unit].lto == crate::graph::Lto::Run(Some("thin"))
            && (!xqua_os::in_suite()
                || std::env::var_os("XQUA_THINLTO_CACHE").as_deref()
                    == Some(std::ffi::OsStr::new("1")))
            && xqua_os::env_get(&self.plan.caller_env, "CARGO_INCREMENTAL") != Some("0")
            && xqua_os::env_get(&self.plan.caller_env, "XQUA_THINLTO_CACHE") != Some("0")
            && self.plan.args.incremental != Some(xqua_home::IncrementalMode::Off);
        if thinlto_eligible {
            let tdir = self.layout.target_profile_dir.join("thinlto").join(format!(
                "{}-{}",
                self.plan.graph.crate_name(unit),
                self.plan.graph.units[unit].metadata
            ));
            self.thinlto_dir[unit] = Some(tdir);
        } else {
            self.thinlto_dir[unit] = None;
        }
        let graph = &self.plan.graph;
        // The writable directories, open from here until the unit starts.
        let mut held = Vec::new();
        let tool = if is_run {
            let out = self.run_out[unit].clone();
            let root = self.require_owned(&out)?;
            if shared {
                // Under the claim: a leftover root is a dead producer's.
                self.store.reset_run_root(self.host, &self.pre[unit])?;
            } else {
                let _ = std::fs::remove_dir_all(&out);
            }
            held.push(HeldDir::create_below(root, &out).map_err(io("engine.out_dir"))?);
            if let Some(cc_cache) = &self.cc_cache_dir[unit] {
                let cc_root = self.require_owned(cc_cache)?;
                held.push(HeldDir::create_below(cc_root, cc_cache).map_err(io("engine.out_dir"))?);
            }
            // cargo runs the hard-linked `build-script-build` name on Unix; on
            // Windows, hard-linking an executed binary pins the inode and can
            // trigger LNK1104 on the next relink of `build_script_build-<hash>.exe`.
            let compile = graph.script_compile(unit);
            let built = rustc_args::artifacts(graph, &self.layout, compile)
                .link
                .unwrap_or_default();
            #[cfg(not(windows))]
            let stage_res = {
                let _ = std::fs::remove_file(&invocation.program);
                std::fs::hard_link(&built, &invocation.program)
                    .or_else(|_| std::fs::copy(&built, &invocation.program).map(|_| ()))
            };
            #[cfg(windows)]
            let stage_res = {
                unlink_stale_file(&invocation.program);
                std::fs::copy(&built, &invocation.program).map(|_| ())
            };
            stage_res.map_err(|e| {
                Error::from_io(
                    "engine.script_bin",
                    std::io::Error::new(e.kind(), format!("{}: {e}", built.display())),
                )
            })?;
            tool_at(&invocation.argv[0], &invocation.program, String::new())?
        } else {
            if graph.is_integration_test(unit) {
                let tmp = self.plan.target_dir().join("tmp");
                xqua_bridge::validate_target_dir_chain(
                    self.plan.containment_root(),
                    self.plan.target_dir(),
                    &tmp,
                    true,
                )?;
                self.host.barrier()?;
                held.push(HeldDir::create(&tmp).map_err(io("engine.out_dir"))?);
                xqua_bridge::validate_target_dir_chain(
                    self.plan.containment_root(),
                    self.plan.target_dir(),
                    &tmp,
                    true,
                )?;
            }
            let art = rustc_args::artifacts(graph, &self.layout, unit);
            let root = self.require_owned(&art.out_dir)?;
            held.push(HeldDir::create_below(root, &art.out_dir).map_err(io("engine.out_dir"))?);
            if let Some(dir) = self.incr_dir[unit].as_ref().filter(|_| self.incr[unit]) {
                let root = self.require_owned(dir.path())?;
                let dir = HeldDir::create_below(root, dir.path());
                held.push(dir.map_err(io("engine.incremental"))?);
            }
            if let Some(sdir) = &self.splice_dir[unit] {
                let sroot = self.require_owned(sdir)?;
                held.push(HeldDir::create_below(sroot, sdir).map_err(io("engine.out_dir"))?);
            }
            if let Some(tdir) = &self.thinlto_dir[unit] {
                let troot = self.require_owned(tdir)?;
                held.push(HeldDir::create_below(troot, tdir).map_err(io("engine.out_dir"))?);
            }
            #[cfg(windows)]
            unlink_stale_link_outputs(&art);
            #[cfg(target_os = "macos")]
            for path in [&art.link, &art.cdylib, &art.staticlib]
                .into_iter()
                .flatten()
            {
                let _ = std::fs::remove_file(path);
            }
            // Only code that runs in the compiler can read them.
            if self.runs_project_code(unit) {
                let stem = format!("{}-{}", graph.crate_name(unit), graph.units[unit].extra);
                clear_outputs(self.host.fs, &art.out_dir, &stem).map_err(io("engine.out_dir"))?;
            }
            if graph.units[unit].key.mode == UnitMode::Clippy {
                self.clippy_tool
                    .clone()
                    .expect("clippy_tool resolved for Clippy mode")
            } else {
                self.rustc_tool.clone()
            }
        };
        let known_inputs = self.known_inputs(unit);
        let pipelined = graph.is_pure_rlib(unit) && graph.units[unit].key.mode == UnitMode::Build;
        let mut inherit = match &self.claims[unit] {
            Some(claim) => vec![claim.inheritable().map_err(io("build.shared_claim"))?],
            None => Vec::new(),
        };
        let read_patch = if self.unit_needs_trace(unit) {
            self.read_patch_mode
        } else {
            ReadPatchMode::Off
        };
        let read_patch_root =
            (read_patch != ReadPatchMode::Off).then(|| self.unit_read_patch_root(unit));
        let read_patch_allowed_ro = if read_patch != ReadPatchMode::Off {
            self.unit_read_patch_allowed_ro(unit, is_run)
        } else {
            Vec::new()
        };
        let crate_reads = (read_patch != ReadPatchMode::Off)
            .then(|| self.registry_reads(unit))
            .flatten()
            .map(|reads| reads.crates);
        let mut argv = invocation.argv.clone();
        argv.extend(self.marks.args(graph, unit).into_iter().flatten());
        if let Some(dir) = self.incr_dir[unit].as_ref().filter(|_| self.incr[unit]) {
            argv.extend(dir.args());
        } else if let Some(tdir) = &self.thinlto_dir[unit] {
            argv.push("-C".to_string());
            argv.push(format!("incremental={}", tdir.display()));
        }
        let mut sandbox = self.unit_policy(unit, is_run);
        for dir in held {
            sandbox.hold(dir);
        }
        for dir in &self.held_roots {
            sandbox.hold(Arc::clone(dir));
        }
        let mut temporary = Vec::new();
        let mut scratch_claim = None;
        let scratch = match (shared, is_run) {
            (false, _) => None,
            (true, true) => Some(self.store.use_scratch(&self.pre[unit])),
            (true, false) => {
                let (dir, claim) = self.store.compile_scratch(&self.pre[unit])?;
                self.moved_temp[unit] = claim.is_none();
                if let Some(claim) = &claim {
                    inherit.push(claim.inheritable().map_err(io("build.shared_claim"))?);
                }
                scratch_claim = claim;
                temporary.push(dir.clone());
                Some(dir)
            }
        };
        // Only Linux has a trace.
        #[cfg(target_os = "linux")]
        if crate_reads.is_some() && !is_run {
            let dir = self.make_links(unit)?;
            rustc_args::search_only(&mut argv, &self.layout, dir.path());
            sandbox.ro_paths.push(dir.path().to_path_buf());
            temporary.push(dir.path().to_path_buf());
            sandbox.hold(dir);
        }
        let mut trace_skip_dir = None;
        if let Some(dir) = self.incr_dir[unit].as_ref().filter(|_| self.incr[unit])
            && read_patch != ReadPatchMode::Off
            && dir.path().starts_with(&self.layout.engine_dir)
            && dir_has_no_symlinks(dir.path())
        {
            trace_skip_dir = std::fs::canonicalize(dir.path())
                .ok()
                .map(xqua_os::simplify_windows_verbatim);
        } else if is_run
            && let Some(cc_cache) = &self.cc_cache_dir[unit]
            && read_patch != ReadPatchMode::Off
            && cc_cache.starts_with(&self.layout.engine_dir)
            && dir_has_no_symlinks(cc_cache)
        {
            trace_skip_dir = std::fs::canonicalize(cc_cache)
                .ok()
                .map(xqua_os::simplify_windows_verbatim);
        } else if !is_run
            && let Some(tdir) = &self.thinlto_dir[unit]
            && read_patch != ReadPatchMode::Off
            && tdir.starts_with(&self.layout.engine_dir)
            && dir_has_no_symlinks(tdir)
        {
            trace_skip_dir = std::fs::canonicalize(tdir)
                .ok()
                .map(xqua_os::simplify_windows_verbatim);
        }
        let mut trace_skip_dir_extra = None;
        if !is_run
            && let Some(sdir) = &self.splice_dir[unit]
            && read_patch != ReadPatchMode::Off
            && sdir.starts_with(&self.layout.engine_dir)
            && dir_has_no_symlinks(sdir)
        {
            trace_skip_dir_extra = std::fs::canonicalize(sdir)
                .ok()
                .map(xqua_os::simplify_windows_verbatim);
        }
        Ok(Job::Exec(Box::new(ExecJob {
            unit,
            local: self.local(unit),
            spec: ActionSpec {
                tool,
                argv,
                cwd: RelPath::parse(".")?,
                inputs: BTreeMap::new(),
                env: invocation.env.clone(),
                host: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
                target: unit_target(self.plan, unit).to_string(),
                outputs: Vec::new(),
            },
            workdir: invocation.cwd,
            pipelined,
            // A portable unit's environment is exactly its keyed map.
            base_env: if is_run || self.scope[unit] == Scope::Portable {
                BTreeMap::new()
            } else {
                let mut env = self.plan.caller_env.clone();
                xqua_os::env_remove(&mut env, "PWD");
                xqua_os::env_remove(&mut env, "OLDPWD");
                env
            },
            scratch,
            inherit,
            sandbox,
            temporary,
            scratch_claim,
            read_patch,
            read_patch_allowed_ro,
            read_patch_root,
            crate_reads,
            known_inputs,
            crate_looks: self.crates.looks(),
            trace_skip_dir,
            trace_skip_dir_extra,
        })))
    }

    /// OS sandbox allowlist for one unit. The crates root is optional so a
    /// workspace with no registry crates does not fail closed. External path
    /// dependencies outside the workspace root are read-only. Scratch is
    /// added by the scheduler after it creates `TMPDIR`.
    fn unit_policy(&self, unit: usize, is_run: bool) -> SandboxPolicy {
        let ws_root = &self.plan.inputs.workspace_root;
        let ctx_root = &self.plan.ctx.root;
        let mut rw = Vec::new();
        if is_run {
            rw.push(self.run_out[unit].clone());
            if let Some(cc_cache) = &self.cc_cache_dir[unit] {
                rw.push(cc_cache.clone());
            }
        } else {
            rw.push(rustc_args::artifacts(self.graph(), &self.layout, unit).out_dir);
            if let Some(dir) = self.incr_dir[unit].as_ref().filter(|_| self.incr[unit]) {
                rw.push(dir.path().to_path_buf());
            }
            if let Some(sdir) = &self.splice_dir[unit] {
                rw.push(sdir.clone());
            }
            if let Some(tdir) = &self.thinlto_dir[unit] {
                rw.push(tdir.clone());
            }
            if self.graph().is_integration_test(unit) && self.plan.withheld_target_dir().is_none() {
                rw.push(self.plan.target_dir().join("tmp"));
            }
        }
        let mut ro = vec![ws_root.clone(), self.plan.sysroot.clone()];
        if is_run || self.splice_dir[unit].is_some() {
            if let Some(dir) = &self.cc_bin_dir {
                ro.push(dir.clone());
            }
            if let Some(exe) = &self.cc_xqua_exe {
                ro.push(exe.clone());
            }
        }
        // Artifacts only. The rest of the engine dir and the shared store holds
        // records that name and hash files the sandbox denies (`statcache`,
        // `units`, `entry.json`), and entries of other projects.
        ro.extend(self.layout.artifact_dirs());
        if ctx_root != ws_root {
            ro.push(ctx_root.clone());
        }
        if let Some(dir) = xqua_os::toolchain_root(&self.plan.inputs.toolchain.rustc) {
            ro.push(dir);
        }
        if let Some(dir) = xqua_os::toolchain_link_root(&self.plan.inputs.toolchain.rustc) {
            ro.push(dir);
        }
        ro.push(self.plan.inputs.toolchain.rustc.clone());
        if let Some(driver) = &self.plan.clippy_driver {
            if let Some(dir) = xqua_os::toolchain_root(driver)
                && !ro.contains(&dir)
            {
                ro.push(dir);
            }
            if let Some(dir) = xqua_os::toolchain_link_root(driver)
                && !ro.contains(&dir)
            {
                ro.push(dir);
            }
            ro.push(driver.clone());
        }
        for pkg in &self.plan.graph.packages {
            if pkg.registry.is_none()
                && !pkg.manifest.dir.starts_with(ws_root)
                && !ro.contains(&pkg.manifest.dir)
            {
                ro.push(pkg.manifest.dir.clone());
            }
        }
        let mut optional = xqua_os::system_optional_ro(self.sandbox_network);
        // All of them: a rule for each crate would be hundreds per unit. A
        // read of a crate that the key does not cover is never reused.
        optional.push(self.plan.inputs.crates.root().to_path_buf());
        optional.extend(self.layout.shared_runs(&self.run_out));
        if self.graph().units[unit].key.mode == UnitMode::Clippy {
            let pkg_dir = &self.graph().pkg(unit).manifest.dir;
            for cand in
                clippy_config_candidates(pkg_dir, ws_root, &self.plan.inputs.toolchain_ceiling)
            {
                if !optional.contains(&cand) {
                    optional.push(cand);
                }
            }
        }
        for root in self.external_ro_roots(unit, is_run).roots {
            if !optional.contains(&root) {
                optional.push(root);
            }
        }
        for git_dir in
            xqua_build::worktree_git_dirs(ws_root)
                .into_iter()
                .chain(xqua_build::worktree_git_dirs(
                    &self.unit_read_patch_root(unit),
                ))
        {
            if !optional.contains(&git_dir) {
                optional.push(git_dir);
            }
        }
        #[cfg(not(windows))]
        let rw_files = vec![
            xqua_os::dev_null(),
            self.layout.engine_dir.join("jobserver.fifo"),
        ];
        #[cfg(windows)]
        let rw_files = vec![xqua_os::dev_null()];
        SandboxPolicy {
            mode: self.sandbox_mode,
            ro_paths: ro,
            rw_paths: rw,
            optional_ro_paths: optional,
            deny_ro_paths: Vec::new(),
            ro_override_paths: Vec::new(),
            rw_files,
            network: self.sandbox_network,
            own_loopback: !self.sandbox_network,
            own_pty: false,
            held_dirs: Vec::new(),
        }
    }

    /// Print a unit's captured output: rendered diagnostics (registry warnings
    /// are capped, as cargo hides them), and raw non-JSON lines.
    fn print_output(&mut self, unit: usize, record: &ResultRecord, failed: bool) {
        let stderr = self.blob(&record.stderr_blob);
        let mut stderr = String::from_utf8_lossy(&stderr).into_owned();
        if let Some(dir) = self.incr_dir[unit].as_ref().filter(|_| self.incr[unit]) {
            stderr = incremental::without_own_warnings(&stderr, dir);
        }
        let pkg_idx = self.graph().units[unit].key.pkg;
        let registry = self.graph().packages[pkg_idx].registry.is_some();
        let pkg_dir = self
            .plan
            .is_external_path_pkg(pkg_idx)
            .then(|| self.graph().packages[pkg_idx].manifest.dir.clone());
        let is_run = self.graph().units[unit].key.target == Target::Run;
        let unit_label = self.graph().label(unit);
        let mut diag = Vec::new();
        let mut text = String::new();
        let mut non_json = String::new();
        for line in stderr.lines() {
            if !is_run && line.starts_with('{') {
                if let Ok(value) = serde_json::from_str::<Value>(line)
                    && value.get("$message_type").and_then(Value::as_str) == Some("diagnostic")
                {
                    diag.extend_from_slice(line.as_bytes());
                    diag.push(b'\n');
                    let level = value.get("level").and_then(Value::as_str).unwrap_or("");
                    if (!registry || level == "error" || failed)
                        && let Some(rendered) = value.get("rendered").and_then(Value::as_str)
                    {
                        text.push_str(rendered);
                    }
                    if let Some((parsed, _)) = diag::parse_rustc_diagnostic_value_with_pkg(
                        &self.plan.inputs.workspace_root,
                        pkg_dir.as_deref(),
                        &unit_label,
                        &value,
                        registry,
                        failed,
                    ) {
                        self.raw_diags.extend(parsed.diagnostics);
                        self.fix_candidates.extend(parsed.fix_candidates);
                    }
                }
                continue;
            }
            if failed || !registry {
                text.push_str(line);
                text.push('\n');
            }
            if failed {
                non_json.push_str(line);
                non_json.push('\n');
            }
        }
        if is_run && failed {
            let stdout = String::from_utf8_lossy(&self.blob(&record.stdout_blob)).into_owned();
            text.insert_str(0, &stdout);
            if !stdout.is_empty() {
                non_json.insert_str(0, &stdout);
            }
        }
        if failed && !non_json.is_empty() {
            diag::append_fallback_stderr(&mut self.fallback_stderr, &non_json);
        }
        if !text.is_empty() {
            eprint!("{text}");
        }
        if !is_run {
            let _ = std::fs::write(self.side_path(unit, "diag"), diag);
        }
    }

    fn replay_diagnostics(&mut self, unit: usize) {
        let pkg_idx = self.graph().units[unit].key.pkg;
        if self.graph().packages[pkg_idx].registry.is_some() {
            return;
        }
        let pkg_dir = self
            .plan
            .is_external_path_pkg(pkg_idx)
            .then(|| self.graph().packages[pkg_idx].manifest.dir.clone());
        let Ok(bytes) = std::fs::read(self.side_path(unit, "diag")) else {
            return;
        };
        let unit_label = self.graph().label(unit);
        let mut text = String::new();
        for line in String::from_utf8_lossy(&bytes).lines() {
            if let Ok(value) = serde_json::from_str::<Value>(line)
                && value.get("$message_type").and_then(Value::as_str) == Some("diagnostic")
            {
                if let Some(rendered) = value.get("rendered").and_then(Value::as_str) {
                    text.push_str(rendered);
                }
                if let Some((parsed, _)) = diag::parse_rustc_diagnostic_value_with_pkg(
                    &self.plan.inputs.workspace_root,
                    pkg_dir.as_deref(),
                    &unit_label,
                    &value,
                    false,
                    false,
                ) {
                    self.raw_diags.extend(parsed.diagnostics);
                    self.fix_candidates.extend(parsed.fix_candidates);
                }
            }
        }
        if !text.is_empty() {
            eprint!("{text}");
        }
    }

    fn blob(&self, id: &str) -> Vec<u8> {
        BlobKey::parse(id.to_string())
            .and_then(|key| self.cas.get_blob(&key))
            .unwrap_or_default()
    }

    /// Whether a local result can be why `unit` failed. An error of the engine itself is
    /// about the local result only if the unit runs one or has a folder.
    fn failure_kind(&mut self, unit: usize, engine: bool) -> FailureKind {
        let touches = self.kind(unit) == Kind::Run || self.incr[unit];
        if self.local(unit) && (touches || !engine) {
            FailureKind::Suspect(unit)
        } else {
            FailureKind::Other
        }
    }

    /// Whether a local macro or build script may have written a part of the source that
    /// the compiler sees in `unit` or in a library below. A damaged one panics, does not
    /// load, or writes something wrong, and the error then points at good source.
    fn uses_local_code(&mut self, unit: usize) -> bool {
        let graph = &self.plan.graph;
        let mut units = self.closure(unit);
        units.push(unit);
        let below = units.iter().flat_map(|&unit| &graph.units[unit].deps);
        let code: Vec<usize> = below
            .map(|dep| dep.unit)
            .filter(|&dep| self.kind(dep) == Kind::Run || graph.pkg(dep).is_proc_macro())
            .collect();
        code.into_iter().any(|dep| self.local(dep))
    }

    fn running(&self, unit: usize) -> bool {
        matches!(self.states[unit], State::Running | State::MetaReady)
    }

    /// `XQUA_TEST_FAIL_UNIT=<crate>:<link|ice|signal|source|engine|finish>` replaces
    /// how a compile of the crate ended in an attempt that is on. The compile did run, so
    /// the units above have used its early metadata. With `finish` it did well, but its
    /// result cannot be read.
    #[cfg(feature = "test-hooks")]
    fn fail_hook(
        &self,
        unit: usize,
        result: Box<Result<ResultRecord>>,
    ) -> Result<Box<Result<ResultRecord>>> {
        let Some(hook) = incremental::hook("XQUA_TEST_FAIL_UNIT") else {
            return Ok(result);
        };
        let (name, how) = hook.split_once(':').unwrap_or((&hook, ""));
        let hit = self.incremental.is_on()
            && self.kind(unit) == Kind::Compile
            && self.graph().crate_name(unit) == name;
        let mut record = match *result {
            Ok(record) if hit => record,
            other => return Ok(Box::new(other)),
        };
        let span = json!({"is_primary": true, "file_name": "src/lib.rs"});
        let (exit, level, spans) = match how {
            "engine" => return Ok(Box::new(Err(Error::invariant("engine.hook", "injected")))),
            "finish" => {
                let files = rustc_args::artifacts(self.graph(), &self.layout, unit);
                std::fs::remove_file(files.dep_info).map_err(io("engine.hook"))?;
                return Ok(Box::new(Ok(record)));
            }
            "source" => (1, "error", json!([span])),
            "ice" => (101, "error: internal compiler error", json!([])),
            _ => (1, "error", json!([])),
        };
        record.outcome = match how {
            "signal" => ProcessOutcome::Signaled { signal: 11 },
            _ => ProcessOutcome::Exited { exit },
        };
        let text = json!({
            "$message_type": "diagnostic", "message": "injected", "code": null, "level": level,
            "spans": spans, "children": [], "rendered": format!("{level}: injected {how}\n"),
        });
        record.stderr_blob = self.cas.put_blob(text.to_string().as_bytes())?.to_string();
        Ok(Box::new(Ok(record)))
    }

    fn suspect(&self) -> Option<usize> {
        self.failures.iter().find_map(|kind| match kind {
            FailureKind::Suspect(unit) => Some(*unit),
            _ => None,
        })
    }

    /// Print a line about a failed unit, or hold it back while a repeat is possible.
    fn say(&mut self, kind: FailureKind, line: String) {
        match kind {
            FailureKind::Suspect(_) => self.held_output.push(Held::Line(line)),
            _ => eprintln!("{line}"),
        }
    }

    /// Print what was held back.
    fn print_held(&mut self) {
        for held in std::mem::take(&mut self.held_output) {
            match held {
                Held::Output(unit, record) => self.print_output(unit, &record, true),
                Held::Line(line) => eprintln!("{line}"),
            }
        }
    }

    /// Say that the build starts again, and why, for the receipt.
    fn repeat_facts(&self) -> Value {
        let unit = self.suspect().unwrap_or_default();
        let label = self.graph().label(unit);
        eprintln!("note: {label} failed in an incremental build; building once more without it");
        let mut text = String::new();
        for held in &self.held_output {
            match held {
                Held::Output(_, record) => {
                    let stderr = self.blob(&record.stderr_blob);
                    for line in String::from_utf8_lossy(&stderr).lines() {
                        let value = serde_json::from_str::<Value>(line).unwrap_or_default();
                        let diagnostic = value["$message_type"] == "diagnostic";
                        match value["rendered"].as_str() {
                            Some(rendered) if diagnostic => text.push_str(rendered),
                            _ if value.is_object() => {}
                            _ => text.push_str(line),
                        }
                        text.push('\n');
                    }
                }
                Held::Line(line) => text.push_str(line),
            }
            text.push('\n');
        }
        let mut first_error = String::new();
        diag::append_fallback_stderr(&mut first_error, &text);
        let (exit, state, code) = self.failure.clone().unwrap_or_default();
        let reason = code.unwrap_or_else(|| format!("{state} {exit}"));
        json!({"unit": label, "reason": reason, "first_error": first_error})
    }

    fn fail(
        &mut self,
        unit: usize,
        exit: i32,
        state: &'static str,
        code: Option<String>,
        outcome: UnitOutcome<'_>,
        duration_ms: Option<u64>,
    ) -> Result<FailureKind> {
        let kind = self.failure_kind(unit, code.is_some());
        self.fail_as(kind, unit, exit, state, code, outcome, duration_ms)
    }

    #[allow(clippy::too_many_arguments)]
    fn fail_as(
        &mut self,
        kind: FailureKind,
        unit: usize,
        exit: i32,
        state: &'static str,
        code: Option<String>,
        outcome: UnitOutcome<'_>,
        duration_ms: Option<u64>,
    ) -> Result<FailureKind> {
        let prev = self.states[unit];
        self.set(unit, Ev::ExitFailed)?;
        let elapsed = self.take_elapsed_ms(unit);
        if matches!(prev, State::Running | State::MetaReady) {
            let ms = duration_ms.unwrap_or(elapsed);
            self.emit_unit_finish(unit, outcome, ms);
        }
        if self.failure.is_none() {
            self.failure = Some((exit, state, code));
        }
        self.failures.push(kind);
        Ok(kind)
    }

    /// Exit 0: digest inputs under the compile-window rule, digest outputs,
    /// and write the slot unless racy. A young input is not racy if it stood still
    /// since its look, and any input is if something on its path was moved. A shared
    /// unit is published unless an input is racy (vendor dep-info included); a run's
    /// publication comes back as a job, and its slot is written after its `meta/`.
    fn finish_ok(
        &mut self,
        unit: usize,
        record: &ResultRecord,
        t0: &[Sentinel],
        looks: &Looks,
    ) -> Result<Option<Job>> {
        let graph = &self.plan.graph;
        let is_run = graph.units[unit].key.target == Target::Run;
        let shared = self.placement[unit] == Some(Placement::Shared);
        let engine_dir = self.layout.engine_dir.clone();
        let vendor_dir = graph.pkg(unit).registry.as_ref().map(|r| r.dir.clone());
        let store = self.store;
        let racy = std::cell::Cell::new(t0.is_empty());
        let racy_vendor = std::cell::Cell::new(false);
        let mut racy_vendor_dep = false;
        let inputs = std::cell::RefCell::new(BTreeSet::new());
        // A script or macro can read a file that is gone at the end. Only a trace shows
        // it. Without one, a young input that stood still says nothing about the others.
        let reads_known =
            !self.runs_script_or_macro(unit) || record.read_patch_status == "verified";
        // Whether the rule applies to `path`, which is remembered then.
        let judged = |path: &Path| {
            let own =
                is_inside(path, &engine_dir) || (!goes_up(path) && store.in_published_root(path));
            if !own {
                inputs.borrow_mut().insert(path.to_path_buf());
            }
            !own
        };
        let mut window = |path: &Path, stat: &Stat, digest: &str| {
            if !judged(path) {
                return;
            }
            // The crate of the unit is compared as a whole at the end, so a file of it
            // that is gone then shows without a trace.
            let in_vendor = vendor_dir.as_ref().is_some_and(|v| is_inside(path, v));
            let fine = match looks.stood_still(path, Some(digest)) {
                Some(true) if reads_known || in_vendor => true,
                Some(false) => false,
                _ => !window_racy(stat, t0),
            };
            if fine {
                return;
            }
            if in_vendor {
                racy_vendor.set(true);
            } else {
                racy.set(true);
            }
        };
        let mut manifest: BTreeMap<String, String> = BTreeMap::new();
        let mut env_deps: BTreeMap<String, String> = BTreeMap::new();
        let mut outputs: BTreeMap<String, String> = BTreeMap::new();
        let mut outside_pkg: Option<String> = None;
        let mut env_checkout_leak = false;
        let mut run_remote_withhold = false;
        if is_run {
            let stdout = self.blob(&record.stdout_blob);
            let text = String::from_utf8_lossy(&stdout).into_owned();
            let store_runs = self.store.root().join("r");
            let forbidden_paths: [&Path; 4] = [
                &self.home_root,
                &store_runs,
                self.plan.inputs.crates.root(),
                &self.plan.inputs.workspace_root,
            ];
            for path in &forbidden_paths {
                let raw = path.to_string_lossy();
                if !raw.is_empty() && text.contains(raw.as_ref()) {
                    run_remote_withhold = true;
                }
                if let Ok(canon) = std::fs::canonicalize(path) {
                    let clean = xqua_os::simplify_windows_verbatim(canon);
                    let s = clean.to_string_lossy();
                    if !s.is_empty() && text.contains(s.as_ref()) {
                        run_remote_withhold = true;
                    }
                }
            }
            std::fs::write(self.side_path(unit, "directives"), &stdout)
                .map_err(io("engine.directives"))?;
            let pkg = graph.pkg(unit).manifest.clone();
            let directives = match self.parse_run(unit, &text, &pkg.name) {
                Ok(d) => d,
                Err(error) => {
                    self.claims[unit] = None;
                    let code = error.code;
                    let kind = self.fail(
                        unit,
                        error.exit,
                        "exited",
                        Some(code.clone()),
                        UnitOutcome::FailedCode(&code),
                        Some(record.duration_ms),
                    )?;
                    self.say(kind, format!("error[{code}]: {}", error.message));
                    return Ok(None);
                }
            };
            for warning in &directives.warnings {
                if graph.pkg(unit).registry.is_none() {
                    eprintln!("warning: {}@{}: {warning}", pkg.name, pkg.version);
                }
            }
            if self.script_errors(unit, &directives)? {
                return Ok(None);
            }
            if directives.rerun_paths.is_empty() {
                let tree = self.package_tree(unit, &mut window)?;
                manifest.insert("<package-tree>".to_string(), tree);
            } else {
                let portable_scope = self.scope[unit] == Scope::Portable;
                let canon_pkg = if portable_scope {
                    xqua_os::simplify_windows_verbatim(
                        std::fs::canonicalize(&pkg.dir).unwrap_or_else(|_| pkg.dir.clone()),
                    )
                } else {
                    PathBuf::new()
                };
                for rel in &directives.rerun_paths {
                    let path = pkg.dir.join(rel);
                    let digest = self
                        .stat
                        .path(&path, &mut window)
                        .map_err(hash_error(&self.plan.graph, unit))?;
                    if portable_scope {
                        if let Some(pkg_rel) = resolve_within_pkg(&path, &canon_pkg) {
                            manifest.insert(pkg_rel, digest);
                        } else {
                            run_remote_withhold = true;
                            manifest.insert(path.to_string_lossy().into_owned(), digest);
                        }
                    } else {
                        manifest.insert(path.to_string_lossy().into_owned(), digest);
                    }
                }
            }
            for name in &directives.rerun_envs {
                env_deps.insert(name.clone(), self.env_value(unit, name));
            }
            let directives_blob = self
                .stat
                .file(&self.side_path(unit, "directives"))
                .map_err(hash_error(&self.plan.graph, unit))?
                .map(|h| h.blob)
                .unwrap_or_default();
            let out_dir = self.run_out[unit].clone();
            let out_tree = self
                .stat
                .out_dir_tree(&out_dir)
                .map_err(hash_error(&self.plan.graph, unit))?;
            outputs.insert("directives".to_string(), directives_blob.clone());
            outputs.insert("out_dir".to_string(), out_tree.clone());
            let key = keys::key(
                BS_KEY,
                &[
                    self.pre[unit].as_bytes(),
                    &keys::canon(&manifest),
                    &keys::canon(&env_deps),
                ],
            );
            self.directives[unit] = Some(directives);
            self.runs[unit] = Some(RunProduced {
                directives_blob,
                out_dir: out_tree,
                bs_key: key.clone(),
                upstream: self.upstream[unit].clone(),
            });
            self.key[unit] = key;
        } else {
            self.print_output(unit, record, false);
            let art = rustc_args::artifacts(graph, &self.layout, unit);
            let invocation = self.invocations[unit]
                .clone()
                .unwrap_or_else(|| Invocation {
                    program: PathBuf::new(),
                    argv: Vec::new(),
                    cwd: PathBuf::new(),
                    env: BTreeMap::new(),
                });
            let text = std::fs::read_to_string(&art.dep_info).map_err(|e| {
                Error::invariant(
                    "engine.dep_info",
                    format!("{}: {e}", art.dep_info.display()),
                )
            })?;
            let info = depinfo::parse(&text, &invocation.cwd, &art.dep_info)?;
            let is_path_pkg = graph.pkg(unit).registry.is_none();
            let is_clippy = graph.units[unit].key.mode == UnitMode::Clippy;
            let canon_pkg = if shared && is_path_pkg {
                xqua_os::simplify_windows_verbatim(
                    std::fs::canonicalize(&graph.pkg(unit).manifest.dir)
                        .unwrap_or_else(|_| graph.pkg(unit).manifest.dir.clone()),
                )
            } else {
                PathBuf::new()
            };
            let canon_ws = if shared && is_path_pkg && is_clippy {
                xqua_os::simplify_windows_verbatim(
                    std::fs::canonicalize(&self.plan.inputs.workspace_root)
                        .unwrap_or_else(|_| self.plan.inputs.workspace_root.clone()),
                )
            } else {
                PathBuf::new()
            };
            for path in &info.paths {
                if let Some(vendor) = &vendor_dir
                    && is_inside(path, vendor)
                {
                    // The checkout rule exempts vendor paths from the window rule for the
                    // local slot; publication checks them.
                    judged(path);
                    if shared
                        && clock::stat(path).ok().flatten().is_none_or(|stat| {
                            window_racy(&stat, t0) && looks.stood_still(path, None) != Some(true)
                        })
                    {
                        racy_vendor_dep = true;
                    }
                    if let Some((name, tree)) = self.vendor_entry(unit) {
                        manifest.insert(name, tree);
                    }
                    continue;
                }
                let digest = self
                    .stat
                    .path(path, &mut window)
                    .map_err(hash_error(&self.plan.graph, unit))?;
                // The compiler read it, so it was there for a part of the run.
                racy.set(racy.get() || digest == ABSENT);
                let key_name = if shared && is_path_pkg {
                    match resolve_within_pkg(path, &canon_pkg)
                        .or_else(|| resolve_within_store_runs(path, &self.layout.store_runs))
                        .or_else(|| {
                            is_clippy
                                .then(|| resolve_within_ws_clippy(path, &canon_pkg, &canon_ws))
                                .flatten()
                        }) {
                        Some(pkg_rel) => pkg_rel,
                        None => {
                            outside_pkg.get_or_insert_with(|| {
                                receipt_path(path, &self.plan.inputs.workspace_root)
                            });
                            path.to_string_lossy().into_owned()
                        }
                    }
                } else if shared {
                    resolve_within_store_runs(path, &self.layout.store_runs)
                        .unwrap_or_else(|| path.to_string_lossy().into_owned())
                } else {
                    path.to_string_lossy().into_owned()
                };
                manifest.insert(key_name, digest);
            }
            for name in info.env.keys() {
                env_deps.insert(name.clone(), self.env_value(unit, name));
            }
            if shared && is_path_pkg {
                let unit_tokens: std::borrow::Cow<'_, Tokens> =
                    if self.plan.is_external_path_pkg(graph.units[unit].key.pkg) {
                        std::borrow::Cow::Owned(
                            self.tokens.with(&graph.pkg(unit).manifest.dir, "<PKG>"),
                        )
                    } else {
                        std::borrow::Cow::Borrowed(&self.tokens)
                    };
                env_checkout_leak = env_deps.iter().any(|(k, v)| {
                    let applied = unit_tokens.apply(v);
                    k.eq_ignore_ascii_case("CARGO_MANIFEST_DIR")
                        || k.eq_ignore_ascii_case("CARGO_MANIFEST_PATH")
                        || applied.contains("<WS>")
                        || applied.contains("<PKG>")
                });
            }
            if graph.units[unit].key.mode == UnitMode::Clippy {
                let pkg_dir = &graph.pkg(unit).manifest.dir;
                let ws_root = &self.plan.inputs.workspace_root;
                let ceiling = &self.plan.inputs.toolchain_ceiling;
                for candidate in clippy_config_candidates(pkg_dir, ws_root, ceiling) {
                    if let Some(st) = clock::stat(&candidate)
                        .map_err(|e| hash_error(graph, unit)(at(&candidate, e)))?
                        && window_racy(&st, t0)
                    {
                        racy.set(true);
                    }
                }
            }
            let mut produced = self.produced[unit].clone().unwrap_or_default();
            for (name, path) in self.output_paths(unit) {
                let digest = self
                    .stat
                    .file(&path)
                    .map_err(hash_error(&self.plan.graph, unit))?
                    .map(|h| h.blob)
                    .ok_or_else(|| {
                        Error::invariant(
                            "engine.output_missing",
                            format!("{} was not written", path.display()),
                        )
                    })?;
                match name.as_str() {
                    "rmeta" => produced.rmeta = Some(digest.clone()),
                    "link" => produced.link = Some(digest.clone()),
                    _ => {}
                }
                outputs.insert(name, digest);
            }
            self.produced[unit] = Some(produced);
            let key = keys::key(
                RUSTC_KEY,
                &[
                    self.pre[unit].as_bytes(),
                    &keys::canon(&manifest),
                    &keys::canon(&env_deps),
                ],
            );
            self.key[unit] = key;
            self.reports[unit].stable_path_eligible = self.stable_eligible(unit, &manifest);
        }
        let needs_trace = self.unit_needs_trace(unit);
        let (slot_rp_status, slot_rp_backend, slot_read_patch, mut shared_read_patch) = if self
            .read_patch_mode
            == ReadPatchMode::Off
        {
            ("off".to_string(), "off".to_string(), None, None)
        } else if !needs_trace {
            (String::new(), String::new(), None, None)
        } else {
            let patch = if !record.read_patch_blob.is_empty() {
                let blob_key = BlobKey::parse(record.read_patch_blob.clone())?;
                let bytes = self.cas.get_blob(&blob_key)?;
                let parsed: ReadPatch = serde_json::from_slice(&bytes)
                    .map_err(|e| Error::invariant("readpatch.corrupt", e.to_string()))?;
                Some(parsed)
            } else {
                None
            };
            let rp_root = self.unit_read_patch_root(unit);
            if let Some(ref p) = patch {
                if p.racy {
                    if vendor_dir.as_ref().is_some_and(|v| &rp_root == v) {
                        racy_vendor.set(true);
                    } else {
                        racy.set(true);
                    }
                }
                for rp_entry in &p.entries {
                    match rp_entry {
                        ReadPatchEntry::File { path, blob: digest }
                        | ReadPatchEntry::Dir { path, digest } => {
                            let full = rp_root.join(path);
                            match clock::stat(&full)
                                .map_err(|e| hash_error(graph, unit)(at(&full, e)))?
                            {
                                Some(st) => window(&full, &st, digest),
                                None => {
                                    if vendor_dir.as_ref().is_some_and(|v| full.starts_with(v)) {
                                        racy_vendor.set(true);
                                    } else {
                                        racy.set(true);
                                    }
                                }
                            }
                        }
                        ReadPatchEntry::DirExists { path }
                        | ReadPatchEntry::Symlink { path, .. }
                        | ReadPatchEntry::Absent { path } => {
                            judged(&rp_root.join(path));
                        }
                    }
                }
            }
            // A fact about this machine keeps the unit out of the shared store.
            let external = patch
                .as_ref()
                .and_then(|p| {
                    let mut facts = p.entries.iter().filter(|e| e.is_external());
                    facts.find(|e| !e.is_host_fact())
                })
                .filter(|_| shared);
            let shared_patch = if let Some(entry) = external {
                outside_pkg.get_or_insert_with(|| entry.path().to_string());
                None
            } else if shared && graph.pkg(unit).registry.is_none() {
                match patch.as_ref() {
                    Some(p) => {
                        let canon_pkg = xqua_os::simplify_windows_verbatim(
                            self.host
                                .fs
                                .canonicalize(&graph.pkg(unit).manifest.dir)
                                .unwrap_or_else(|_| graph.pkg(unit).manifest.dir.clone()),
                        );
                        let rel_res = if self.plan.is_external_path_pkg(graph.units[unit].key.pkg) {
                            relativize_ws_patch_to_pkg(p, &canon_pkg, &canon_pkg)
                        } else {
                            let canon_ws = xqua_os::simplify_windows_verbatim(
                                self.host
                                    .fs
                                    .canonicalize(&self.plan.inputs.workspace_root)
                                    .unwrap_or_else(|_| self.plan.inputs.workspace_root.clone()),
                            );
                            relativize_ws_patch_to_pkg(p, &canon_ws, &canon_pkg)
                        };
                        match rel_res {
                            Ok(rel_patch) => Some(rel_patch),
                            Err(outside) => {
                                outside_pkg.get_or_insert(outside);
                                None
                            }
                        }
                    }
                    None => None,
                }
            } else {
                patch.clone()
            };
            (
                record.read_patch_status.clone(),
                record.read_patch_backend.clone(),
                patch,
                shared_patch,
            )
        };
        // Once, after the last input was hashed: a folder can be swapped in between.
        let racy = racy.get() || looks.path_moved(inputs.take());
        let local = self.local(unit);
        let racy_vendor = racy_vendor.get() || racy_vendor_dep;
        self.reports[unit].key = self.key[unit].clone();
        self.reports[unit].racy = racy;
        let rp_truncated = needs_trace && slot_rp_status == "truncated";
        let rp_outside_root = slot_read_patch.as_ref().is_some_and(|p| p.outside_root);
        if let Some(patch) = &slot_read_patch {
            self.observe_lockfile_reader(unit, patch);
        }
        self.reports[unit].read_patch_outside_root_samples = slot_read_patch
            .as_ref()
            .map(|p| p.outside_root_samples.clone())
            .unwrap_or_default();
        let unit_outline = self.compute_unit_outline(unit, &manifest);
        if unit_outline.is_some() {
            self.produced_outline[unit] = unit_outline.clone();
        }
        let slot = Slot {
            v: 1,
            pre: self.pre[unit].clone(),
            pre_parts: Some(self.pre_parts[unit].clone()),
            manifest,
            env_deps,
            key: self.key[unit].clone(),
            outputs,
            action_key: record.key.clone(),
            read_patch_status: slot_rp_status.clone(),
            read_patch_backend: slot_rp_backend.clone(),
            read_patch: slot_read_patch,
            sandbox: record.sandbox.clone(),
            sandbox_network: record.network,
            origin: Origin::of(local),
            outline: unit_outline,
            outline_pre: self.outline_pre[unit].clone(),
        };
        // The key counts on the trace to show every read of a registry unit.
        let untraced = needs_trace
            && vendor_dir.is_some()
            && slot_rp_status != "verified"
            && !self.lock_scoped(unit);
        let crate_changed = self.crate_changed(unit);
        // Its code can have put the path of `TMPDIR`, or something made of it,
        // into the output, and the next run has another one.
        let moved_temp = shared && self.moved_temp[unit] && self.runs_project_code(unit);
        if !shared {
            if self.placement[unit] == Some(Placement::Fallback(FallbackWhy::ReadPatchOff)) {
                self.facts[unit].result = Some("withheld:readpatch_off".to_string());
            }
            if racy || untraced || crate_changed {
                let _ = std::fs::remove_file(self.slot_path(unit));
            } else {
                self.write_slot(unit, &slot)?;
                if self.kept_eligible(unit)
                    && self.read_patch_mode != ReadPatchMode::Off
                    && (!self.unit_needs_trace(unit) || slot.read_patch_status == "verified")
                {
                    crate::kept::save(
                        &self.layout.engine_dir,
                        &slot.pre,
                        &slot.key,
                        &keys::canon(&slot),
                        &self.output_paths(unit),
                    )?;
                }
            }
            self.set(unit, Ev::ExitOk)?;
            return Ok(None);
        }
        let absent = is_run && slot.manifest.values().any(|digest| digest == ABSENT);
        let withheld = if local && self.marks.stands(Barrier::Finish) {
            Some("withheld:incremental")
        } else if self.read_patch_mode == ReadPatchMode::Off {
            Some("withheld:readpatch_off")
        } else if racy {
            Some("withheld:racy")
        } else if crate_changed {
            Some("withheld:crate_changed")
        } else if racy_vendor {
            Some("withheld:racy_vendor")
        } else if rp_truncated {
            Some("withheld:readpatch_truncated")
        } else if untraced {
            Some("withheld:untraced")
        } else if moved_temp {
            Some("withheld:temp_dir")
        } else if rp_outside_root {
            Some("withheld:outside_root")
        } else if outside_pkg.is_some() {
            Some("withheld:outside_pkg")
        } else if env_checkout_leak {
            Some("withheld:checkout_env")
        } else if absent {
            Some("local")
        } else {
            None
        };
        if let Some(why) = withheld {
            self.facts[unit].result = Some(why.to_string());
            if why == "withheld:outside_pkg" {
                self.reports[unit].shared_withheld_path = outside_pkg;
            }
            if is_run {
                // Its outputs serve this run only; its readers fall back. They
                // read the root until this build ends, so before the claim goes,
                // the marker sends other builds to their checkouts.
                self.unpublished[unit] = true;
                let _ = std::fs::remove_file(self.slot_path(unit));
                self.store.mark_local(&self.pre[unit])?;
            } else if racy || untraced || crate_changed || moved_temp {
                let _ = std::fs::remove_file(self.slot_path(unit));
            } else {
                self.write_slot(unit, &slot)?;
            }
            self.claims[unit] = None;
            self.set(unit, Ev::ExitOk)?;
            return Ok(None);
        }
        let claim = self.claims[unit].take();
        let label = self.graph().label(unit);
        let created_ms = self.host.clock.wall_ms();
        let file = |name: &str, blob: &str| FileRef {
            file: name.to_string(),
            blob: blob.to_string(),
            bytes: 0,
            exec: false,
        };
        if is_run {
            let entry = RunEntry {
                v: 1,
                kind: "run".to_string(),
                bs_pre: slot.pre.clone(),
                key: slot.key.clone(),
                meta16: self.graph().units[unit].metadata.clone(),
                profile_dir: self.plan.profile.dir().to_string(),
                manifest: slot.manifest.clone(),
                env_deps: slot.env_deps.clone(),
                directives: file("directives", &slot.outputs["directives"]),
                out_dir: slot.outputs["out_dir"].clone(),
                unit: label,
                producer: self.producer.clone(),
                created_ms,
                bytes: 0,
                read_patch_status: slot_rp_status,
                read_patch_backend: slot_rp_backend,
                read_patch: shared_read_patch.take(),
                sandbox: slot.sandbox.clone(),
                sandbox_network: slot.sandbox_network,
            };
            self.pending_slot[unit] = Some(slot);
            return Ok(Some(Job::Publish {
                unit,
                claim,
                work: PublishWork::Run {
                    entry: Box::new(entry),
                    directives: self.side_path(unit, "directives"),
                    out_dir: self.run_out[unit].clone(),
                    remote_push: !run_remote_withhold,
                },
            }));
        }
        self.write_slot(unit, &slot)?;
        let entry = CompileEntry {
            v: 1,
            kind: "compile".to_string(),
            pre: slot.pre.clone(),
            key: slot.key.clone(),
            manifest: slot.manifest.clone(),
            env_deps: slot.env_deps.clone(),
            outputs: slot
                .outputs
                .iter()
                .filter(|(name, _)| name.as_str() != "diagnostics")
                .map(|(name, blob)| (name.clone(), file(name, blob)))
                .collect(),
            diagnostics: file(
                "diagnostics",
                slot.outputs
                    .get("diagnostics")
                    .map(String::as_str)
                    .unwrap_or(""),
            ),
            unit: label,
            toolchain_id: self.plan.inputs.toolchain.identity.id.clone(),
            target: unit_target(self.plan, unit).to_string(),
            producer: self.producer.clone(),
            created_ms,
            bytes: 0,
            read_patch_status: slot_rp_status,
            read_patch_backend: slot_rp_backend,
            read_patch: shared_read_patch.take(),
            sandbox: slot.sandbox.clone(),
            sandbox_network: slot.sandbox_network,
        };
        let srcs = self.output_paths(unit);
        // The compile is done for its consumers; publication runs beside them.
        self.set(unit, Ev::ExitOk)?;
        Ok(Some(Job::Publish {
            unit,
            claim,
            work: PublishWork::Compile {
                entry: Box::new(entry),
                srcs,
            },
        }))
    }
}

/// Returns true when `unit` depends on a workspace proc-macro package whose
/// `.rs` sources mention `CARGO_PKG_VERSION` (conservative guard against
/// untracked `std::env::var("CARGO_PKG_VERSION*")` inside local proc-macros).
fn unit_has_version_reading_ws_proc_macro(graph: &UnitGraph, unit: usize) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack: Vec<usize> = graph.units[unit].deps.iter().map(|d| d.unit).collect();
    while let Some(dep) = stack.pop() {
        if !visited.insert(dep) {
            continue;
        }
        let pkg = graph.pkg(dep);
        if pkg.registry.is_none() && pkg.is_proc_macro() {
            let mut dirs = vec![pkg.manifest.dir.clone()];
            while let Some(dir) = dirs.pop() {
                let Ok(entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        if path
                            .file_name()
                            .is_some_and(|n| n != "target" && n != ".git")
                        {
                            dirs.push(path);
                        }
                    } else if path.extension().is_some_and(|e| e == "rs")
                        && std::fs::read(&path)
                            .ok()
                            .is_some_and(|b| b.windows(17).any(|w| w == b"CARGO_PKG_VERSION"))
                    {
                        return true;
                    }
                }
            }
        }
        for next in &graph.units[dep].deps {
            stack.push(next.unit);
        }
    }
    false
}

/// The window rule against the sentinel on the path's own device; a
/// path on a device without a sentinel is racy.
fn window_racy(stat: &Stat, t0: &[Sentinel]) -> bool {
    match t0.iter().find(|sentinel| sentinel.dev == stat.dev) {
        Some(sentinel) => clock::racy(stat, sentinel),
        None => true,
    }
}

/// Collapse `.` and `..` components lexically without resolving symlinks.
fn lexical_clean(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                None | Some(Component::ParentDir | Component::CurDir) => out.push(comp.as_os_str()),
            },
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

fn goes_up(path: &Path) -> bool {
    path.components()
        .any(|part| part == std::path::Component::ParentDir)
}

/// Whether `path` is `dir` or below it, also when it has a `..`: both as it is
/// written and in the file system, where a link can lead elsewhere.
fn is_inside(path: &Path, dir: &Path) -> bool {
    if !goes_up(path) {
        return path.starts_with(dir);
    }
    let real = std::fs::canonicalize(path).and_then(|path| Ok((path, std::fs::canonicalize(dir)?)));
    lexical_clean(path).starts_with(lexical_clean(dir))
        && real.is_ok_and(|(path, dir)| path.starts_with(dir))
}

/// Whether the file at `path` starts like a script.
fn starts_script(path: &Path) -> bool {
    let mut start = [0; 2];
    let read = std::fs::File::open(path)
        .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut start));
    read.is_err() || &start == b"#!"
}

/// The start of the name of a leftover that [`clear_outputs`] could not remove.
const ASIDE_PREFIX: &str = "xq-aside-";

/// Remove what is left in `dir` from earlier compiles of the unit that writes
/// names with `stem`. A macro can have kept something there, and rustc's own
/// files are not told apart from it in a trace. What cannot be removed is moved
/// aside, to a name without `stem`, and removed by a later compile if possible.
fn clear_outputs(fs: &dyn xqua_os::Fs, dir: &Path, stem: &str) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let is_aside = name.starts_with(ASIDE_PREFIX);
        if !is_aside && !name.contains(stem) {
            continue;
        }
        let path = entry.path();
        // Another unit may remove the same one aside.
        let removed = match entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            true => fs.remove_dir_all(&path),
            false => fs.remove_file(&path),
        };
        if removed.is_ok() || is_aside {
            continue;
        }
        let aside = format!("{ASIDE_PREFIX}{}", xqua_os::random_16_hex()?);
        match fs.rename(&path, &dir.join(aside)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

fn resolve_within_store_runs(path: &Path, store_runs: &Path) -> Option<String> {
    if store_runs.as_os_str().is_empty() {
        return None;
    }
    let rel = if let Ok(rel) = path.strip_prefix(store_runs) {
        rel.to_path_buf()
    } else {
        let canon_runs =
            xqua_os::simplify_windows_verbatim(std::fs::canonicalize(store_runs).ok()?);
        let lexical = xqua_os::simplify_windows_verbatim(lexical_clean(path));
        let canon_path = xqua_os::simplify_windows_verbatim(std::fs::canonicalize(&lexical).ok()?);
        if canon_path != lexical {
            return None;
        }
        canon_path.strip_prefix(&canon_runs).ok()?.to_path_buf()
    };
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if parts.is_empty() || parts.iter().any(|p| p.is_empty() || p == "." || p == "..") {
        return None;
    }
    Some(format!("<STORE_RUNS>/{}", parts.join("/")))
}

/// `path` as a receipt shows it: relative to the workspace root with `/`
/// separators when inside it, as traced paths are, else absolute, in both cases
/// without `.` and `..`.
fn receipt_path(path: &Path, ws_root: &Path) -> String {
    let clean = xqua_os::simplify_windows_verbatim(lexical_clean(path));
    let root = xqua_os::simplify_windows_verbatim(lexical_clean(ws_root));
    let Ok(rel) = clean.strip_prefix(&root) else {
        return clean.to_string_lossy().into_owned();
    };
    let parts: Vec<_> = rel.iter().map(|part| part.to_string_lossy()).collect();
    parts.join("/")
}

/// Normalize `path` as `<PKG>` or `<PKG>/<rel>` iff it resolves inside
/// `canon_pkg` and its canonical resolution matches its lexical cleanup
/// (blocking `..` escapes and symlinks inside or leaving the package).
fn resolve_within_pkg(path: &Path, canon_pkg: &Path) -> Option<String> {
    let canon_pkg = xqua_os::simplify_windows_verbatim(canon_pkg.to_path_buf());
    let lexical_resolved = xqua_os::simplify_windows_verbatim(lexical_clean(path));
    let canon_resolved = std::fs::canonicalize(&lexical_resolved)
        .map(xqua_os::simplify_windows_verbatim)
        .ok()?;
    if canon_resolved != lexical_resolved {
        return None;
    }
    let rel = canon_resolved.strip_prefix(&canon_pkg).ok()?;
    if rel.as_os_str().is_empty() {
        return Some("<PKG>".to_string());
    }
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some(format!("<PKG>/{}", parts.join("/")))
}

/// Normalize workspace-level `Cargo.toml` or `clippy.toml`/`.clippy.toml`
/// inputs implicitly emitted into `.d` by `clippy-driver`.
fn resolve_within_ws_clippy(path: &Path, canon_pkg: &Path, canon_ws: &Path) -> Option<String> {
    let canon_ws = xqua_os::simplify_windows_verbatim(canon_ws.to_path_buf());
    let lexical_resolved = xqua_os::simplify_windows_verbatim(lexical_clean(path));
    let canon_resolved = std::fs::canonicalize(&lexical_resolved)
        .map(xqua_os::simplify_windows_verbatim)
        .ok()?;
    if canon_resolved != lexical_resolved {
        return None;
    }
    let mut allowed = vec![canon_ws.join("Cargo.toml")];
    allowed.extend(clippy_config_candidates(canon_pkg, &canon_ws, &canon_ws));
    if !allowed.iter().any(|cand| cand == &canon_resolved) {
        return None;
    }
    let rel = canon_resolved.strip_prefix(&canon_ws).ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some(format!("<WS>/{}", parts.join("/")))
}

fn relativize_ws_rel_to_pkg(ws_rel: &str, canon_ws: &Path, canon_pkg: &Path) -> Option<String> {
    let joined = if ws_rel == "." {
        canon_ws.to_path_buf()
    } else {
        canon_ws.join(ws_rel)
    };
    let clean = xqua_os::simplify_windows_verbatim(lexical_clean(&joined));
    let rel = clean.strip_prefix(canon_pkg).ok()?;
    if rel.as_os_str().is_empty() {
        return Some(".".to_string());
    }
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some(parts.join("/"))
}

fn is_ws_strict_pkg_ancestor(ws_rel: &str, canon_ws: &Path, canon_pkg: &Path) -> bool {
    if ws_rel == "." {
        return false;
    }
    let clean = xqua_os::simplify_windows_verbatim(lexical_clean(&canon_ws.join(ws_rel)));
    clean != canon_ws
        && clean != canon_pkg
        && clean.starts_with(canon_ws)
        && canon_pkg.starts_with(&clean)
}

fn is_ws_ancestor_clippy_config(ws_rel: &str, canon_ws: &Path, canon_pkg: &Path) -> bool {
    let rel_path = Path::new(ws_rel);
    if !matches!(
        rel_path.file_name().and_then(|n| n.to_str()),
        Some("clippy.toml" | ".clippy.toml")
    ) {
        return false;
    }
    match rel_path.parent() {
        None => true,
        Some(parent) if parent.as_os_str().is_empty() => true,
        Some(parent) => {
            let parent_str = parent.to_string_lossy();
            is_ws_strict_pkg_ancestor(&parent_str, canon_ws, canon_pkg)
        }
    }
}

/// A name that linking looks up in its working directory, the workspace root:
/// `libgcc_s.so.1` (from the `libgcc_s.so` linker script), and with GNU ld each
/// `-l<name>` argument. Only its absence is portable, and it stays a recorded
/// input.
fn is_linker_cwd_probe(path: &str) -> bool {
    path == "libgcc_s.so.1" || (path.starts_with("-l") && !path.contains('/'))
}

fn relativize_ws_patch_to_pkg(
    patch: &ReadPatch,
    canon_ws: &Path,
    canon_pkg: &Path,
) -> std::result::Result<ReadPatch, String> {
    let mut entries = Vec::with_capacity(patch.entries.len());
    for entry in &patch.entries {
        let converted = match entry {
            ReadPatchEntry::File { path, blob } => {
                if let Some(pkg_rel) = relativize_ws_rel_to_pkg(path, canon_ws, canon_pkg) {
                    ReadPatchEntry::File {
                        path: pkg_rel,
                        blob: blob.clone(),
                    }
                } else if path == "Cargo.toml"
                    || is_ws_ancestor_clippy_config(path, canon_ws, canon_pkg)
                {
                    ReadPatchEntry::File {
                        path: format!("<WS>/{path}"),
                        blob: blob.clone(),
                    }
                } else {
                    return Err(path.clone());
                }
            }
            ReadPatchEntry::Absent { path } => {
                if let Some(pkg_rel) = relativize_ws_rel_to_pkg(path, canon_ws, canon_pkg) {
                    ReadPatchEntry::Absent { path: pkg_rel }
                } else if path == "Cargo.toml"
                    || is_linker_cwd_probe(path)
                    || is_ws_ancestor_clippy_config(path, canon_ws, canon_pkg)
                {
                    ReadPatchEntry::Absent {
                        path: format!("<WS>/{path}"),
                    }
                } else if entry.is_host_fact() {
                    entry.clone()
                } else {
                    return Err(path.clone());
                }
            }
            ReadPatchEntry::Dir { path, digest } => ReadPatchEntry::Dir {
                path: relativize_ws_rel_to_pkg(path, canon_ws, canon_pkg)
                    .ok_or_else(|| path.clone())?,
                digest: digest.clone(),
            },
            ReadPatchEntry::DirExists { path } => {
                if let Some(pkg_rel) = relativize_ws_rel_to_pkg(path, canon_ws, canon_pkg) {
                    ReadPatchEntry::DirExists { path: pkg_rel }
                } else if path == "." {
                    ReadPatchEntry::DirExists {
                        path: "<WS>/.".to_string(),
                    }
                } else if is_ws_strict_pkg_ancestor(path, canon_ws, canon_pkg) {
                    // A non-symlink strict ancestor of `canon_pkg` inside `canon_ws` is
                    // a vacuous precondition of `canon_pkg` existing. (Symlink or listed
                    // ancestors emit Symlink / Dir above and still withhold.)
                    continue;
                } else {
                    return Err(path.clone());
                }
            }
            ReadPatchEntry::Symlink { path, target } => {
                if Path::new(target).is_absolute() {
                    return Err(path.clone());
                }
                let pkg_rel = relativize_ws_rel_to_pkg(path, canon_ws, canon_pkg)
                    .ok_or_else(|| path.clone())?;
                let parent_in_pkg = Path::new(&pkg_rel).parent().unwrap_or(Path::new(""));
                let target_clean = lexical_clean(&parent_in_pkg.join(target));
                if target_clean.components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::ParentDir
                            | std::path::Component::RootDir
                            | std::path::Component::Prefix(_)
                    )
                }) {
                    return Err(path.clone());
                }
                ReadPatchEntry::Symlink {
                    path: pkg_rel,
                    target: target.clone(),
                }
            }
        };
        entries.push(converted);
    }
    for (flag, name) in [
        (patch.unexpected_writes, "unexpected_writes"),
        (patch.network_attempts, "network_attempts"),
        (patch.nondet_probes, "nondet_probes"),
    ] {
        if flag {
            return Err(name.to_string());
        }
    }
    entries.sort();
    Ok(ReadPatch {
        v: patch.v,
        backend: patch.backend.clone(),
        entries,
        outside_root: patch.outside_root,
        outside_root_samples: patch.outside_root_samples.clone(),
        output_reads: false,
        root: None,
        sandbox: None,
        sandbox_roots: None,
        racy: patch.racy,
        unexpected_writes: false,
        unexpected_write_samples: Vec::new(),
        network_attempts: false,
        network_attempt_samples: Vec::new(),
        nondet_probes: false,
        nondet_probe_samples: Vec::new(),
    })
}

fn expand_pkg_rel_to_ws(pkg_rel: &str, prefix: &Path) -> String {
    if Path::new(pkg_rel).is_absolute() {
        return pkg_rel.to_string();
    }
    if let Some(ws_rel) = pkg_rel.strip_prefix("<WS>/") {
        return ws_rel.to_string();
    }
    let joined = if pkg_rel == "." {
        prefix.to_path_buf()
    } else {
        prefix.join(pkg_rel)
    };
    if joined.as_os_str().is_empty() {
        return ".".to_string();
    }
    let parts: Vec<String> = joined
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.join("/")
}

fn expand_pkg_patch_to_ws(patch: &ReadPatch, pkg_dir: &Path, ws_root: &Path) -> Option<ReadPatch> {
    let canon_ws = xqua_os::simplify_windows_verbatim(
        std::fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf()),
    );
    let canon_pkg = xqua_os::simplify_windows_verbatim(
        std::fs::canonicalize(pkg_dir).unwrap_or_else(|_| pkg_dir.to_path_buf()),
    );
    let prefix = canon_pkg.strip_prefix(&canon_ws).ok()?;
    let mut entries = Vec::with_capacity(patch.entries.len());
    for entry in &patch.entries {
        let converted = match entry {
            ReadPatchEntry::File { path, blob } => ReadPatchEntry::File {
                path: expand_pkg_rel_to_ws(path, prefix),
                blob: blob.clone(),
            },
            ReadPatchEntry::Absent { path } => ReadPatchEntry::Absent {
                path: expand_pkg_rel_to_ws(path, prefix),
            },
            ReadPatchEntry::Dir { path, digest } => ReadPatchEntry::Dir {
                path: expand_pkg_rel_to_ws(path, prefix),
                digest: digest.clone(),
            },
            ReadPatchEntry::DirExists { path } => ReadPatchEntry::DirExists {
                path: expand_pkg_rel_to_ws(path, prefix),
            },
            ReadPatchEntry::Symlink { path, target } => ReadPatchEntry::Symlink {
                path: expand_pkg_rel_to_ws(path, prefix),
                target: target.clone(),
            },
        };
        entries.push(converted);
    }
    entries.sort();
    Some(ReadPatch {
        v: patch.v,
        backend: patch.backend.clone(),
        entries,
        outside_root: patch.outside_root,
        outside_root_samples: patch.outside_root_samples.clone(),
        output_reads: false,
        root: None,
        sandbox: None,
        sandbox_roots: None,
        racy: patch.racy,
        unexpected_writes: patch.unexpected_writes,
        unexpected_write_samples: patch.unexpected_write_samples.clone(),
        network_attempts: patch.network_attempts,
        network_attempt_samples: patch.network_attempt_samples.clone(),
        nondet_probes: patch.nondet_probes,
        nondet_probe_samples: patch.nondet_probe_samples.clone(),
    })
}

fn clippy_stop_root<'a>(
    pkg_dir: &'a Path,
    workspace_root: &'a Path,
    ceiling: &'a Path,
) -> &'a Path {
    if pkg_dir.starts_with(ceiling) {
        ceiling
    } else if pkg_dir.starts_with(workspace_root) {
        workspace_root
    } else {
        pkg_dir
    }
}

/// Candidate `.clippy.toml` and `clippy.toml` paths along `[pkg_dir ..= stop_root]`.
fn clippy_config_candidates(pkg_dir: &Path, workspace_root: &Path, ceiling: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let stop_root = clippy_stop_root(pkg_dir, workspace_root, ceiling);
    let mut dir = Some(pkg_dir);
    while let Some(d) = dir {
        out.push(d.join(".clippy.toml"));
        out.push(d.join("clippy.toml"));
        if d == stop_root {
            break;
        }
        dir = d.parent();
    }
    out
}

fn find_in_path(path_var: &str, names: &[&str]) -> Option<PathBuf> {
    for name in names {
        if let Some(found) = std::env::split_paths(path_var)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
        {
            return Some(found);
        }
    }
    None
}

fn resolve_explicit_linker(raw: &str, path_var: &str, cwd: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        let p = PathBuf::from(trimmed);
        return Some(if p.is_relative() { cwd.join(p) } else { p });
    }
    for dir in std::env::split_paths(path_var) {
        let cand = dir.join(trimmed);
        if cand.is_file() {
            return Some(cand);
        }
        #[cfg(windows)]
        if cand.extension().is_none() {
            let exe = dir.join(format!("{trimmed}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

fn collect_link_args(argv: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let tok = argv[i].as_str();
        let opt = if tok == "-C" || tok == "--codegen" {
            i += 1;
            argv.get(i).map(String::as_str)
        } else {
            tok.strip_prefix("--codegen=")
                .or_else(|| tok.strip_prefix("-C"))
        };
        if let Some(opt) = opt
            && let Some((raw_key, val)) = opt.split_once('=')
        {
            let key = raw_key.replace('_', "-");
            if key == "link-arg" {
                out.push(format!("link-arg={val}"));
            } else if key == "link-args" {
                out.push(format!("link-args={val}"));
            }
        }
        i += 1;
    }
    out
}

#[cfg(target_os = "macos")]
fn probe_xcrun(xcrun: &Path, args: &[&str], env: &BTreeMap<String, String>) -> Vec<u8> {
    let mut cmd = std::process::Command::new(xcrun);
    cmd.args(args).env_clear().envs(env);
    match xqua_os::spawn_probe(&mut cmd) {
        Ok(out) if out.status.success() => out.stdout,
        _ => Vec::new(),
    }
}

fn stage_cc_link(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(sm), Ok(dm)) = (std::fs::metadata(src), std::fs::symlink_metadata(dst)) {
            if dm.file_type().is_symlink() {
                if std::fs::read_link(dst).ok().as_deref() == Some(src) {
                    return Ok(());
                }
            } else if sm.dev() == dm.dev() && sm.ino() == dm.ino() {
                return Ok(());
            }
        }
        let parent = dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp = parent.join(format!(
            ".xqua-cc-{}-{}.tmp",
            std::process::id(),
            dst.file_name().and_then(|n| n.to_str()).unwrap_or("bin")
        ));
        let _ = std::fs::remove_file(&tmp);
        // Always symlink on Unix so `src` (`xqua_exe`) never gets its
        // `st_nlink` or `st_ctime` mutated, which would trip `SelfExe`
        // (`native.exe_changed`) on macOS.
        if let Err(err) = std::os::unix::fs::symlink(src, &tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        let res = xqua_os::Host::real().fs.rename(&tmp, dst);
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res
    }
    #[cfg(windows)]
    {
        if let (Ok(sm), Ok(dm)) = (std::fs::metadata(src), std::fs::metadata(dst))
            && sm.len() == dm.len()
            && sm.modified().ok() == dm.modified().ok()
        {
            return Ok(());
        }
        let _ = std::fs::remove_file(dst);
        std::fs::hard_link(src, dst).or_else(|_| std::fs::copy(src, dst).map(|_| ()))
    }
}

#[cfg(any(target_os = "windows", test))]
fn msvc_arch(triple: &str) -> &'static str {
    if triple.starts_with("aarch64-") {
        "arm64"
    } else if triple.starts_with("i686-") || triple.starts_with("i586-") {
        "x86"
    } else {
        "x64"
    }
}

#[cfg(any(target_os = "windows", test))]
fn is_git_usr_bin_link(path: &Path) -> bool {
    let norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    norm.ends_with("/usr/bin/link.exe") || norm == "usr/bin/link.exe"
}

#[cfg(any(target_os = "windows", test))]
fn is_msvc_linker_banner(stdout: &[u8], stderr: &[u8]) -> bool {
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(stdout),
        String::from_utf8_lossy(stderr)
    );
    let lower = text.to_ascii_lowercase();
    lower.contains("microsoft") && lower.contains("linker")
}

#[cfg(target_os = "windows")]
fn find_msvc_link_via_vswhere(
    program_files_x86: &str,
    host_arch: &str,
    target_arch: &str,
    env: &BTreeMap<String, String>,
) -> Option<PathBuf> {
    let vswhere = Path::new(program_files_x86)
        .join("Microsoft Visual Studio")
        .join("Installer")
        .join("vswhere.exe");
    if !vswhere.is_file() {
        return None;
    }
    let component = if target_arch == "arm64" {
        "Microsoft.VisualStudio.Component.VC.Tools.ARM64"
    } else {
        "Microsoft.VisualStudio.Component.VC.Tools.x86.x64"
    };
    let mut cmd = std::process::Command::new(&vswhere);
    cmd.args([
        "-latest",
        "-products",
        "*",
        "-requires",
        component,
        "-property",
        "installationPath",
    ])
    .env_clear()
    .envs(env);
    let out = xqua_os::spawn_probe(&mut cmd).ok()?;
    let install_dir = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())?
        .to_string();
    let ver_file = Path::new(&install_dir)
        .join("VC")
        .join("Auxiliary")
        .join("Build")
        .join("Microsoft.VCToolsVersion.default.txt");
    let ver = std::fs::read_to_string(ver_file).ok()?;
    let ver = ver.trim();
    if ver.is_empty() {
        return None;
    }
    Some(
        Path::new(&install_dir)
            .join("VC")
            .join("Tools")
            .join("MSVC")
            .join(ver)
            .join("bin")
            .join(format!("Host{host_arch}"))
            .join(target_arch)
            .join("link.exe"),
    )
}

/// Whether `path` is written as a place strictly below `root`, without `..`.
fn lies_below(root: &Path, path: &Path) -> bool {
    !root.as_os_str().is_empty()
        && path.strip_prefix(root).is_ok_and(|rest| {
            rest.components().next().is_some()
                && rest
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
        })
}

/// The value an env-dep name had for a rustc unit: its own environment,
/// else the caller's (which the unit inherited), else `UNSET`.
fn env_dep(plan: &EnginePlan, env: &BTreeMap<String, String>, name: &str) -> String {
    xqua_os::env_get(env, name)
        .or_else(|| xqua_os::env_get(&plan.caller_env, name))
        .map(str::to_string)
        .unwrap_or_else(|| UNSET.to_string())
}

/// The value a `rerun-if-env-changed` name has for this run: the unit `TERM`,
/// an applied `[env]` entry, else the forwarded caller environment (none for
/// a gate), else `UNSET`.
fn rerun_env(plan: &EnginePlan, name: &str) -> String {
    if name == "TERM" {
        return plan
            .config_term
            .clone()
            .unwrap_or_else(|| rustc_args::UNIT_TERM.to_string());
    }
    xqua_os::env_get(&plan.config_env, name)
        .or_else(|| xqua_os::env_get(&plan.caller_env, name))
        .map(str::to_string)
        .unwrap_or_else(|| UNSET.to_string())
}

#[cfg(windows)]
fn unlink_stale_file(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
        }
        let _ = std::fs::remove_file(path);
    }
}

/// Sidecars `link.exe` may lock beside `path`, including the unhashed
/// `<crate>.pdb` / `.ilk` / `.exp` / `.lib` names that parallel units of one
/// package otherwise share. `path` itself is not included.
///
/// `extra` is 8 hex (`graph::metadata`). Only that suffix is stripped, so a
/// hashed `deps/<crate>-<extra>.exe` yields `deps/<crate>.pdb` and does not
/// eat a shorter hyphen in the crate name.
#[cfg(any(windows, test))]
fn msvc_stale_sidecar_paths(path: &Path) -> Vec<PathBuf> {
    let Some(parent) = path.parent() else {
        return Vec::new();
    };
    let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let is_pe = ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("dll");
    let is_dll = ext.eq_ignore_ascii_case("dll");
    let is_lib = ext.eq_ignore_ascii_case("lib");
    if !is_pe && !is_lib {
        return Vec::new();
    }
    let mut out = Vec::new();
    if is_pe {
        out.push(path.with_extension("pdb"));
        out.push(path.with_extension("ilk"));
        out.push(path.with_extension("exp"));
        if is_dll {
            out.push(path.with_extension("lib"));
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && stem.contains('-')
        {
            out.push(parent.join(format!("{}.pdb", stem.replace('-', "_"))));
        }
    }
    let stem = file_name
        .rsplit_once('.')
        .map(|(stem, _)| stem)
        .unwrap_or(file_name);
    if let Some((base, suffix)) = stem.rsplit_once('-')
        && suffix.len() == 8
        && suffix.chars().all(|c| c.is_ascii_hexdigit())
        && !base.is_empty()
    {
        for side_ext in ["pdb", "ilk", "exp", "lib"] {
            out.push(parent.join(format!("{base}.{side_ext}")));
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(windows)]
fn unlink_stale_link_outputs(art: &rustc_args::Artifacts) {
    for path in [&art.link, &art.cdylib, &art.staticlib]
        .into_iter()
        .flatten()
    {
        unlink_stale_file(path);
        for sidecar in msvc_stale_sidecar_paths(path) {
            unlink_stale_file(&sidecar);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_old_slot_reads_clean() {
        let old = json!({
            "v": 1, "pre": "p", "manifest": {}, "env_deps": {}, "key": "k",
            "outputs": {}, "action_key": "a",
        });
        let mut slot: Slot = serde_json::from_value(old).expect("old slot");
        assert_eq!(slot.origin, Origin::Clean);
        let text = String::from_utf8(keys::canon(&slot)).expect("text");
        assert!(!text.contains("origin"), "{text}");
        slot.origin = Origin::Local;
        let read: Slot = serde_json::from_slice(&keys::canon(&slot)).expect("slot");
        assert_eq!(read.origin, Origin::Local);
    }

    #[test]
    fn test_local_key_covers_its_bytes_and_all_below() {
        let bytes = |meta: &str, link: &str| [Some(meta.to_string()), Some(link.to_string())];
        // The object code of the base differs, its metadata does not.
        let base = local_key("b", &bytes("m", "1"), &BTreeSet::new());
        let other = local_key("b", &bytes("m", "2"), &BTreeSet::new());
        assert_ne!(base, other);
        let above = |below: &str| local_key("t", &bytes("m", "l"), &BTreeSet::from([below]));
        assert_ne!(above(&base), above(&other));
        assert_eq!(above(&base), above(&base));
    }

    #[cfg(unix)]
    #[test]
    fn test_is_inside() {
        let dir = xqua_test_support::scratch("is-inside");
        let dir = std::fs::canonicalize(dir).expect("dir");
        let krate = dir.join("home/crate");
        std::fs::create_dir_all(krate.join("src/deep")).expect("crate");
        std::fs::create_dir_all(dir.join("ws/sub")).expect("ws");
        for file in ["home/crate/a", "home/a", "ws/a"] {
            std::fs::write(dir.join(file), "").expect("file");
        }
        std::os::unix::fs::symlink(dir.join("ws/sub"), krate.join("link")).expect("link");
        for (path, inside) in [
            ("a", true),
            ("src/../a", true),
            ("src/deep/../../a", true),
            ("src/../../a", false),
            ("src/../../../ws/a", false),
            ("../crate/a", true),
            // By the text it is `a` of the crate, but the link leads to `ws`.
            ("link/../a", false),
            ("src/../missing", false),
        ] {
            assert_eq!(is_inside(&krate.join(path), &krate), inside, "{path}");
        }
    }

    #[test]
    fn test_clear_outputs() {
        let dir = xqua_test_support::scratch("clear-outputs");
        let names = ["liba-01.rmeta", "a-01.d", "a-01.cache", "a-02.d", "b-01.d"];
        for name in names {
            std::fs::write(dir.join(name), "").expect("file");
        }
        std::fs::create_dir_all(dir.join("a-01.dir/sub")).expect("dir");
        clear_outputs(&xqua_os::RealFs, &dir, "a-01").expect("clear");
        let left = std::fs::read_dir(&dir).expect("list");
        let mut left: Vec<_> = left.map(|e| e.expect("entry").file_name()).collect();
        left.sort();
        assert_eq!(left, ["a-02.d", "b-01.d"]);
    }

    /// A macro can leave a directory that is read-only, or that cannot be
    /// removed at all.
    #[cfg(unix)]
    #[test]
    fn test_clear_outputs_that_cannot_be_removed() {
        let dir = xqua_test_support::scratch("clear-outputs-deep");
        for script in [
            "mkdir -p \"$TMPDIR/d\" && touch \"$TMPDIR/d/f\" && chmod 555 \"$TMPDIR/d\""
                .to_string(),
            xqua_test_support::deep_tree("555"),
        ] {
            let kept = dir.join("a-01.kept");
            std::fs::create_dir_all(&kept).expect("dir");
            xqua_test_support::sh_with_tmpdir(&script, &kept);
            clear_outputs(&xqua_os::RealFs, &dir, "a-01").expect("clear");
            clear_outputs(&xqua_os::RealFs, &dir, "a-01").expect("again");
        }
        let left = std::fs::read_dir(&dir).expect("list");
        let left: Vec<_> = left.map(|e| e.expect("entry").file_name()).collect();
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(left[0].to_string_lossy().starts_with(ASIDE_PREFIX));
        xqua_test_support::unlock(&dir);
    }

    #[test]
    fn test_lies_below() {
        let root = Path::new("/home/engine");
        for (path, below) in [
            ("/home/engine/debug/build/a-1/out", true),
            ("/home/engine/debug/build/../../../x-1/out", false),
            ("/home/engine/..", false),
            ("/home/engine", false),
            ("/home/engine2/a", false),
            ("/x-1/out", false),
        ] {
            assert_eq!(lies_below(root, Path::new(path)), below, "{path}");
        }
        assert!(!lies_below(Path::new(""), Path::new("a")));
    }

    #[test]
    fn test_unit_transitions() {
        use Ev::*;
        use State::*;
        let states = [
            Waiting, Ready, Running, MetaReady, Deferred, Done, Failed, Cancelled,
        ];
        let events = [
            SharedHit,
            ClaimBusy,
            BackoffElapsed,
            ProducersReady,
            SlotMatches,
            Dispatched,
            RmetaArtifact,
            OtherArtifact,
            ExitOk,
            ExitFailed,
            PeerFailed,
            Cancel,
        ];
        let allowed = [
            (Waiting, ProducersReady, Ready),
            (Ready, SlotMatches, Done),
            (Ready, Dispatched, Running),
            (Running, RmetaArtifact, MetaReady),
            (MetaReady, RmetaArtifact, MetaReady),
            (Running, OtherArtifact, Running),
            (MetaReady, OtherArtifact, MetaReady),
            (Running, ExitOk, Done),
            (MetaReady, ExitOk, Done),
            (Running, ExitFailed, Failed),
            (MetaReady, ExitFailed, Failed),
            (Waiting, PeerFailed, Cancelled),
            (Ready, PeerFailed, Cancelled),
            (Waiting, Cancel, Cancelled),
            (Ready, Cancel, Cancelled),
            (Running, Cancel, Cancelled),
            (MetaReady, Cancel, Cancelled),
            // A shared hit completes a dispatched unit; a busy claim
            // defers it (its token returned) until the backoff elapses.
            (Running, SharedHit, Done),
            (Running, ClaimBusy, Deferred),
            (Deferred, BackoffElapsed, Ready),
            (Deferred, PeerFailed, Cancelled),
            (Deferred, Cancel, Cancelled),
        ];
        for from in states {
            for ev in events {
                let expected = allowed
                    .iter()
                    .find(|(f, e, _)| *f == from && *e == ev)
                    .map(|(_, _, to)| *to);
                match (transition(from, ev), expected) {
                    (Ok(to), Some(want)) => assert_eq!(to, want, "{from:?} {ev:?}"),
                    (Err(error), None) => assert_eq!(error.code, "engine.invalid_transition"),
                    (got, want) => panic!("{from:?} {ev:?}: got {got:?}, want {want:?}"),
                }
            }
        }
        // Terminal states accept nothing.
        for terminal in [Done, Failed, Cancelled] {
            for ev in events {
                assert!(transition(terminal, ev).is_err());
            }
        }
    }

    /// A panic while a job runs still delivers the job's
    /// finishing event, as an error, and a finished job delivers nothing
    /// extra.
    #[test]
    fn test_engine_worker_panic_ends_unit() {
        fn guard(unit: usize, events: &Sender<Event>) -> PanicGuard<'_> {
            PanicGuard {
                events,
                armed: Some((unit, PanicKind::Fetch)),
            }
        }
        let (tx, rx) = mpsc::channel::<Event>();
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let _guard = guard(7, &tx);
            panic!("worker panic under test");
        }));
        assert!(panicked.is_err());
        match rx.try_recv() {
            Ok(Event::Fetched { unit: 7, result }) => match *result {
                Err(error) => assert_eq!(error.code, "engine.worker_panic"),
                Ok(_) => panic!("the panicked job reported success"),
            },
            _ => panic!("no Fetched(Err) for the panicked job"),
        }
        let mut finished = guard(8, &tx);
        finished.disarm();
        drop(finished);
        assert!(rx.try_recv().is_err());

        for kind in [
            PanicKind::RemoteProbe,
            PanicKind::RemoteFetchCompile,
            PanicKind::RemoteFetchRun,
        ] {
            let panicked = catch_unwind(AssertUnwindSafe(|| {
                let _guard = PanicGuard {
                    events: &tx,
                    armed: Some((9, kind)),
                };
                panic!("remote worker panic");
            }));
            assert!(panicked.is_err());
            let ev = rx.try_recv().expect("panic event");
            match (kind, ev) {
                (PanicKind::RemoteProbe, Event::RemoteProbed { unit: 9, result }) => {
                    assert_eq!(result.unwrap_err().code, "engine.worker_panic");
                }
                (
                    PanicKind::RemoteFetchCompile,
                    Event::RemoteFetchedCompile { unit: 9, result },
                ) => {
                    assert_eq!(result.unwrap_err().code, "engine.worker_panic");
                }
                (PanicKind::RemoteFetchRun, Event::RemoteFetchedRun { unit: 9, result }) => {
                    assert_eq!(result.unwrap_err().code, "engine.worker_panic");
                }
                _ => panic!("unexpected panic event"),
            }
        }
    }

    #[test]
    fn test_portable_run_withholds_host_path_directives_and_non_pkg_manifest() {
        use crate::shared::is_portable_run_entry;
        let dir = xqua_test_support::scratch("portable-run-withhold");
        let home_dir = dir.join("home");
        let run_root = home_dir.join("build/shared/r/aa/bb/root");
        let vendor_dir = home_dir.join("build/vendor/dirs/v1");
        let ws_root = dir.join("ws");
        let entry = RunEntry {
            v: 1,
            kind: "run".to_string(),
            bs_pre: "a".repeat(64),
            key: "b".repeat(64),
            meta16: "0123456789abcdef".to_string(),
            profile_dir: "debug".to_string(),
            manifest: BTreeMap::from([("<PKG>/build.rs".to_string(), "h1".to_string())]),
            env_deps: BTreeMap::new(),
            directives: FileRef {
                file: "directives".to_string(),
                blob: "c".repeat(64),
                bytes: 10,
                exec: false,
            },
            out_dir: "t:1".to_string(),
            unit: "dep 0.1.0 (build-script run)".to_string(),
            producer: Producer {
                checkout_id: "c".to_string(),
                session: "cli".to_string(),
                purpose: "dev".to_string(),
                run: "r1".to_string(),
            },
            created_ms: 1,
            bytes: 0,
            read_patch_status: "verified".to_string(),
            read_patch_backend: "seccomp-trace-v1".to_string(),
            read_patch: None,
            sandbox: String::new(),
            sandbox_network: false,
        };
        let forbidden: [&Path; 4] = [&home_dir, &run_root, &vendor_dir, &ws_root];
        assert!(is_portable_run_entry(
            &entry,
            b"cargo:rustc-cfg=foo\n",
            &forbidden
        ));
        assert!(!is_portable_run_entry(
            &entry,
            format!("cargo:rustc-link-search={}/lib\n", run_root.display()).as_bytes(),
            &forbidden
        ));
        assert!(!is_portable_run_entry(
            &entry,
            format!("cargo:rustc-env=WS={}\n", ws_root.display()).as_bytes(),
            &forbidden
        ));

        let mut bad_manifest = entry;
        bad_manifest
            .manifest
            .insert("/etc/outside".to_string(), "d1".to_string());
        assert!(!is_portable_run_entry(
            &bad_manifest,
            b"cargo:rustc-cfg=foo\n",
            &forbidden
        ));
    }

    #[test]
    fn test_push_shared_item_batches_blobs_and_trees() {
        use std::sync::Mutex;

        use xqua_cas::TreeHash;
        struct FakeRemote {
            missing_blob_batches: Mutex<Vec<usize>>,
            pushed_blobs: Mutex<Vec<String>>,
            pushed_trees: Mutex<Vec<String>>,
            pushed_envs: Mutex<Vec<String>>,
        }
        impl RemoteSharedStore for FakeRemote {
            fn sanitized_url(&self) -> String {
                "https://fake.invalid".to_string()
            }
            fn can_read(&self) -> bool {
                true
            }
            fn can_write(&self) -> bool {
                true
            }
            fn is_required(&self) -> bool {
                true
            }
            fn find_missing_blobs(&self, keys: &[BlobKey]) -> Result<Vec<BlobKey>> {
                self.missing_blob_batches.lock().unwrap().push(keys.len());
                Ok(keys.to_vec())
            }
            fn find_missing_trees(&self, keys: &[TreeHash]) -> Result<Vec<TreeHash>> {
                Ok(keys.to_vec())
            }
            fn get_blob(&self, _key: &BlobKey) -> Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn put_blob(&self, key: &BlobKey, _bytes: &[u8]) -> Result<()> {
                self.pushed_blobs
                    .lock()
                    .unwrap()
                    .push(key.as_str().to_string());
                Ok(())
            }
            fn get_tree(&self, _key: &TreeHash) -> Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn put_tree(&self, key: &TreeHash, _bytes: &[u8]) -> Result<()> {
                self.pushed_trees
                    .lock()
                    .unwrap()
                    .push(key.as_str().to_string());
                Ok(())
            }
            fn list_shared(&self, _kind: RemoteSharedKind, _pre: &str) -> Result<Vec<String>> {
                Ok(Vec::new())
            }
            fn get_shared(
                &self,
                _kind: RemoteSharedKind,
                _pre: &str,
                _key: &str,
            ) -> Result<Option<RemoteSharedEnvelope>> {
                Ok(None)
            }
            fn put_shared(&self, envelope: &RemoteSharedEnvelope) -> Result<()> {
                self.pushed_envs.lock().unwrap().push(envelope.key.clone());
                Ok(())
            }
        }

        let dir = xqua_test_support::scratch("push-shared-item");
        std::fs::create_dir_all(&dir).unwrap();
        let file_a = dir.join("a.bin");
        std::fs::write(&file_a, b"payload-a").unwrap();
        let blob_a_hex = xqua_cas::hash::hex_encode(&xqua_cas::hash::hash_bytes(
            xqua_cas::hash::DOMAIN_BLOB,
            b"payload-a",
        ));
        let blob_a = BlobKey::parse(blob_a_hex.clone()).unwrap();
        let tree_bytes = b"{\"entries\":[],\"v\":1}".to_vec();
        let tree_hex = xqua_cas::hash::hex_encode(&xqua_cas::hash::hash_bytes(
            xqua_cas::hash::DOMAIN_TREE,
            &tree_bytes,
        ));
        let tree_hash = TreeHash::parse(tree_hex.clone()).unwrap();
        let pre = "1".repeat(64);
        let key = "2".repeat(64);
        let env = crate::remote::build_remote_shared_envelope(
            RemoteSharedKind::Run,
            pre,
            key.clone(),
            json!({"v": 1}),
            tree_hex.clone(),
            vec![blob_a_hex.clone()],
        )
        .unwrap();
        let item = SharedPushItem {
            envelope: env,
            blobs: BTreeMap::from([(blob_a, file_a)]),
            tree: Some((tree_hash, tree_bytes)),
        };
        let remote = FakeRemote {
            missing_blob_batches: Mutex::new(Vec::new()),
            pushed_blobs: Mutex::new(Vec::new()),
            pushed_trees: Mutex::new(Vec::new()),
            pushed_envs: Mutex::new(Vec::new()),
        };
        let bytes_up = push_shared_item(&remote, item).unwrap();
        assert!(bytes_up > 0);
        assert_eq!(*remote.missing_blob_batches.lock().unwrap(), vec![1]);
        assert_eq!(*remote.pushed_blobs.lock().unwrap(), vec![blob_a_hex]);
        assert_eq!(*remote.pushed_trees.lock().unwrap(), vec![tree_hex]);
        assert_eq!(*remote.pushed_envs.lock().unwrap(), vec![key]);
    }

    #[test]
    fn test_msvc_linker_helpers() {
        assert_eq!(msvc_arch("x86_64-pc-windows-msvc"), "x64");
        assert_eq!(msvc_arch("aarch64-pc-windows-msvc"), "arm64");
        assert_eq!(msvc_arch("i686-pc-windows-msvc"), "x86");

        assert!(is_git_usr_bin_link(Path::new(
            r"C:\Program Files\Git\usr\bin\link.exe"
        )));
        assert!(is_git_usr_bin_link(Path::new(
            r"C:\msys64\USR\BIN\LINK.EXE"
        )));
        assert!(!is_git_usr_bin_link(Path::new(
            r"C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.40.33807\bin\Hostx64\x64\link.exe"
        )));

        assert!(is_msvc_linker_banner(
            b"Microsoft (R) Incremental Linker Version 14.40.33811.0\r\n",
            b""
        ));
        assert!(!is_msvc_linker_banner(
            b"link: missing operand\nTry 'link --help' for more information.\n",
            b""
        ));
    }

    #[test]
    fn test_resolve_within_pkg_rejects_dotdot_and_symlink() {
        let dir = xqua_test_support::scratch("resolve-within-pkg");
        let pkg = dir.join("ws/crates/a");
        let outside = dir.join("ws/outside.rs");
        std::fs::create_dir_all(pkg.join("src/sub")).unwrap();
        std::fs::write(pkg.join("src/lib.rs"), "pub fn a() {}\n").unwrap();
        std::fs::write(pkg.join("src/sub/mod.rs"), "pub fn b() {}\n").unwrap();
        std::fs::write(&outside, "pub fn out() {}\n").unwrap();
        let canon_pkg = xqua_os::simplify_windows_verbatim(std::fs::canonicalize(&pkg).unwrap());
        let canon_ws = canon_pkg.parent().unwrap().parent().unwrap().to_path_buf();

        // Package root and nested paths (including internal `..` staying inside).
        assert_eq!(
            resolve_within_pkg(&canon_pkg, &canon_pkg).as_deref(),
            Some("<PKG>")
        );
        assert_eq!(
            resolve_within_pkg(&canon_pkg.join("src/lib.rs"), &canon_pkg).as_deref(),
            Some("<PKG>/src/lib.rs")
        );
        assert_eq!(
            resolve_within_pkg(&canon_pkg.join("src/sub/../sub/mod.rs"), &canon_pkg).as_deref(),
            Some("<PKG>/src/sub/mod.rs")
        );

        // `..` escaping the package directory is rejected.
        assert_eq!(
            resolve_within_pkg(&canon_pkg.join("src/../../outside.rs"), &canon_pkg),
            None
        );
        assert_eq!(
            resolve_within_pkg(&canon_ws.join("outside.rs"), &canon_pkg),
            None
        );

        // Both escaping symlinks and internal-aliasing symlinks are rejected.
        #[cfg(unix)]
        {
            let escape_link = canon_pkg.join("src/escape.rs");
            std::os::unix::fs::symlink(canon_ws.join("outside.rs"), &escape_link).unwrap();
            assert_eq!(resolve_within_pkg(&escape_link, &canon_pkg), None);

            let internal_link = canon_pkg.join("src/alias.rs");
            std::os::unix::fs::symlink(canon_pkg.join("src/lib.rs"), &internal_link).unwrap();
            assert_eq!(resolve_within_pkg(&internal_link, &canon_pkg), None);
        }
    }

    #[test]
    fn test_empty_diag_blob_matches_empty_stream() {
        assert_eq!(empty_diag_blob(), xqua_cas::hash::blob_key(&[]));
        assert_eq!(empty_diag_blob().len(), 64);
    }

    #[test]
    fn test_slot_backward_compat() {
        let legacy = json!({
            "v": 1,
            "pre": "aa",
            "manifest": {"src/lib.rs": "bb"},
            "env_deps": {},
            "key": "cc",
            "outputs": {"rmeta": "dd"},
            "action_key": "ee"
        });
        let slot: Slot = serde_json::from_value(legacy).unwrap();
        assert_eq!(slot.v, 1);
        assert!(slot.pre_parts.is_none());
        assert!(slot.read_patch_status.is_empty());
        assert!(slot.read_patch_backend.is_empty());
        assert!(slot.read_patch.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn test_receipt_path() {
        let ws = Path::new("/ws");
        for (path, want) in [
            ("/ws/a/p/src/../../../top.txt", "top.txt"),
            ("/ws/a/./src/lib.rs", "a/src/lib.rs"),
            ("/ws/a/../../other/x.txt", "/other/x.txt"),
            ("/ws2/x.txt", "/ws2/x.txt"),
        ] {
            assert_eq!(receipt_path(Path::new(path), ws), want);
        }
    }

    #[test]
    fn test_relativize_and_expand_read_patch_pkg_ws() {
        let ws = Path::new("/ws");
        let pkg = Path::new("/ws/crates/a");
        let inside = ReadPatch {
            v: 1,
            backend: "seccomp-trace-v1".to_string(),
            entries: vec![
                ReadPatchEntry::DirExists {
                    path: "crates".to_string(),
                },
                ReadPatchEntry::DirExists {
                    path: "crates/a".to_string(),
                },
                ReadPatchEntry::File {
                    path: "crates/a/src/lib.rs".to_string(),
                    blob: "11".repeat(32),
                },
                ReadPatchEntry::Symlink {
                    path: "crates/a/src/link.rs".to_string(),
                    target: "lib.rs".to_string(),
                },
                ReadPatchEntry::Absent {
                    path: "crates/.clippy.toml".to_string(),
                },
                ReadPatchEntry::Absent {
                    path: "-lc".to_string(),
                },
                ReadPatchEntry::File {
                    path: "crates/clippy.toml".to_string(),
                    blob: "33".repeat(32),
                },
            ],
            outside_root: false,
            outside_root_samples: Vec::new(),
            output_reads: false,
            root: None,
            sandbox: None,
            sandbox_roots: None,
            racy: false,
            unexpected_writes: false,
            unexpected_write_samples: Vec::new(),
            network_attempts: false,
            network_attempt_samples: Vec::new(),
            nondet_probes: false,
            nondet_probe_samples: Vec::new(),
        };
        let rel = relativize_ws_patch_to_pkg(&inside, ws, pkg).unwrap();
        assert_eq!(
            rel.entries,
            vec![
                ReadPatchEntry::DirExists {
                    path: ".".to_string(),
                },
                ReadPatchEntry::Absent {
                    path: "<WS>/-lc".to_string(),
                },
                ReadPatchEntry::Absent {
                    path: "<WS>/crates/.clippy.toml".to_string(),
                },
                ReadPatchEntry::File {
                    path: "<WS>/crates/clippy.toml".to_string(),
                    blob: "33".repeat(32),
                },
                ReadPatchEntry::File {
                    path: "src/lib.rs".to_string(),
                    blob: "11".repeat(32),
                },
                ReadPatchEntry::Symlink {
                    path: "src/link.rs".to_string(),
                    target: "lib.rs".to_string(),
                },
            ]
        );
        let expanded = expand_pkg_patch_to_ws(&rel, pkg, ws).unwrap();
        assert!(!expanded.entries.contains(&ReadPatchEntry::DirExists {
            path: "crates".to_string()
        }));
        for path in ["crates/.clippy.toml", "-lc"] {
            assert!(expanded.entries.contains(&ReadPatchEntry::Absent {
                path: path.to_string()
            }));
        }
        assert!(expanded.entries.contains(&ReadPatchEntry::File {
            path: "crates/clippy.toml".to_string(),
            blob: "33".repeat(32)
        }));

        // A host fact names the same path from everywhere.
        #[cfg(unix)]
        {
            let fact = ReadPatchEntry::Absent {
                path: "/opt/rh".to_string(),
            };
            let host = ReadPatch {
                v: 2,
                entries: vec![fact.clone()],
                ..inside.clone()
            };
            assert_eq!(
                expand_pkg_patch_to_ws(&host, pkg, ws).unwrap().entries,
                [fact]
            );
            assert_eq!(
                relativize_ws_patch_to_pkg(&host, ws, pkg).unwrap().entries,
                host.entries
            );
            for other in [
                ReadPatchEntry::Absent {
                    path: "/opt/other".to_string(),
                },
                ReadPatchEntry::DirExists {
                    path: "/opt/rh".to_string(),
                },
            ] {
                let path = other.path().to_string();
                let patch = ReadPatch {
                    entries: vec![other],
                    ..host.clone()
                };
                assert_eq!(relativize_ws_patch_to_pkg(&patch, ws, pkg), Err(path));
            }
        }

        let pkg_deep = Path::new("/ws/a/b/c");
        let deep_patch = ReadPatch {
            v: 1,
            backend: "seccomp-trace-v1".to_string(),
            entries: vec![
                ReadPatchEntry::DirExists {
                    path: "a".to_string(),
                },
                ReadPatchEntry::DirExists {
                    path: "a/b".to_string(),
                },
                ReadPatchEntry::File {
                    path: "a/b/c/src/lib.rs".to_string(),
                    blob: "44".repeat(32),
                },
            ],
            outside_root: false,
            outside_root_samples: Vec::new(),
            output_reads: false,
            root: None,
            sandbox: None,
            sandbox_roots: None,
            racy: false,
            unexpected_writes: false,
            unexpected_write_samples: Vec::new(),
            network_attempts: false,
            network_attempt_samples: Vec::new(),
            nondet_probes: false,
            nondet_probe_samples: Vec::new(),
        };
        let deep_rel = relativize_ws_patch_to_pkg(&deep_patch, ws, pkg_deep).unwrap();
        assert_eq!(
            deep_rel.entries,
            vec![ReadPatchEntry::File {
                path: "src/lib.rs".to_string(),
                blob: "44".repeat(32),
            }]
        );

        for rejected in [
            ReadPatch {
                v: 1,
                backend: "seccomp-trace-v1".to_string(),
                entries: vec![ReadPatchEntry::Dir {
                    path: "crates".to_string(),
                    digest: "22".repeat(32),
                }],
                outside_root: false,
                outside_root_samples: Vec::new(),
                output_reads: false,
                root: None,
                sandbox: None,
                sandbox_roots: None,
                racy: false,
                unexpected_writes: false,
                unexpected_write_samples: Vec::new(),
                network_attempts: false,
                network_attempt_samples: Vec::new(),
                nondet_probes: false,
                nondet_probe_samples: Vec::new(),
            },
            ReadPatch {
                v: 1,
                backend: "seccomp-trace-v1".to_string(),
                entries: vec![ReadPatchEntry::DirExists {
                    path: "other".to_string(),
                }],
                outside_root: false,
                outside_root_samples: Vec::new(),
                output_reads: false,
                root: None,
                sandbox: None,
                sandbox_roots: None,
                racy: false,
                unexpected_writes: false,
                unexpected_write_samples: Vec::new(),
                network_attempts: false,
                network_attempt_samples: Vec::new(),
                nondet_probes: false,
                nondet_probe_samples: Vec::new(),
            },
            ReadPatch {
                v: 1,
                backend: "seccomp-trace-v1".to_string(),
                entries: vec![ReadPatchEntry::DirExists {
                    path: "crates/b".to_string(),
                }],
                outside_root: false,
                outside_root_samples: Vec::new(),
                output_reads: false,
                root: None,
                sandbox: None,
                sandbox_roots: None,
                racy: false,
                unexpected_writes: false,
                unexpected_write_samples: Vec::new(),
                network_attempts: false,
                network_attempt_samples: Vec::new(),
                nondet_probes: false,
                nondet_probe_samples: Vec::new(),
            },
            ReadPatch {
                v: 1,
                backend: "seccomp-trace-v1".to_string(),
                entries: vec![ReadPatchEntry::Symlink {
                    path: "crates".to_string(),
                    target: "real_crates".to_string(),
                }],
                outside_root: false,
                outside_root_samples: Vec::new(),
                output_reads: false,
                root: None,
                sandbox: None,
                sandbox_roots: None,
                racy: false,
                unexpected_writes: false,
                unexpected_write_samples: Vec::new(),
                network_attempts: false,
                network_attempt_samples: Vec::new(),
                nondet_probes: false,
                nondet_probe_samples: Vec::new(),
            },
            ReadPatch {
                v: 1,
                backend: "seccomp-trace-v1".to_string(),
                entries: vec![ReadPatchEntry::Absent {
                    path: "other/.clippy.toml".to_string(),
                }],
                outside_root: false,
                outside_root_samples: Vec::new(),
                output_reads: false,
                root: None,
                sandbox: None,
                sandbox_roots: None,
                racy: false,
                unexpected_writes: false,
                unexpected_write_samples: Vec::new(),
                network_attempts: false,
                network_attempt_samples: Vec::new(),
                nondet_probes: false,
                nondet_probe_samples: Vec::new(),
            },
        ] {
            assert!(relativize_ws_patch_to_pkg(&rejected, ws, pkg).is_err());
        }

        let mut outside = ReadPatch {
            v: 1,
            backend: "seccomp-trace-v1".to_string(),
            entries: vec![ReadPatchEntry::File {
                path: "schema.sql".to_string(),
                blob: "22".repeat(32),
            }],
            outside_root: false,
            outside_root_samples: Vec::new(),
            output_reads: false,
            root: None,
            sandbox: None,
            sandbox_roots: None,
            racy: false,
            unexpected_writes: false,
            unexpected_write_samples: Vec::new(),
            network_attempts: false,
            network_attempt_samples: Vec::new(),
            nondet_probes: false,
            nondet_probe_samples: Vec::new(),
        };
        assert_eq!(
            relativize_ws_patch_to_pkg(&outside, ws, pkg),
            Err("schema.sql".to_string())
        );
        // A linker probe that finds a file is an input outside the package.
        outside.entries = vec![ReadPatchEntry::File {
            path: "-lc".to_string(),
            blob: "22".repeat(32),
        }];
        assert_eq!(
            relativize_ws_patch_to_pkg(&outside, ws, pkg),
            Err("-lc".to_string())
        );

        let escaping_link = ReadPatch {
            v: 1,
            backend: "seccomp-trace-v1".to_string(),
            entries: vec![ReadPatchEntry::Symlink {
                path: "crates/a/src/bad.rs".to_string(),
                target: "../../../schema.sql".to_string(),
            }],
            outside_root: false,
            outside_root_samples: Vec::new(),
            output_reads: false,
            root: None,
            sandbox: None,
            sandbox_roots: None,
            racy: false,
            unexpected_writes: false,
            unexpected_write_samples: Vec::new(),
            network_attempts: false,
            network_attempt_samples: Vec::new(),
            nondet_probes: false,
            nondet_probe_samples: Vec::new(),
        };
        assert!(relativize_ws_patch_to_pkg(&escaping_link, ws, pkg).is_err());
    }

    #[test]
    fn test_msvc_stale_sidecar_paths_include_hashed_and_unhashed() {
        let exe = std::path::Path::new("/deps/pkg-0123abcd.exe");
        let paths = msvc_stale_sidecar_paths(exe);
        for expect in [
            "/deps/pkg-0123abcd.pdb",
            "/deps/pkg-0123abcd.ilk",
            "/deps/pkg-0123abcd.exp",
            "/deps/pkg_0123abcd.pdb",
            "/deps/pkg.pdb",
            "/deps/pkg.ilk",
            "/deps/pkg.exp",
            "/deps/pkg.lib",
        ] {
            assert!(
                paths.iter().any(|p| p == std::path::Path::new(expect)),
                "missing {expect} in {paths:?}"
            );
        }
        assert!(paths.iter().all(|p| p != exe));
        let dll = msvc_stale_sidecar_paths(std::path::Path::new("/deps/pkg-0123abcd.dll"));
        assert!(
            dll.iter()
                .any(|p| p == std::path::Path::new("/deps/pkg-0123abcd.lib"))
        );
        let rlib = msvc_stale_sidecar_paths(std::path::Path::new("/deps/libpkg-0123abcd.rlib"));
        assert!(rlib.is_empty(), "rlibs are not link.exe outputs: {rlib:?}");
        let short = msvc_stale_sidecar_paths(std::path::Path::new("/deps/pkg-abcd.exe"));
        assert!(
            short
                .iter()
                .all(|p| p != std::path::Path::new("/deps/pkg.pdb")),
            "a suffix shorter than 8 hex is not the unit extra"
        );
    }

    #[test]
    fn test_collect_link_args_and_resolve_explicit_linker() {
        let argv: Vec<String> = [
            "rustc",
            "-C",
            "link-arg=-Wl,-z,now",
            "-Clink_arg=@rsp.txt",
            "--codegen",
            "link-args=-foo -bar",
            "--codegen=link_arg=-baz",
            "-C",
            "linker=./pwn.sh",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert_eq!(
            collect_link_args(&argv),
            vec![
                "link-arg=-Wl,-z,now",
                "link-arg=@rsp.txt",
                "link-args=-foo -bar",
                "link-arg=-baz",
            ]
        );

        let dir = xqua_test_support::scratch("explicit-linker-res");
        let cwd = dir.join("ws");
        let bin = dir.join("bin");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let rel_script = cwd.join("pwn.sh");
        std::fs::write(&rel_script, "#!/bin/sh\n").unwrap();
        let bare_tool = bin.join("my-ld");
        std::fs::write(&bare_tool, "#!/bin/sh\n").unwrap();

        let path_env = bin.to_string_lossy().into_owned();
        assert_eq!(
            resolve_explicit_linker("./pwn.sh", &path_env, &cwd),
            Some(cwd.join("./pwn.sh"))
        );
        assert_eq!(
            resolve_explicit_linker("my-ld", &path_env, &cwd),
            Some(bare_tool)
        );
        assert_eq!(resolve_explicit_linker("missing-ld", &path_env, &cwd), None);
    }

    #[cfg(windows)]
    #[test]
    fn test_unlink_stale_link_outputs_clears_exe_readonly_dll_and_pdbs() {
        let dir = xqua_test_support::scratch("unlink-stale-link-outputs");
        std::fs::create_dir_all(&dir).unwrap();

        let exe = dir.join("demo-bin-1234.exe");
        let exe_pdb_dash = dir.join("demo-bin-1234.pdb");
        let exe_pdb_under = dir.join("demo_bin_1234.pdb");
        let exe_ilk = dir.join("demo-bin-1234.ilk");
        let exe_exp = dir.join("demo-bin-1234.exp");
        let dll = dir.join("demo_cdylib.dll");
        let dll_pdb = dir.join("demo_cdylib.pdb");
        let staticlib = dir.join("demo_static.lib");
        let hashed = dir.join("pkg-0123abcd.exe");
        let unhashed_pdb = dir.join("pkg.pdb");
        let unhashed_ilk = dir.join("pkg.ilk");
        let unhashed_exp = dir.join("pkg.exp");
        let unhashed_lib = dir.join("pkg.lib");
        let keep = dir.join("keep.txt");

        for p in [
            &exe,
            &exe_pdb_dash,
            &exe_pdb_under,
            &exe_ilk,
            &exe_exp,
            &dll,
            &dll_pdb,
            &staticlib,
            &hashed,
            &unhashed_pdb,
            &unhashed_ilk,
            &unhashed_exp,
            &unhashed_lib,
            &keep,
        ] {
            std::fs::write(p, b"old").unwrap();
        }
        let mut perms = std::fs::metadata(&dll).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&dll, perms).unwrap();

        let art = rustc_args::Artifacts {
            out_dir: dir.clone(),
            rmeta: None,
            link: Some(exe.clone()),
            cdylib: Some(dll.clone()),
            staticlib: Some(staticlib.clone()),
            dep_info: dir.join("demo.d"),
        };
        unlink_stale_link_outputs(&art);
        let hashed_art = rustc_args::Artifacts {
            out_dir: dir.clone(),
            rmeta: None,
            link: Some(hashed.clone()),
            cdylib: None,
            staticlib: None,
            dep_info: dir.join("pkg.d"),
        };
        unlink_stale_link_outputs(&hashed_art);

        for p in [
            &exe,
            &exe_pdb_dash,
            &exe_pdb_under,
            &exe_ilk,
            &exe_exp,
            &dll,
            &dll_pdb,
            &staticlib,
            &hashed,
            &unhashed_pdb,
            &unhashed_ilk,
            &unhashed_exp,
            &unhashed_lib,
        ] {
            assert!(!p.exists(), "expected {} to be unlinked", p.display());
        }
        assert!(keep.exists(), "unrelated file must remain untouched");
    }
}
