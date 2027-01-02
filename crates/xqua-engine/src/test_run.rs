//! Native test runner: hermetic `TestResultRecord` CAS/remote lookup & caching,
//! `seccomp-trace-v1` + Landlock impurity sensing, flake detection & rank-37
//! quarantine, and deterministic output ordering.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use xqua_bridge::{Note, Purpose};
use xqua_build::{
    CancelToken, CaptureClock, CapturedReadPatch, CrateReads, DiagnosticLevel, DiagnosticSpan,
    DiagnosticSummary, EphemeralOutcome, NormalizeConfig, ProcessOutcome, RemoteActionStore,
    Scheduler, Sink, Stream, SysfsReads, TracedEphemeralRequest, capture_confined_manifest_with,
    materialize_read_patch_tracked, parse_libtest_failure_diffs, tool_at,
};
use xqua_cas::{
    Cas, canonical_json,
    hash::{DOMAIN_BLOB, hash_bytes, hex_encode},
};
use xqua_eco_rust::HOST_TRIPLE;
use xqua_home::{
    FlakeDetectMode, Home, QuarantineMode, TestCacheMode, TestConfig, TestConfinementMode,
    TestSandboxMode,
};
use xqua_os::{
    Error, HeldDir, Host, NetState, ReadPatchBackend, ReadPatchMode, ReadPatchStatus, Result,
    SandboxBackend, SandboxMode, SandboxPolicy, SandboxStatus, TraceOutcome, TraceRequest,
};

use crate::{
    CapabilityRuntimeSummary, GateTestCacheMode,
    exec::WhyRerunEntry,
    graph::{Target, UnitGraph},
    incremental::{Barrier, Marks},
    keys::{self, Tokens},
    plan::EnginePlan,
    quarantine::{self, FlakeLedger},
    remote::RemoteRunStats,
    rustc_args::{self, BuildMap, Layout, ResolvedTestEnv},
    script::Directives,
    statcache::StatCache,
    test_access,
    test_cache::{
        self, BinTestKeyInputs, CacheLookup, DoctestKeyInputs, MAX_EVIDENCE_TEST_KEYS,
        TEST_RESULT_SCHEMA, TestResultRecord, TestSuiteKey,
    },
    test_posture::{DEFAULT_TEST_NETWORK, FailedSuite, TestPosture},
};

/// Per-suite or per-doctest execution/replay/prune report.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestSuiteReport {
    pub suite: String,
    pub kind: String,
    pub status: String,
    pub cache_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld_reason: Option<String>,
    pub read_patch_status: String,
    pub read_patch_entries: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub impure_samples: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_key: Option<String>,
    #[serde(default)]
    pub flaky: bool,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default)]
    pub passed: usize,
    #[serde(default)]
    pub failed: usize,
    #[serde(default)]
    pub ignored: usize,
}

/// Content-addressed CAS keys referenced by cached/replayed tests in this run.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestCacheRoots {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blobs: Vec<String>,
}

/// Summary of executed, replayed, pruned, and quarantined test suites and doctests.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestSummary {
    pub suites: usize,
    pub passed: usize,
    pub failed: usize,
    pub ignored: usize,
    pub doctests_passed: usize,
    pub doctests_failed: usize,
    pub no_run: bool,
    /// OS sandbox of the test binaries, which can differ from the sandbox of
    /// the build. Empty when none ran.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sandbox: String,
    /// True when sandboxed suites or doctests ran and each had its own loopback while
    /// the network was off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_loopback: bool,
    /// What the sandbox may have to do with a failure, and settings of `xqua.toml`
    /// that were not applied. One note per line, as on stderr.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_note: Option<String>,
    #[serde(default)]
    pub suites_executed: usize,
    #[serde(default)]
    pub suites_replayed: usize,
    #[serde(default)]
    pub suites_replayed_confined: usize,
    #[serde(default)]
    pub suites_pruned: usize,
    #[serde(default)]
    pub suites_quarantined: usize,
    /// Suites and doctests with no result, because fail-fast or a cancel
    /// stopped them or kept them from starting. They are in no other count.
    #[serde(default)]
    pub suites_cancelled: usize,
    #[serde(default)]
    pub quarantined_failed: usize,
    #[serde(default)]
    pub flaky_suites: usize,
    #[serde(default)]
    pub doctests_executed: usize,
    #[serde(default)]
    pub doctests_replayed: usize,
    #[serde(default)]
    pub doctests_replayed_confined: usize,
    #[serde(default)]
    pub cache_withheld: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suite_reports: Vec<TestSuiteReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities_runtime: Option<CapabilityRuntimeSummary>,
    #[serde(skip)]
    pub test_cache_roots: Option<TestCacheRoots>,
    #[serde(skip)]
    pub test_witness_cap_exceeded: bool,
}

/// Exact proof counts derived from [`TestSummary::suite_reports`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TestProofCounts {
    pub suites_executed: usize,
    pub exec_passed: usize,
    pub exec_failed: usize,
    pub suites_replayed: usize,
    pub replayed_passed: usize,
    pub suites_replayed_confined: usize,
    pub replayed_confined_passed: usize,
    pub doc_exec_passed: usize,
    pub doc_exec_total: usize,
    pub doc_replayed_passed: usize,
    pub doc_replayed_confined_passed: usize,
    pub untraced_suites: usize,
    pub impure_suites: usize,
}

impl TestSummary {
    /// Compute split `executed` vs `replayed_verified` vs `replayed_confined` counts.
    pub fn proof_counts(&self) -> TestProofCounts {
        let mut counts = TestProofCounts {
            suites_executed: self.suites_executed,
            suites_replayed: self.suites_replayed,
            suites_replayed_confined: self.suites_replayed_confined,
            ..TestProofCounts::default()
        };
        if self.suite_reports.is_empty() {
            counts.exec_passed = self.passed;
            counts.exec_failed = self.failed;
            counts.doc_exec_passed = self.doctests_passed;
            counts.doc_exec_total = self.doctests_passed + self.doctests_failed;
            return counts;
        }
        for r in &self.suite_reports {
            match r.status.as_str() {
                "replayed_verified" => {
                    if r.kind == "doctest" {
                        counts.doc_replayed_passed += r.passed;
                    } else {
                        counts.replayed_passed += r.passed;
                    }
                }
                "replayed_confined" => {
                    if r.kind == "doctest" {
                        counts.doc_replayed_confined_passed += r.passed;
                    } else {
                        counts.replayed_confined_passed += r.passed;
                    }
                }
                "executed" | "quarantined_executed" => {
                    if r.kind == "doctest" {
                        counts.doc_exec_passed += r.passed;
                        counts.doc_exec_total += r.passed + r.failed;
                    } else {
                        counts.exec_passed += r.passed;
                        counts.exec_failed += r.failed;
                    }
                    if !matches!(r.read_patch_status.as_str(), "verified" | "confined") {
                        counts.untraced_suites += 1;
                    }
                    if r.withheld_reason
                        .as_deref()
                        .is_some_and(is_impurity_withheld)
                    {
                        counts.impure_suites += 1;
                    }
                }
                _ => {}
            }
        }
        counts
    }
}

fn is_impurity_withheld(reason: &str) -> bool {
    reason.starts_with("unexpected_write:")
        || reason.starts_with("network_attempt:")
        || reason.starts_with("nondet_probe:")
        || reason.starts_with("outside_root:")
        || reason == "racy_read"
}

pub(crate) struct TestRunOutcome {
    pub(crate) exit: i32,
    pub(crate) state: &'static str,
    pub(crate) summary: TestSummary,
    pub(crate) diagnostics: Vec<DiagnosticSummary>,
    pub(crate) fallback_stderr: String,
    pub(crate) notes: Vec<Note>,
    pub(crate) why_rerun: Vec<WhyRerunEntry>,
    pub(crate) observed_read_patch_backend: Option<String>,
    pub(crate) test_cache_roots: Option<TestCacheRoots>,
    pub(crate) witness_cap_exceeded: bool,
    pub(crate) remote_stats: Option<RemoteRunStats>,
}

fn parse_panic_location(ws_root: &Path, loc: &str) -> Option<DiagnosticSpan> {
    let mut parts = loc.rsplitn(3, ':');
    let col = parts.next()?.parse::<u32>().ok()?;
    let line = parts.next()?.parse::<u32>().ok()?;
    let raw_file = parts.next()?;
    if raw_file.is_empty() {
        return None;
    }
    let (file, _) = crate::diag::normalize_diag_file(ws_root, raw_file);
    Some(DiagnosticSpan {
        file,
        line_start: line,
        col_start: col,
        line_end: line,
        col_end: col,
        label: None,
    })
}

fn collect_suite_failure_diagnostics(
    ws_root: &Path,
    suite_label: &str,
    unit_label: Option<String>,
    outcome: &EphemeralOutcome,
    out_diags: &mut Vec<DiagnosticSummary>,
    out_fallback: &mut String,
) {
    let diffs = parse_libtest_failure_diffs(suite_label, &outcome.stdout, &outcome.stderr);
    if !diffs.is_empty() {
        for diff in diffs {
            let primary_span = diff
                .panic_location
                .as_deref()
                .and_then(|loc| parse_panic_location(ws_root, loc));
            let primary_message = diff.message.clone();
            out_diags.push(DiagnosticSummary {
                level: DiagnosticLevel::Error,
                code: None,
                primary_span,
                primary_message,
                fix_applicability: None,
                suggested_replacement: None,
                secondary_count: 0,
                duplicate_count: 1,
                unit: unit_label.clone(),
                test_diff: Some(diff),
            });
        }
    } else {
        let stderr = String::from_utf8_lossy(&outcome.stderr);
        if !stderr.trim().is_empty() {
            crate::diag::append_fallback_stderr(out_fallback, &stderr);
        } else {
            let stdout = String::from_utf8_lossy(&outcome.stdout);
            if !stdout.trim().is_empty() {
                crate::diag::append_fallback_stderr(out_fallback, &stdout);
            }
        }
    }
}

pub(crate) struct NullSink;

impl Sink for NullSink {
    fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
}

pub(crate) const MAX_SBPL_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EffectiveConfinement {
    Package,
    Workspace,
}

impl EffectiveConfinement {
    fn as_str(self) -> &'static str {
        match self {
            Self::Package => "package",
            Self::Workspace => "workspace",
        }
    }
}

fn resolve_effective_confinement(
    configured: TestConfinementMode,
    is_integration: bool,
) -> EffectiveConfinement {
    match configured {
        TestConfinementMode::Auto => {
            if is_integration {
                EffectiveConfinement::Workspace
            } else {
                EffectiveConfinement::Package
            }
        }
        TestConfinementMode::Package => EffectiveConfinement::Package,
        TestConfinementMode::Workspace => EffectiveConfinement::Workspace,
    }
}

struct ConfinedManifestConfig {
    manifest_roots: Vec<PathBuf>,
    excludes: Vec<PathBuf>,
}

/// Everything a confined suite may read. The manifest covers the workspace
/// only, so with `external_pkgs` it is `outside_root` and nothing is stored.
fn confined_manifest_roots(
    mode: EffectiveConfinement,
    workspace_root: &Path,
    pkg_dir: &Path,
    test_inputs: &[PathBuf],
    external_pkgs: &[PathBuf],
) -> Vec<PathBuf> {
    let mut roots = match mode {
        EffectiveConfinement::Package => {
            let mut roots = vec![pkg_dir.to_path_buf()];
            roots.extend_from_slice(test_inputs);
            roots
        }
        EffectiveConfinement::Workspace => vec![workspace_root.to_path_buf()],
    };
    roots.extend_from_slice(external_pkgs);
    roots.sort();
    roots.dedup();
    roots
}

struct SuiteSpec {
    unit: usize,
    suite_id: String,
    unit_label: String,
    exe: PathBuf,
    header: String,
    workdir: PathBuf,
    argv: Vec<String>,
    env: ResolvedTestEnv,
    suite_key: TestSuiteKey,
    allowed_external_ro: Vec<PathBuf>,
    tracked_external_ro: Vec<PathBuf>,
    sandbox_policy: Option<SandboxPolicy>,
    confined: Option<ConfinedManifestConfig>,
    quarantined: bool,
    suspected: bool,
    cache_eligible: bool,
    no_cache_reason: Option<(&'static str, String)>,
    integration: bool,
}

struct DoctestSpec {
    dt_idx: usize,
    suite_id: String,
    unit_label: String,
    crate_name: String,
    program: PathBuf,
    argv: Vec<String>,
    workdir: PathBuf,
    env: ResolvedTestEnv,
    suite_key: TestSuiteKey,
    allowed_external_ro: Vec<PathBuf>,
    tracked_external_ro: Vec<PathBuf>,
    sandbox_policy: Option<SandboxPolicy>,
    confined: Option<ConfinedManifestConfig>,
    quarantined: bool,
    suspected: bool,
    cache_eligible: bool,
    no_cache_reason: Option<(&'static str, String)>,
}

pub(crate) struct ExecutedCapture {
    /// Kept until the trace is evaluated, which follows links in there.
    temp: RunTempDir,
    outcome: EphemeralOutcome,
    sandbox_status: SandboxStatus,
    /// The policy the suite ran with, without its open directories.
    sandbox_policy: Option<SandboxPolicy>,
    trace: TraceOutcome,
    t0: CaptureClock,
    stale_reason: Option<(String, Option<String>)>,
    remote_warning: Option<(String, String)>,
}

pub(crate) enum SuiteSlotResult {
    Cancelled,
    ReplayedLocal {
        record: TestResultRecord,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    ReplayedRemote {
        record: TestResultRecord,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        read_patch_bytes: Vec<u8>,
        bytes_down: u64,
    },
    Executed(Box<ExecutedCapture>),
}

/// Ready root test unit streamed from `Coordinator` during `Mode::Test` compilation.
pub(crate) struct StreamReadyUnit {
    pub(crate) unit: usize,
    pub(crate) unit_key: String,
    pub(crate) is_local: bool,
    pub(crate) accepts_local: bool,
    pub(crate) runs: Vec<Option<Directives>>,
    pub(crate) outs: Vec<PathBuf>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct TestDurations {
    v: u32,
    #[serde(default)]
    suites: BTreeMap<String, u64>,
}

const TEST_DURATIONS_FILE: &str = "test-durations.json";

fn load_test_durations(engine_dir: &Path) -> BTreeMap<String, u64> {
    std::fs::read(engine_dir.join(TEST_DURATIONS_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<TestDurations>(&bytes).ok())
        .filter(|d| d.v == 1)
        .map(|d| d.suites)
        .unwrap_or_default()
}

fn save_test_durations(
    host: &Host<'_>,
    home: &Home,
    engine_dir: &Path,
    durations: &BTreeMap<String, u64>,
) {
    let payload = TestDurations {
        v: 1,
        suites: durations.clone(),
    };
    let _ = xqua_os::replace_unsynced(
        host.fs,
        &home.cas_tmp(),
        &engine_dir.join(TEST_DURATIONS_FILE),
        &keys::canon(&payload),
    );
}

enum RunnerEvent {
    SuiteDone {
        suite_idx: usize,
        result: Box<SuiteSlotResult>,
    },
    SuiteError(Error),
    WorkerDone,
}

struct SignalBridge {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl SignalBridge {
    fn new(cancel: &CancelToken) -> Self {
        if xqua_os::termination_requested() {
            cancel.cancel();
        }
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let cancel_bg = cancel.clone();
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                if xqua_os::termination_requested() {
                    cancel_bg.cancel();
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for SignalBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct WorkerPanicGuard<'a> {
    armed: bool,
    stop_dispatch: &'a AtomicBool,
    cancel: &'a CancelToken,
    ev_tx: &'a mpsc::Sender<RunnerEvent>,
}

impl Drop for WorkerPanicGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.stop_dispatch.store(true, Ordering::Release);
            self.cancel.cancel();
            let _ = self.ev_tx.send(RunnerEvent::SuiteError(Error::invariant(
                "engine.worker_panic",
                "test worker thread panicked",
            )));
            let _ = self.ev_tx.send(RunnerEvent::WorkerDone);
        }
    }
}

fn effective_workers(jobs: u32, sequential: bool, suite_count: usize) -> u32 {
    if sequential || suite_count <= 1 {
        1
    } else {
        jobs.min(u32::try_from(suite_count).unwrap_or(u32::MAX))
            .max(1)
    }
}

fn apply_test_threads_env(
    env: &mut BTreeMap<String, String>,
    claimed_threads: u32,
    test_args: &[String],
) {
    if claimed_threads == 0 {
        return;
    }
    if test_args
        .iter()
        .any(|a| a == "--test-threads" || a.starts_with("--test-threads="))
    {
        return;
    }
    if xqua_os::env_get(env, "RUST_TEST_THREADS").is_some() {
        return;
    }
    xqua_os::env_upsert(env, "RUST_TEST_THREADS", claimed_threads.to_string());
}

/// Tokens a suite should ask for. `remaining_in_queue == 0` means this suite
/// is the last one still to start, so it may take every idle token.
fn desired_suite_threads(integration: bool, jobs: u32, remaining_in_queue: usize) -> u32 {
    let jobs = jobs.max(1);
    if remaining_in_queue == 0 {
        return jobs;
    }
    if integration && jobs >= 2 {
        (jobs / 2).max(1)
    } else {
        1
    }
}

struct BudgetInner {
    available: u32,
    in_use: u32,
    next_ticket: u64,
    now_serving: u64,
}

/// Shared pool of `jobs` libtest thread tokens, handed out in arrival order.
/// The oldest claim never waits while at least one token is free. A later claim
/// waits behind it even when tokens are free, so a worker that finishes a suite
/// cannot overtake a suite that already waits. The guard returns every token on
/// drop, including during a panic.
struct JobBudget {
    jobs: u32,
    inner: Mutex<BudgetInner>,
    cv: Condvar,
}

struct JobGrant<'a> {
    budget: &'a JobBudget,
    claimed: u32,
}

impl JobBudget {
    fn new(jobs: u32) -> Self {
        let jobs = jobs.max(1);
        Self {
            jobs,
            inner: Mutex::new(BudgetInner {
                available: jobs,
                in_use: 0,
                next_ticket: 0,
                now_serving: 0,
            }),
            cv: Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BudgetInner> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }

    #[cfg(test)]
    fn available(&self) -> u32 {
        self.lock().available
    }

    #[cfg(test)]
    fn in_use(&self) -> u32 {
        self.lock().in_use
    }

    /// Claims that hold a ticket but no tokens yet.
    #[cfg(test)]
    fn waiting(&self) -> u64 {
        let inner = self.lock();
        inner.next_ticket - inner.now_serving
    }

    fn claim(&self, desired: u32) -> JobGrant<'_> {
        let desired = desired.max(1).min(self.jobs);
        let mut inner = self.lock();
        let ticket = inner.next_ticket;
        inner.next_ticket += 1;
        while inner.now_serving != ticket || inner.available == 0 {
            inner = self.cv.wait(inner).unwrap_or_else(|err| err.into_inner());
        }
        inner.now_serving += 1;
        let take = desired.min(inner.available);
        inner.available -= take;
        inner.in_use += take;
        assert!(
            inner.in_use <= self.jobs,
            "job budget oversubscribed: in_use {} jobs {}",
            inner.in_use,
            self.jobs
        );
        // The next ticket may have woken before this one was served and gone
        // back to sleep, so wake it again for the tokens left over.
        if inner.available > 0 {
            self.cv.notify_all();
        }
        drop(inner);
        JobGrant {
            budget: self,
            claimed: take,
        }
    }
}

impl JobGrant<'_> {
    fn claimed(&self) -> u32 {
        self.claimed
    }
}

impl Drop for JobGrant<'_> {
    fn drop(&mut self) {
        if self.claimed == 0 {
            return;
        }
        let mut inner = self.budget.lock();
        inner.available += self.claimed;
        inner.in_use = inner.in_use.saturating_sub(self.claimed);
        self.claimed = 0;
        self.budget.cv.notify_all();
    }
}

/// Longest-processing-time class: integration binaries before lib and bin unit tests.
fn lpt_class(target: Target) -> u8 {
    match target {
        Target::Test(_) | Target::ExampleTest(_) => 0,
        Target::Lib
        | Target::Bin(_)
        | Target::Example(_)
        | Target::Bench(_)
        | Target::LibTest
        | Target::BinTest(_) => 1,
        Target::BuildScript | Target::Run => 2,
    }
}

#[derive(Clone)]
struct LptRecord {
    id: usize,
    class: u8,
    bytes: u64,
    duration_ms: Option<u64>,
    name: String,
}

fn sort_lpt_records(mut rows: Vec<LptRecord>, sequential: bool) -> Vec<LptRecord> {
    if sequential || rows.len() <= 1 {
        return rows;
    }
    rows.sort_by(|a, b| {
        let a_dur = a.duration_ms.filter(|&d| d > 0);
        let b_dur = b.duration_ms.filter(|&d| d > 0);
        match (a_dur, b_dur) {
            (Some(da), Some(db)) => db
                .cmp(&da)
                .then(a.class.cmp(&b.class))
                .then(b.bytes.cmp(&a.bytes))
                .then(a.name.cmp(&b.name))
                .then(a.id.cmp(&b.id)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a
                .class
                .cmp(&b.class)
                .then(b.bytes.cmp(&a.bytes))
                .then(a.name.cmp(&b.name))
                .then(a.id.cmp(&b.id)),
        }
    });
    rows
}

fn flush_suite_output(
    header: &str,
    outcome: &EphemeralOutcome,
    failing: &[String],
    json_output: bool,
) {
    let mut err = std::io::stderr().lock();
    let mut out = (!json_output).then(|| std::io::stdout().lock());
    if !header.is_empty() {
        let _ = writeln!(err, "{header}");
    }
    if let Some(stdout) = out.as_mut() {
        let _ = stdout.write_all(&outcome.stdout);
    } else {
        let _ = err.write_all(&outcome.stdout);
    }
    let _ = err.write_all(&outcome.stderr);
    if outcome.stdout_truncated || outcome.stderr_truncated {
        let _ = writeln!(
            err,
            "note: suite output truncated at budget.output_bytes; re-run with --sequential for untruncated streaming"
        );
    }
    if !matches!(
        outcome.outcome,
        ProcessOutcome::Exited { exit: 0 } | ProcessOutcome::Cancelled
    ) && !failing.is_empty()
    {
        let _ = writeln!(
            err,
            "error: test failed, failing tests: {}",
            failing.join(", ")
        );
    }
    if let Some(stdout) = out.as_mut() {
        let _ = stdout.flush();
    }
    let _ = err.flush();
}

fn flush_replayed_output(header: &str, stdout: &[u8], stderr: &[u8], json_output: bool) {
    let mut err = std::io::stderr().lock();
    let mut out = (!json_output).then(|| std::io::stdout().lock());
    if !header.is_empty() {
        let _ = writeln!(err, "{header}");
    }
    if let Some(out_lock) = out.as_mut() {
        let _ = out_lock.write_all(stdout);
    } else {
        let _ = err.write_all(stdout);
    }
    let _ = err.write_all(stderr);
    if let Some(out_lock) = out.as_mut() {
        let _ = out_lock.flush();
    }
    let _ = err.flush();
}

#[cfg(feature = "test-hooks")]
fn maybe_test_worker_panic(suite_idx: usize) {
    if suite_idx == 0
        && std::env::var("XQUA_TEST_HOOKS").ok().as_deref() == Some("1")
        && std::env::var("XQUA_TEST_WORKER_PANIC").ok().as_deref() == Some("test_run")
    {
        panic!("XQUA_TEST_WORKER_PANIC");
    }
}

struct TestSink {
    json_output: bool,
}

impl Sink for TestSink {
    fn data(&mut self, stream: Stream, bytes: &[u8]) {
        if self.json_output || stream == Stream::Stderr {
            let mut err = std::io::stderr().lock();
            let _ = err.write_all(bytes);
            let _ = err.flush();
        } else {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(bytes);
            let _ = out.flush();
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedOutput {
    passed: usize,
    failed: usize,
    ignored: usize,
    failing: Vec<String>,
}

fn parse_test_output(stdout: &[u8]) -> ParsedOutput {
    let mut parsed = ParsedOutput::default();
    let text = String::from_utf8_lossy(stdout);
    let mut in_captured_stdout = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("---- ") && trimmed.ends_with(" stdout ----") {
            in_captured_stdout = true;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("test result:")
            && let Some((_, stats)) = rest.split_once('.')
        {
            in_captured_stdout = false;
            let (mut p, mut f, mut i) = (0usize, 0usize, 0usize);
            for part in stats.split(';') {
                let mut words = part.split_whitespace();
                if let (Some(num), Some(label)) = (words.next(), words.next())
                    && let Ok(count) = num.parse::<usize>()
                {
                    match label {
                        "passed" => p = count,
                        "failed" => f = count,
                        "ignored" => i = count,
                        _ => {}
                    }
                }
            }
            parsed.passed = p;
            parsed.failed = f;
            parsed.ignored = i;
        } else if in_captured_stdout {
            if trimmed == "failures:" {
                in_captured_stdout = false;
            }
        } else if let Some(rest) = trimmed.strip_prefix("test ")
            && let Some(name) = rest.strip_suffix(" ... FAILED")
        {
            parsed.failing.push(name.to_string());
        }
    }
    parsed
}

fn test_unit_tie_name(graph: &UnitGraph, unit: usize) -> String {
    let key = &graph.units[unit].key;
    let manifest = &graph.packages[key.pkg].manifest;
    let target_name = match key.target {
        Target::Lib | Target::LibTest => "lib".to_string(),
        Target::Bin(i) | Target::BinTest(i) => manifest.bins[i].name.clone(),
        Target::Example(i) | Target::ExampleTest(i) => manifest.examples[i].name.clone(),
        Target::Test(i) => manifest.tests[i].name.clone(),
        Target::Bench(i) => manifest.benches[i].name.clone(),
        Target::BuildScript => "build-script".to_string(),
        Target::Run => "run".to_string(),
    };
    format!("{target_name}\0{}", manifest.name)
}

fn compiled_test_bytes(graph: &UnitGraph, layout: &Layout, unit: usize) -> u64 {
    rustc_args::artifacts(graph, layout, unit)
        .link
        .as_ref()
        .and_then(|path| std::fs::metadata(path).ok())
        .map(|meta| meta.len())
        .unwrap_or(0)
}

fn ordered_test_units(
    graph: &UnitGraph,
    sequential: bool,
    binary_bytes: impl Fn(usize) -> u64,
    historical_durations: &BTreeMap<String, u64>,
) -> Vec<usize> {
    let mut out = Vec::new();
    for &pkg in &graph.selected {
        if let Some(unit) = (0..graph.units.len()).find(|&u| {
            graph.units[u].root
                && graph.units[u].key.pkg == pkg
                && graph.units[u].key.target == Target::LibTest
        }) {
            out.push(unit);
        }
        for i in 0..graph.packages[pkg].manifest.bins.len() {
            if let Some(unit) = (0..graph.units.len()).find(|&u| {
                graph.units[u].root
                    && graph.units[u].key.pkg == pkg
                    && graph.units[u].key.target == Target::BinTest(i)
            }) {
                out.push(unit);
            }
        }
        for i in 0..graph.packages[pkg].manifest.tests.len() {
            if let Some(unit) = (0..graph.units.len()).find(|&u| {
                graph.units[u].root
                    && graph.units[u].key.pkg == pkg
                    && graph.units[u].key.target == Target::Test(i)
            }) {
                out.push(unit);
            }
        }
        for i in 0..graph.packages[pkg].manifest.examples.len() {
            if let Some(unit) = (0..graph.units.len()).find(|&u| {
                graph.units[u].root
                    && graph.units[u].key.pkg == pkg
                    && graph.units[u].key.target == Target::ExampleTest(i)
            }) {
                out.push(unit);
            }
        }
    }
    let rows = out
        .into_iter()
        .map(|unit| {
            let sid = suite_id_for_unit(graph, unit);
            LptRecord {
                id: unit,
                class: lpt_class(graph.units[unit].key.target),
                bytes: binary_bytes(unit),
                duration_ms: historical_durations.get(&sid).copied(),
                name: test_unit_tie_name(graph, unit),
            }
        })
        .collect();
    sort_lpt_records(rows, sequential)
        .into_iter()
        .map(|row| row.id)
        .collect()
}

fn suite_id_for_unit(graph: &UnitGraph, unit: usize) -> String {
    let key = &graph.units[unit].key;
    let m = &graph.packages[key.pkg].manifest;
    match key.target {
        Target::LibTest => format!("{}::lib", m.name),
        Target::BinTest(i) => format!("{}::bin:{}", m.name, m.bins[i].name),
        Target::Test(i) => format!("{}::test:{}", m.name, m.tests[i].name),
        Target::ExampleTest(i) => format!("{}::example:{}", m.name, m.examples[i].name),
        _ => format!("{}::other", m.name),
    }
}

#[allow(clippy::too_many_arguments)]
fn lookup_cas_or_kept(
    cas: &Cas<'_>,
    remote: Option<&dyn xqua_build::RemoteActionStore>,
    engine_dir: &Path,
    suite_id: &str,
    workspace_root: &Path,
    stat: &Mutex<&mut StatCache>,
    suite_key: &TestSuiteKey,
    is_gate: bool,
    sandbox_mode: TestSandboxMode,
    allow_confined: bool,
    open_network_label: Option<&str>,
) -> Result<CacheLookup> {
    let cas_hit = test_cache::lookup_cached_suite(
        cas,
        remote,
        workspace_root,
        stat,
        suite_key,
        is_gate,
        sandbox_mode,
        allow_confined,
        open_network_label,
    )?;
    if !matches!(cas_hit, CacheLookup::Miss { .. }) || is_gate {
        return Ok(cas_hit);
    }
    if let Some((record, stdout, stderr)) = crate::test_kept::lookup(
        engine_dir,
        suite_id,
        workspace_root,
        stat,
        suite_key,
        is_gate,
        sandbox_mode,
        allow_confined,
        open_network_label,
    )? {
        return Ok(CacheLookup::HitLocal {
            record,
            stdout,
            stderr,
        });
    }
    Ok(cas_hit)
}

fn target_label_for_unit(graph: &UnitGraph, unit: usize) -> String {
    let key = &graph.units[unit].key;
    let m = &graph.packages[key.pkg].manifest;
    match key.target {
        Target::LibTest => "lib".to_string(),
        Target::BinTest(i) => format!("bin:{}", m.bins[i].name),
        Target::Test(i) => format!("test:{}", m.tests[i].name),
        Target::ExampleTest(i) => format!("example:{}", m.examples[i].name),
        _ => "other".to_string(),
    }
}

fn display_source(plan: &EnginePlan, pkg: usize, rel: &Path) -> PathBuf {
    let abs = plan.graph.packages[pkg].manifest.dir.join(rel);
    abs.strip_prefix(&plan.inputs.workspace_root)
        .map(Path::to_path_buf)
        .unwrap_or(abs)
}

fn format_suite_header(plan: &EnginePlan, unit: usize, exe: &Path) -> String {
    let graph = &plan.graph;
    let pkg = graph.units[unit].key.pkg;
    let m = &graph.packages[pkg].manifest;
    match graph.units[unit].key.target {
        Target::LibTest => {
            let rel = m
                .lib
                .as_ref()
                .map(|l| l.path.as_path())
                .unwrap_or_else(|| Path::new("src/lib.rs"));
            let shown = display_source(plan, pkg, rel);
            format!(
                "     Running unittests {} ({})",
                shown.display(),
                exe.display()
            )
        }
        Target::BinTest(i) => {
            let shown = display_source(plan, pkg, &m.bins[i].path);
            format!(
                "     Running unittests {} ({})",
                shown.display(),
                exe.display()
            )
        }
        Target::Test(i) => {
            let shown = display_source(plan, pkg, &m.tests[i].path);
            format!("     Running {} ({})", shown.display(), exe.display())
        }
        Target::ExampleTest(i) => {
            let shown = display_source(plan, pkg, &m.examples[i].path);
            format!("     Running {} ({})", shown.display(), exe.display())
        }
        _ => String::new(),
    }
}

pub(crate) fn check_cancel(cancel: &CancelToken) -> bool {
    if xqua_os::termination_requested() && !cancel.is_cancelled() {
        cancel.cancel();
    }
    cancel.is_cancelled()
}

pub(crate) fn map_failure(outcome: ProcessOutcome) -> Option<(i32, &'static str, bool)> {
    match outcome {
        ProcessOutcome::Exited { exit: 0 } => None,
        ProcessOutcome::Cancelled => Some((130, "cancelled", true)),
        ProcessOutcome::Signaled { signal } => Some((128 + signal, "signaled", false)),
        ProcessOutcome::Exited { .. } => Some((101, "exited", false)),
    }
}

pub(crate) fn capture_clock(scratch_dir: &Path, clock: &dyn xqua_os::Clock) -> CaptureClock {
    let t0_path = scratch_dir.parent().unwrap_or(scratch_dir).join(".xqua-t0");
    let wall_ns = i128::from(clock.wall_ms()) * 1_000_000;
    if xqua_os::touch_mtime(&t0_path).is_ok()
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

fn ensure_tmp_and_barrier(
    host: &Host<'_>,
    plan: &EnginePlan,
    tmp: &Path,
    needs_tmp: bool,
    tmp_ready: &Mutex<bool>,
) -> Result<()> {
    let mut guard = tmp_ready
        .lock()
        .map_err(|_| Error::invariant("engine.lock", "tmp_ready mutex poisoned"))?;
    if !*guard {
        host.barrier()?;
        if needs_tmp {
            HeldDir::create(tmp).map_err(|e| Error::invariant("engine.test_io", e.to_string()))?;
            xqua_bridge::validate_target_dir_chain(
                plan.containment_root(),
                plan.target_dir(),
                tmp,
                true,
            )?;
        }
        *guard = true;
    }
    Ok(())
}

/// The directories of one execution of a test suite in `<home>/build/scratch/<random>`,
/// removed on drop: `tmp` for temp files and, for a suite with a home of its own,
/// `home`. Reads in there are not recorded, so they have to be empty and out of reach
/// of every other run. What a killed run leaves goes with `xqua clean --all`.
///
/// Removal goes by path: a sandboxed suite can write only in the two, not in the
/// directories above them, so it cannot make the path name something else, and
/// `remove_tree` follows no links. A suite without a sandbox could, but it has all
/// rights of the user anyway.
struct RunTempDir(PathBuf);

impl RunTempDir {
    /// Also returns the open directory, for the sandbox rule.
    fn new(home: &Home) -> Result<(Self, HeldDir)> {
        let io = |e: std::io::Error| Error::invariant("engine.test_io", e.to_string());
        let scratch = home.path("build/scratch");
        let run = scratch.join(xqua_os::random_16_hex().map_err(io)?);
        let temp = Self(run.join("tmp"));
        let dir = HeldDir::create_below(&scratch, &temp.0).map_err(io)?;
        Ok((temp, dir))
    }

    /// Make the home directory, open for the sandbox rule.
    fn create_home(&self) -> Result<HeldDir> {
        HeldDir::create_below(self.run(), &self.home())
            .map_err(|e| Error::invariant("engine.test_io", e.to_string()))
    }

    fn home(&self) -> PathBuf {
        self.run().join(HOME_DIR)
    }

    fn run(&self) -> &Path {
        self.0.parent().unwrap_or(&self.0)
    }
}

const HOME_DIR: &str = "home";

impl Drop for RunTempDir {
    fn drop(&mut self) {
        if let Some(run) = self.0.parent() {
            xqua_bridge::remove_tree(run);
        }
    }
}

/// Path dependencies outside the workspace root. A test may read them, but the
/// suite key covers only the compiled binary, not their runtime files.
fn external_pkg_dirs(plan: &EnginePlan) -> Vec<PathBuf> {
    plan.graph
        .packages
        .iter()
        .filter(|pkg| {
            pkg.registry.is_none() && !pkg.manifest.dir.starts_with(&plan.inputs.workspace_root)
        })
        .map(|pkg| pkg.manifest.dir.clone())
        .collect()
}

/// Give a suite with `external_pkgs` its own key. Their reads are recorded by
/// absolute path, so a checkout with other directories needs another record, and
/// a record stored before they were tracked must not match. Every other suite
/// keeps its key, for this binary and for older ones.
fn separate_untracked_records(suite_key: &mut TestSuiteKey, external_pkgs: &[PathBuf]) {
    if !external_pkgs.is_empty() {
        let mut dirs: Vec<&[u8]> = external_pkgs
            .iter()
            .map(|dir| dir.as_os_str().as_encoded_bytes())
            .collect();
        dirs.sort_unstable();
        dirs.insert(0, suite_key.key.as_bytes());
        suite_key.key = keys::key("xqua/test-result-external/v1", &dirs);
    }
}

/// What a suite reads to start the binaries of its package: their directory, or
/// only the files in a target directory that stays closed to sandboxed programs.
fn bin_exe_roots(plan: &EnginePlan, bin_exes: &BTreeMap<String, PathBuf>) -> Vec<PathBuf> {
    let files_only = plan.withheld_target_dir().is_some();
    bin_exes
        .values()
        .filter_map(|path| {
            if files_only {
                Some(path.as_path())
            } else {
                path.parent()
            }
        })
        .map(Path::to_path_buf)
        .collect()
}

/// Staged workspace `Target::Bin` executables in `<engine_profile>` excluding
/// the current package's own `bin_exes` (which are already keyed via `bin_exes`).
fn staged_sibling_bins(
    plan: &EnginePlan,
    layout: &Layout,
    bin_exes: &BTreeMap<String, PathBuf>,
) -> Vec<PathBuf> {
    let Some(engine_profile) = layout.target_deps.parent() else {
        return Vec::new();
    };
    let own_staged: BTreeSet<PathBuf> = bin_exes
        .values()
        .filter_map(|path| path.file_name().map(|name| engine_profile.join(name)))
        .collect();
    let mut out = Vec::new();
    for pkg in &plan.graph.packages {
        if pkg.registry.is_some() {
            continue;
        }
        for bin in &pkg.manifest.bins {
            let staged =
                engine_profile.join(format!("{}{}", bin.name, std::env::consts::EXE_SUFFIX));
            if !own_staged.contains(&staged) && staged.exists() && !out.contains(&staged) {
                out.push(staged);
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_allowed_external_ro(
    plan: &EnginePlan,
    layout: &Layout,
    tool_exe: &Path,
    own_out_dir: Option<&Path>,
    outs: &[PathBuf],
    bin_exes: &BTreeMap<String, PathBuf>,
    staged_siblings: &[PathBuf],
    plugin_search_dirs: &[PathBuf],
    tmp: &Path,
    test_network: bool,
) -> Vec<PathBuf> {
    let mut allowed = Vec::new();
    allowed.push(plan.sysroot.clone());
    if let Some(dir) = xqua_os::toolchain_root(&plan.inputs.toolchain.rustc) {
        allowed.push(dir);
    }
    if let Some(dir) = xqua_os::toolchain_link_root(&plan.inputs.toolchain.rustc) {
        allowed.push(dir);
    }
    if let Some(dir) = xqua_os::toolchain_root(tool_exe)
        && !allowed.contains(&dir)
    {
        allowed.push(dir);
    }
    if let Some(dir) = xqua_os::toolchain_link_root(tool_exe)
        && !allowed.contains(&dir)
    {
        allowed.push(dir);
    }
    allowed.push(tool_exe.to_path_buf());
    if let Some(parent) = tool_exe.parent() {
        allowed.push(parent.to_path_buf());
    }
    allowed.push(layout.target_deps.clone());
    allowed.push(layout.host_deps.clone());
    allowed.push(plan.inputs.crates.root().to_path_buf());
    allowed.extend(layout.shared_runs(outs));
    if let Some(out) = own_out_dir {
        allowed.push(out.to_path_buf());
    }
    for path in bin_exe_roots(plan, bin_exes) {
        if !allowed.contains(&path) {
            allowed.push(path);
        }
    }
    if let Some(engine_profile) = layout.target_deps.parent() {
        for path in bin_exes.values() {
            if let Some(file_name) = path.file_name() {
                let staged = engine_profile.join(file_name);
                if !allowed.contains(&staged) {
                    allowed.push(staged);
                }
            }
        }
    }
    for staged in staged_siblings {
        if !allowed.contains(staged) {
            allowed.push(staged.clone());
        }
    }
    for dir in plugin_search_dirs {
        if !allowed.contains(dir) {
            allowed.push(dir.clone());
        }
    }
    for dir in external_pkg_dirs(plan) {
        if !allowed.contains(&dir) {
            allowed.push(dir);
        }
    }
    if !tmp.starts_with(&plan.inputs.workspace_root) {
        allowed.push(tmp.to_path_buf());
    }
    allowed.extend(xqua_os::system_optional_ro(test_network));
    let virtual_rustc = PathBuf::from("/rustc");
    if !virtual_rustc.exists() {
        allowed.push(virtual_rustc);
    }
    let virtual_xq = PathBuf::from("/xq");
    if !virtual_xq.exists() {
        allowed.push(virtual_xq);
    }
    allowed
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_test_sandbox_policy(
    workspace_root: &Path,
    test_sandbox_mode: TestSandboxMode,
    test_network: bool,
    strict_ro_workspace: bool,
    allowed_external_ro: &[PathBuf],
    machine_ro: &[PathBuf],
    tmp: &Path,
) -> Option<SandboxPolicy> {
    let mode = match test_sandbox_mode {
        TestSandboxMode::Trace | TestSandboxMode::Off => return None,
        TestSandboxMode::Auto => SandboxMode::Auto,
        TestSandboxMode::Require => SandboxMode::Require,
    };
    let optional_ro = xqua_os::system_optional_ro(test_network);
    let virtual_rustc = Path::new("/rustc");
    let virtual_xq = Path::new("/xq");
    let mut ro_paths: Vec<PathBuf> = allowed_external_ro
        .iter()
        .filter(|path| {
            let p = path.as_path();
            p != virtual_rustc
                && p != virtual_xq
                && p != tmp
                && !optional_ro.iter().any(|opt| opt.as_path() == p)
                && p.exists()
        })
        .cloned()
        .collect();
    let mut rw_paths = Vec::new();
    if strict_ro_workspace {
        ro_paths.push(workspace_root.to_path_buf());
    } else {
        rw_paths.push(workspace_root.to_path_buf());
    }
    let mut optional_ro_paths = optional_ro;
    optional_ro_paths.extend_from_slice(machine_ro);
    Some(SandboxPolicy {
        mode,
        ro_paths,
        rw_paths,
        optional_ro_paths,
        deny_ro_paths: Vec::new(),
        ro_override_paths: Vec::new(),
        rw_files: vec![xqua_os::dev_null()],
        network: test_network,
        own_loopback: true,
        own_pty: true,
        held_dirs: Vec::new(),
    })
}

/// Keep a sandboxed suite away from what it may not read in the user's home: with a home
/// of its own, unless the user or the project chose one for the tests.
fn confine_home(
    host: &Host<'_>,
    plan: &EnginePlan,
    env: &mut ResolvedTestEnv,
    own_directive_envs: &[(String, String)],
    placeholder_scratch: &Path,
) {
    let allowed = &plan.test_policy.config.env_allowlist;
    // An `[env]` entry that yields to the caller holds the caller's own value.
    let caller = match plan.ctx.purpose {
        Purpose::Gate => &plan.default_env,
        Purpose::Dev => &plan.caller_env,
    };
    let configured = |name: &str| {
        let value = xqua_os::env_get(&plan.config_env, name);
        value.is_some() && value != xqua_os::env_get(caller, name)
    };
    let chosen = |name: &str| {
        env.isolation_mode == xqua_home::TestEnvIsolation::Inherit
            || configured(name)
            || own_directive_envs.iter().any(|(key, _)| key == name)
            || (env.isolation_mode == xqua_home::TestEnvIsolation::Strict
                && allowed.iter().any(|key| key == name))
    };
    env.own_home = test_access::OwnHome::replace(
        host,
        &mut env.exec,
        &plan.user_env,
        &chosen,
        &placeholder_scratch.join(HOME_DIR),
    );
    if env.own_home.is_none() {
        test_access::hide_git_config(host, &mut env.exec, &plan.inputs.workspace_root);
    }
}

/// Give the rules for directories of the checkout to the open ones.
fn hold_roots(policy: Option<SandboxPolicy>, roots: &[Arc<HeldDir>]) -> Option<SandboxPolicy> {
    policy.map(|mut policy| {
        for dir in roots {
            policy.hold(Arc::clone(dir));
        }
        policy
    })
}

fn validate_test_input_pattern(pattern: &str) -> Result<()> {
    let invalid = |why: &str| {
        Error::operational(
            "workspace.invalid_schema",
            format!("invalid [test].inputs entry `{pattern}`: {why}"),
        )
    };
    if pattern.is_empty() {
        return Err(invalid("must not be empty"));
    }
    if pattern.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(invalid("must not contain control bytes or NUL"));
    }
    if pattern.starts_with('/') {
        return Err(invalid("must be relative"));
    }
    if pattern.contains('\\') {
        return Err(invalid("must not contain backslashes"));
    }
    let parts: Vec<&str> = pattern.split('/').collect();
    if parts.contains(&"..") {
        return Err(invalid("must not contain `..`"));
    }
    if pattern == "." {
        return Err(invalid("must not target `.`"));
    }
    if matches!(parts.first().copied(), Some(".git" | "target")) {
        return Err(invalid("must not target `.git` or `target`"));
    }
    Ok(())
}

fn segment_glob_match(pattern: &str, name: &str) -> bool {
    let p = pattern.as_bytes();
    let s = name.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_si = si;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn expand_test_inputs(
    host: &Host<'_>,
    workspace_root: &Path,
    patterns: &[String],
) -> Result<Vec<PathBuf>> {
    if patterns.is_empty() {
        return Ok(Vec::new());
    }
    if patterns.len() > 256 {
        return Err(Error::operational(
            "workspace.invalid_schema",
            "[test].inputs exceeds maximum of 256 entries",
        ));
    }
    let canon_ws = host
        .fs
        .canonicalize(workspace_root)
        .map_err(|e| Error::from_io("sandbox.setup_failed", e))?;
    let mut out = BTreeSet::new();

    fn check_no_symlink_and_contained(
        host: &Host<'_>,
        path: &Path,
        canon_ws: &Path,
    ) -> Result<bool> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(Error::from_io("sandbox.setup_failed", e)),
        };
        if meta.file_type().is_symlink() {
            return Err(Error::operational(
                "sandbox.setup_failed",
                format!(
                    "[test].inputs entry `{}` must not be or traverse a symlink",
                    path.display()
                ),
            ));
        }
        let canon = host
            .fs
            .canonicalize(path)
            .map_err(|e| Error::from_io("sandbox.setup_failed", e))?;
        if !canon.starts_with(canon_ws) {
            return Err(Error::operational(
                "sandbox.setup_failed",
                format!(
                    "[test].inputs entry `{}` escapes workspace root",
                    path.display()
                ),
            ));
        }
        Ok(true)
    }

    fn walk_pattern(
        host: &Host<'_>,
        dir: &Path,
        segments: &[&str],
        canon_ws: &Path,
        is_root: bool,
        out: &mut BTreeSet<PathBuf>,
    ) -> Result<()> {
        if segments.is_empty() {
            if check_no_symlink_and_contained(host, dir, canon_ws)? {
                out.insert(dir.to_path_buf());
            }
            return Ok(());
        }
        let seg = segments[0];
        let rest = &segments[1..];
        if seg.is_empty() || seg == "." {
            return walk_pattern(host, dir, rest, canon_ws, is_root, out);
        }
        let is_glob = seg.contains('*') || seg.contains('?');
        if seg == "**" {
            walk_pattern(host, dir, rest, canon_ws, is_root, out)?;
            let Ok(entries) = std::fs::read_dir(dir) else {
                return Ok(());
            };
            for entry in entries {
                let entry = entry.map_err(|e| Error::from_io("sandbox.setup_failed", e))?;
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if is_root && matches!(name_str.as_ref(), ".git" | "target") {
                    continue;
                }
                let child = entry.path();
                let meta = std::fs::symlink_metadata(&child)
                    .map_err(|e| Error::from_io("sandbox.setup_failed", e))?;
                if meta.file_type().is_symlink() {
                    return Err(Error::operational(
                        "sandbox.setup_failed",
                        format!("[test].inputs matched symlink `{}`", child.display()),
                    ));
                }
                if meta.is_dir() {
                    walk_pattern(host, &child, segments, canon_ws, false, out)?;
                }
            }
            return Ok(());
        }
        if !is_glob {
            let child = dir.join(seg);
            if !check_no_symlink_and_contained(host, &child, canon_ws)? {
                return Ok(());
            }
            if rest.is_empty() {
                out.insert(child);
            } else if child.is_dir() {
                walk_pattern(host, &child, rest, canon_ws, false, out)?;
            }
            return Ok(());
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Ok(());
        };
        for entry in entries {
            let entry = entry.map_err(|e| Error::from_io("sandbox.setup_failed", e))?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if is_root && matches!(name_str, ".git" | "target") {
                continue;
            }
            if !segment_glob_match(seg, name_str) {
                continue;
            }
            let child = entry.path();
            if !check_no_symlink_and_contained(host, &child, canon_ws)? {
                continue;
            }
            if rest.is_empty() {
                out.insert(child);
            } else if child.is_dir() {
                walk_pattern(host, &child, rest, canon_ws, false, out)?;
            }
        }
        Ok(())
    }

    for pattern in patterns {
        validate_test_input_pattern(pattern)?;
        let segments: Vec<&str> = pattern.split('/').collect();
        walk_pattern(host, workspace_root, &segments, &canon_ws, true, &mut out)?;
    }
    Ok(out.into_iter().collect())
}

fn estimate_sbpl_bytes(policy: &SandboxPolicy) -> usize {
    let mut bytes = 1024usize;
    for path in policy
        .ro_paths
        .iter()
        .chain(policy.rw_paths.iter())
        .chain(policy.optional_ro_paths.iter())
        .chain(policy.rw_files.iter())
        .chain(policy.ro_override_paths.iter())
    {
        bytes = bytes.saturating_add(path.as_os_str().len().saturating_mul(2).saturating_add(64));
    }
    for path in &policy.deny_ro_paths {
        bytes = bytes.saturating_add(path.as_os_str().len().saturating_mul(4).saturating_add(128));
    }
    bytes
}

fn confined_key_tag(
    mode: EffectiveConfinement,
    workspace_root: &Path,
    pkg_dir: &Path,
    expanded_inputs: &[PathBuf],
) -> String {
    let pkg_rel = pkg_dir
        .strip_prefix(workspace_root)
        .unwrap_or(pkg_dir)
        .to_string_lossy()
        .replace('\\', "/");
    let inputs_rel: Vec<String> = expanded_inputs
        .iter()
        .map(|p| {
            p.strip_prefix(workspace_root)
                .unwrap_or(p.as_path())
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    let payload = crate::keys::canon(&(mode.as_str(), pkg_rel, inputs_rel));
    let digest = crate::keys::key("xqua/test-confinement/v1", &[&payload]);
    format!("confined:seatbelt-v1:{}:{}", mode.as_str(), digest)
}

fn has_external_path_deps(host: &Host<'_>, plan: &EnginePlan) -> bool {
    let canon_ws = crate::plan::canon_simplified(host, &plan.inputs.workspace_root);
    plan.graph.packages.iter().any(|pkg| {
        pkg.registry.is_none()
            && !crate::plan::canon_simplified(host, &pkg.manifest.dir).starts_with(&canon_ws)
    })
}

#[allow(clippy::too_many_arguments)]
fn build_confined_sandbox_policy(
    workspace_root: &Path,
    pkg_dir: &Path,
    target_dir: &Path,
    confinement: EffectiveConfinement,
    test_sandbox_mode: TestSandboxMode,
    allowed_external_ro: &[PathBuf],
    engine_target_overrides: &[PathBuf],
    expanded_inputs: &[PathBuf],
    tmp: &Path,
) -> Result<SandboxPolicy> {
    let mode = match test_sandbox_mode {
        TestSandboxMode::Auto => SandboxMode::Auto,
        TestSandboxMode::Require => SandboxMode::Require,
        TestSandboxMode::Trace | TestSandboxMode::Off => {
            return Err(Error::invariant(
                "sandbox.setup_failed",
                "confined Seatbelt policy requires auto or require sandbox mode",
            ));
        }
    };
    let optional_ro = xqua_os::system_optional_ro(false);
    let virtual_rustc = Path::new("/rustc");
    let virtual_xq = Path::new("/xq");
    let mut ro_override_paths = Vec::new();
    for path in engine_target_overrides {
        if path.exists() && !ro_override_paths.contains(path) {
            ro_override_paths.push(path.clone());
        }
    }
    let mut ro_paths: Vec<PathBuf> = allowed_external_ro
        .iter()
        .filter(|path| {
            let p = path.as_path();
            p != virtual_rustc
                && p != virtual_xq
                && p != tmp
                && !optional_ro.iter().any(|opt| opt.as_path() == p)
                && !ro_override_paths.iter().any(|ov| ov.as_path() == p)
                && p.exists()
        })
        .cloned()
        .collect();
    match confinement {
        EffectiveConfinement::Package => {
            if pkg_dir.exists() {
                ro_paths.push(pkg_dir.to_path_buf());
            }
            for input in expanded_inputs {
                if input.exists() && !ro_paths.contains(input) {
                    ro_paths.push(input.clone());
                }
            }
        }
        EffectiveConfinement::Workspace => {
            if workspace_root.exists() {
                ro_paths.push(workspace_root.to_path_buf());
            }
        }
    }
    let mut deny_ro_paths = Vec::new();
    let git_dir = workspace_root.join(".git");
    if std::fs::symlink_metadata(&git_dir).is_ok() {
        deny_ro_paths.push(git_dir);
    }
    if std::fs::symlink_metadata(target_dir).is_ok() {
        deny_ro_paths.push(target_dir.to_path_buf());
    }
    let ws_target = workspace_root.join("target");
    if ws_target != target_dir
        && std::fs::symlink_metadata(&ws_target).is_ok()
        && !deny_ro_paths.contains(&ws_target)
    {
        deny_ro_paths.push(ws_target);
    }
    let policy = SandboxPolicy {
        mode,
        ro_paths,
        rw_paths: Vec::new(),
        optional_ro_paths: optional_ro,
        deny_ro_paths,
        ro_override_paths,
        rw_files: vec![xqua_os::dev_null()],
        network: false,
        own_loopback: false,
        own_pty: false,
        held_dirs: Vec::new(),
    };
    if estimate_sbpl_bytes(&policy) > MAX_SBPL_BYTES {
        return Err(Error::operational(
            "sandbox.setup_failed",
            format!("rendered Seatbelt profile exceeds MAX_SBPL_BYTES ({MAX_SBPL_BYTES})"),
        ));
    }
    Ok(policy)
}

#[derive(Clone, Debug)]
struct EvaluatedRun {
    record: Option<TestResultRecord>,
    read_patch_bytes: Option<Vec<u8>>,
    read_patch_status: &'static str,
    read_patch_backend: String,
    read_patch_entries: u32,
    cache_status: &'static str,
    withheld_reason: Option<String>,
    impure_samples: Vec<String>,
    why_code: &'static str,
    why_details: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_executed_capture(
    host: &Host<'_>,
    plan: &EnginePlan,
    home: &Home,
    suite_kind: &str,
    unit_label: &str,
    suite_key: &TestSuiteKey,
    allowed_external_ro: &[PathBuf],
    tracked_external_ro: &[PathBuf],
    tmp: &Path,
    confined: Option<&ConfinedManifestConfig>,
    env_isolated: bool,
    quarantined: bool,
    flaky: bool,
    no_cache_reason: Option<(&'static str, String)>,
    posture: &TestPosture,
    test_cache_mode: TestCacheMode,
    effective_rp_mode: ReadPatchMode,
    parsed: &ParsedOutput,
    capture: &ExecutedCapture,
    local_files: Option<&LocalFiles>,
    stat_mutex: &Mutex<&mut StatCache>,
) -> Result<EvaluatedRun> {
    let seatbelt_net_enforced = matches!(
        capture.sandbox_status,
        SandboxStatus::Enforced {
            backend: SandboxBackend::Seatbelt,
            net: NetState::Closed(_),
        }
    );
    let captured = if let Some(conf_cfg) = confined {
        if seatbelt_net_enforced {
            capture_confined_manifest_with(
                &plan.inputs.workspace_root,
                &conf_cfg.manifest_roots,
                &conf_cfg.excludes,
                capture.t0,
                |path| {
                    let mut guard = stat_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    match guard.file(path) {
                        Ok(Some(h)) => Ok(Some(h.blob)),
                        Ok(None) => Ok(None),
                        Err(e) => Err(Error::from_io("readpatch.read", e)),
                    }
                },
            )?
        } else {
            CapturedReadPatch {
                status: ReadPatchStatus::Untraced,
                backend: ReadPatchBackend::Unsupported,
                patch: None,
                detail: "seatbelt_net_unenforced".to_string(),
            }
        }
    } else {
        let empty_parent_stats = BTreeMap::new();
        let scratch_dir = capture.temp.0.as_path();
        // Only a suite in a sandbox has one.
        let own_home = posture.confines().then(|| capture.temp.home());
        let mut exclude = vec![tmp.to_path_buf()];
        exclude.extend(own_home.clone());
        let mut allowed_rw = vec![scratch_dir, tmp];
        allowed_rw.extend(own_home.as_deref());
        let mut tracked = external_pkg_dirs(plan);
        for path in tracked_external_ro {
            if !tracked.contains(path) {
                tracked.push(path.clone());
            }
        }
        // ceiling: toolchain, crate, and build output directories stay exempt
        // because the suite key covers the binaries and the toolchain, revisit:
        // if a test reads other mutable files there.
        let exempt: Vec<PathBuf> = allowed_external_ro
            .iter()
            .filter(|dir| !tracked.iter().any(|root| dir.starts_with(root)))
            .cloned()
            .chain(own_home.clone())
            .collect();
        let crate_reads = CrateReads {
            root: plan.inputs.crates.root().to_path_buf(),
            ids: plan
                .inputs
                .crates
                .iter()
                .map(|krate| krate.id.as_str().to_string())
                .collect(),
            unit: None,
        };
        let norm_cfg = NormalizeConfig {
            root: &plan.inputs.workspace_root,
            scratch_dir,
            home_root: home.root(),
            exclude_under_root: &exclude,
            record_output_reads: true,
            allowed_external_ro: &exempt,
            allowed_rw_dirs: &allowed_rw,
            exempt_home_root: false,
            sense_impurities: effective_rp_mode != ReadPatchMode::Off,
            sysfs: if !posture.confines() {
                SysfsReads::Dropped
            } else if suite_kind == "doctest" {
                SysfsReads::ImpureExceptRustdoc
            } else {
                SysfsReads::Impure
            },
            pre_output_parent_stats: &empty_parent_stats,
            t0: capture.t0,
            staged_snapshots: None,
            looks: None,
            crate_reads: Some(&crate_reads),
        };
        materialize_read_patch_tracked(
            capture.trace.clone(),
            effective_rp_mode,
            &norm_cfg,
            &tracked,
        )?
    };
    let rp_status = captured.status.as_str();
    let rp_backend = captured.backend.label().to_string();
    let rp_entries = captured
        .patch
        .as_ref()
        .map_or(0, |p| u32::try_from(p.entries.len()).unwrap_or(u32::MAX));

    let net_enforced = capture.sandbox_status.net_enforced();

    // Gate records are portable, and those need an enforced network denial. Where
    // others may use the network, the trace shows whether a suite did.
    let net_unenforced = posture.confines()
        && !net_enforced
        && (plan.ctx.purpose == Purpose::Gate || !posture.network);
    if net_unenforced && test_cache_mode == TestCacheMode::Require {
        return Err(Error::operational(
            "sandbox.unsupported",
            "test cache = \"require\" with sandbox requires enforced network isolation",
        ));
    }

    let status_cacheable = if confined.is_some() {
        captured.status == ReadPatchStatus::Confined && seatbelt_net_enforced
    } else {
        captured.status == ReadPatchStatus::Verified
    };

    let mut impure_samples = Vec::new();
    let mut withheld_reason: Option<String> = None;
    let mut why_code = "test_cache_miss";
    let mut why_details = Vec::new();

    if let Some((code, reason)) = &no_cache_reason {
        why_code = code;
        withheld_reason = Some(reason.clone());
    } else if !env_isolated {
        why_code = "test_env_unisolated";
        withheld_reason = Some("env_unisolated".to_string());
    } else if quarantined {
        why_code = "test_quarantined";
        withheld_reason = Some("quarantined".to_string());
    } else if flaky {
        why_code = "test_flaky";
        withheld_reason = Some("flaky".to_string());
    } else if capture.outcome.stdout_truncated || capture.outcome.stderr_truncated {
        withheld_reason = Some("output_truncated".to_string());
    } else if !status_cacheable {
        why_code = "test_read_patch_unsupported";
        withheld_reason = Some(match captured.status {
            ReadPatchStatus::Off => "readpatch_off".to_string(),
            ReadPatchStatus::Truncated => "readpatch_truncated".to_string(),
            _ if confined.is_some() && !seatbelt_net_enforced => {
                "sandbox_net_unenforced".to_string()
            }
            _ => "readpatch_untraced".to_string(),
        });
    } else if net_unenforced {
        why_code = "test_sandbox_net_unenforced";
        withheld_reason = Some("sandbox_net_unenforced".to_string());
    } else if let Some(patch) = &captured.patch {
        if patch.unexpected_writes {
            impure_samples = patch.unexpected_write_samples.clone();
            why_code = "test_unexpected_write";
            why_details = impure_samples.clone();
            let first = impure_samples.first().map(String::as_str).unwrap_or("");
            withheld_reason = Some(format!("unexpected_write:{first}"));
        } else if patch.network_attempts {
            impure_samples = patch.network_attempt_samples.clone();
            why_code = "test_network_attempt";
            why_details = impure_samples.clone();
            let first = impure_samples.first().map(String::as_str).unwrap_or("");
            withheld_reason = Some(format!("network_attempt:{first}"));
        } else if patch.nondet_probes {
            impure_samples = patch.nondet_probe_samples.clone();
            why_code = "test_nondet_probe";
            why_details = impure_samples.clone();
            let first = impure_samples.first().map(String::as_str).unwrap_or("");
            withheld_reason = Some(format!("nondet_probe:{first}"));
        } else if patch.outside_root {
            impure_samples = patch.outside_root_samples.clone();
            why_code = "test_outside_root";
            why_details = impure_samples.clone();
            let first = impure_samples.first().map(String::as_str).unwrap_or("");
            withheld_reason = Some(format!("outside_root:{first}"));
        } else if patch.racy {
            why_code = "test_racy_read";
            withheld_reason = Some("racy_read".to_string());
        }
    }

    if let Some((reason, path)) = &capture.stale_reason
        && withheld_reason.is_none()
        && no_cache_reason.is_none()
    {
        why_code = "test_read_patch_stale";
        why_details.push(reason.clone());
        if let Some(p) = path {
            why_details.push(p.clone());
        }
    }

    let exit_ok =
        matches!(capture.outcome.outcome, ProcessOutcome::Exited { exit: 0 }) && parsed.failed == 0;
    if !exit_ok && withheld_reason.is_none() && no_cache_reason.is_none() {
        withheld_reason = Some("test_failed".to_string());
    }

    let can_cache = exit_ok
        && withheld_reason.is_none()
        && no_cache_reason.is_none()
        && status_cacheable
        && captured.patch.is_some();

    if can_cache {
        let patch = captured.patch.as_ref().expect("checked");
        let rp_bytes = canonical_json(patch)?;
        let rp_blob = hex_encode(&hash_bytes(DOMAIN_BLOB, &rp_bytes));
        let stdout_blob = if capture.outcome.stdout.is_empty() {
            String::new()
        } else {
            hex_encode(&hash_bytes(DOMAIN_BLOB, &capture.outcome.stdout))
        };
        let stderr_blob = if capture.outcome.stderr.is_empty() {
            String::new()
        } else {
            hex_encode(&hash_bytes(DOMAIN_BLOB, &capture.outcome.stderr))
        };
        let record = TestResultRecord {
            schema: TEST_RESULT_SCHEMA.to_string(),
            v: 1,
            kind: "test_result".to_string(),
            key: suite_key.key.clone(),
            suite_kind: suite_kind.to_string(),
            unit: unit_label.to_string(),
            target: plan.target.clone(),
            replay_scope: if local_files.is_some_and(|files| files.read_by(&capture.trace)) {
                "local".to_string()
            } else {
                suite_key.replay_scope.clone()
            },
            test_args: suite_key.test_args.clone(),
            env_digest: suite_key.env_digest.clone(),
            passed: parsed.passed,
            failed: 0,
            ignored: parsed.ignored,
            exit: 0,
            stdout_blob,
            stderr_blob,
            duration_ms: capture.outcome.duration_ms,
            sandbox: capture.outcome.sandbox.clone(),
            net_enforced,
            read_patch_status: rp_status.to_string(),
            read_patch_backend: rp_backend.clone(),
            read_patch_blob: rp_blob,
            read_patch_entries: rp_entries,
            created_at_ms: host.clock.wall_ms(),
            session: plan
                .ctx
                .session
                .clone()
                .unwrap_or_else(|| "cli".to_string()),
            checkout: plan.ctx.checkout_id.clone(),
            host: HOST_TRIPLE.to_string(),
        };
        Ok(EvaluatedRun {
            record: Some(record),
            read_patch_bytes: Some(rp_bytes),
            read_patch_status: rp_status,
            read_patch_backend: rp_backend,
            read_patch_entries: rp_entries,
            cache_status: "cached",
            withheld_reason: None,
            impure_samples,
            why_code,
            why_details,
        })
    } else {
        let cache_status = if no_cache_reason.is_some() {
            "off"
        } else {
            "withheld"
        };
        Ok(EvaluatedRun {
            record: None,
            read_patch_bytes: None,
            read_patch_status: rp_status,
            read_patch_backend: rp_backend,
            read_patch_entries: rp_entries,
            cache_status,
            withheld_reason,
            impure_samples,
            why_code,
            why_details,
        })
    }
}

fn record_cache_root(
    record: &TestResultRecord,
    records: &mut BTreeSet<String>,
    blobs: &mut BTreeSet<String>,
) {
    records.insert(record.key.clone());
    if !record.read_patch_blob.is_empty() {
        blobs.insert(record.read_patch_blob.clone());
    }
    if !record.stdout_blob.is_empty() {
        blobs.insert(record.stdout_blob.clone());
    }
    if !record.stderr_blob.is_empty() {
        blobs.insert(record.stderr_blob.clone());
    }
}

fn build_bounded_cache_roots(
    records: BTreeSet<String>,
    blobs: BTreeSet<String>,
) -> (Option<TestCacheRoots>, bool) {
    if records.is_empty() && blobs.is_empty() {
        return (None, false);
    }
    let total = records.len().saturating_add(blobs.len());
    let cap_exceeded = total > MAX_EVIDENCE_TEST_KEYS;
    let mut rec_vec = Vec::new();
    let mut blob_vec = Vec::new();
    let mut remaining = MAX_EVIDENCE_TEST_KEYS;
    for r in records {
        if remaining == 0 {
            break;
        }
        rec_vec.push(r);
        remaining -= 1;
    }
    for b in blobs {
        if remaining == 0 {
            break;
        }
        blob_vec.push(b);
        remaining -= 1;
    }
    (
        Some(TestCacheRoots {
            records: rec_vec,
            blobs: blob_vec,
        }),
        cap_exceeded,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_suite_traced(
    host: &Host<'_>,
    home: &Home,
    plan: &EnginePlan,
    sched: &Scheduler<'_>,
    cancel: &CancelToken,
    tmp: &Path,
    needs_tmp: bool,
    tmp_ready: &Mutex<bool>,
    program: &Path,
    argv: &[String],
    workdir: &Path,
    env: &ResolvedTestEnv,
    mut sandbox_policy: Option<SandboxPolicy>,
    effective_rp_mode: ReadPatchMode,
    confined_mode: bool,
    sink: Box<dyn Sink>,
) -> Result<ExecutedCapture> {
    ensure_tmp_and_barrier(host, plan, tmp, needs_tmp, tmp_ready)?;
    let (temp, temp_dir) = RunTempDir::new(home)?;
    let mut child_env = env.exec.clone();
    if env.isolation_mode != xqua_home::TestEnvIsolation::Inherit {
        rustc_args::set_temp_dir(&mut child_env, &temp.0);
    }
    if let Some(policy) = sandbox_policy.as_mut() {
        policy.rw_paths.push(temp.0.clone());
        policy.hold(temp_dir);
    }
    if let Some(own) = &env.own_home {
        let dir = temp.create_home()?;
        own.enter(&mut child_env, &temp.home());
        if let Some(policy) = sandbox_policy.as_mut() {
            policy.rw_paths.push(temp.home());
            policy.hold(dir);
        }
    }
    if needs_tmp
        && plan.withheld_target_dir().is_none()
        && let Some(policy) = sandbox_policy.as_mut()
    {
        if !policy.rw_paths.iter().any(|p| p == tmp) {
            policy.rw_paths.push(tmp.to_path_buf());
        }
        // Opened for each suite, because an earlier one may have made it anew.
        let dir =
            HeldDir::create(tmp).map_err(|e| Error::invariant("engine.test_io", e.to_string()))?;
        policy.hold(dir);
    }
    let t0 = capture_clock(&temp.0, host.clock);
    let trace = if confined_mode || effective_rp_mode == ReadPatchMode::Off {
        None
    } else {
        Some(TraceRequest {
            mode: effective_rp_mode,
            sense_impurities: true,
        })
    };
    // Both are added after every key, for an xqua that the test starts.
    xqua_os::env_upsert(&mut child_env, xqua_os::IN_SUITE_ENV, "1".to_string());
    // This one holds the crates of its home until the test ends.
    if plan.inputs.crates.iter().next().is_some() {
        xqua_os::env_upsert(
            &mut child_env,
            xqua_bridge::CRATES_HELD_ENV,
            xqua_bridge::crates_held_value(host, plan.inputs.crates.root()),
        );
    }
    // The open directories go with the request and close when the suite has ended. A
    // capture is kept until all suites are done, so it must not hold any.
    let rules = sandbox_policy
        .as_ref()
        .map(SandboxPolicy::without_held_dirs);
    let traced = sched.run_ephemeral_traced(TracedEphemeralRequest {
        program: program.to_path_buf(),
        argv: argv.to_vec(),
        workdir: workdir.to_path_buf(),
        env: child_env,
        cancel: Some(cancel.clone()),
        sink,
        sandbox: sandbox_policy,
        stdio: xqua_build::EphemeralStdio::PipedNullStdin,
        trace,
    })?;
    Ok(ExecutedCapture {
        temp,
        outcome: traced.outcome,
        sandbox_status: traced.sandbox_status,
        sandbox_policy: rules,
        trace: traced.trace,
        t0,
        stale_reason: None,
        remote_warning: None,
    })
}

pub(crate) fn os_sandbox_rank(mode: SandboxMode) -> u8 {
    match mode {
        SandboxMode::Off => 0,
        SandboxMode::Auto => 1,
        SandboxMode::Require => 2,
    }
}

/// The scope of a suite's result. One that ran local code is local, also where the
/// confinement of macOS makes every other one portable.
fn suite_scope(confined: bool, replay_scope: &'static str, local: bool) -> &'static str {
    match (local, confined) {
        (true, _) => "local",
        (false, true) => "portable",
        (false, false) => replay_scope,
    }
}

/// The files that a suite can read to depend on a local unit without an edge to it: it
/// can start a program of the target directory by its path.
struct LocalFiles {
    dirs: Vec<PathBuf>,
    /// The scratch directory of all suites, which is in the target directory.
    tmp: PathBuf,
}

impl LocalFiles {
    /// `None` without a local unit.
    fn of(
        plan: &EnginePlan,
        layout: &Layout,
        outs: &[PathBuf],
        tmp: &Path,
        local_units: &[bool],
    ) -> Option<Self> {
        let mut dirs = vec![plan.target_dir().to_path_buf()];
        for unit in (0..local_units.len()).filter(|&unit| local_units[unit]) {
            if plan.graph.units[unit].key.target == Target::Run {
                dirs.extend(outs.get(unit).cloned());
                continue;
            }
            let made = rustc_args::artifacts(&plan.graph, layout, unit);
            let made = [made.rmeta, made.link, made.cdylib, made.staticlib];
            dirs.extend(made.into_iter().flatten());
        }
        dirs.extend(
            dirs.clone()
                .iter()
                .filter_map(|dir| std::fs::canonicalize(dir).ok()),
        );
        let tmp = tmp.to_path_buf();
        let stands = Marks::read(false).stands(Barrier::Reads);
        (stands && local_units.contains(&true)).then_some(Self { dirs, tmp })
    }

    /// Whether `trace` names one of them. If it does not say what was read, one may be.
    fn read_by(&self, trace: &TraceOutcome) -> bool {
        let TraceOutcome::Captured { events, .. } = trace else {
            return true;
        };
        let names = |path: &Path| {
            let below = |dir: &PathBuf| path.starts_with(dir) && !path.starts_with(&self.tmp);
            self.dirs.iter().any(below)
        };
        events.iter().any(|event| {
            let path = PathBuf::from(String::from_utf8_lossy(&event.abs_path).into_owned());
            names(&path) || std::fs::canonicalize(&path).is_ok_and(|real| names(&real))
        })
    }
}

/// Run compiled test binaries (parallel by default) and doctests sequentially
/// in Cargo order, with hermetic CAS/remote caching, impurity sensing, and
/// flake quarantine.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    plan: &EnginePlan,
    layout: &Layout,
    map: &BuildMap,
    runs: &[Option<Directives>],
    outs: &[PathBuf],
    unit_keys: &[String],
    local_units: &[bool],
    tokens: &Tokens,
    stat: &mut StatCache,
    sched: &Scheduler<'_>,
    remote: Option<&dyn RemoteActionStore>,
    mut remote_stats: Option<RemoteRunStats>,
    held_roots: &[Arc<HeldDir>],
    sandbox_mode: SandboxMode,
    sandbox_network: bool,
    read_patch_mode: ReadPatchMode,
    cancel: &CancelToken,
    json_output: bool,
    mut pre_results: BTreeMap<usize, SuiteSlotResult>,
) -> Result<TestRunOutcome> {
    let graph = &plan.graph;
    if !graph.doctests.is_empty() && !plan.rustdoc.is_file() {
        return Err(Error::operational(
            "toolchain.component_missing",
            format!(
                "rustdoc binary is missing at {}; doctests require rustdoc",
                plan.rustdoc.display()
            ),
        ));
    }

    let is_gate = plan.ctx.purpose == Purpose::Gate;
    let test_cfg = &plan.test_policy.config;
    let flag = plan.args.test_sandbox_override();
    let mut posture = if is_gate {
        TestPosture::of_gate(sandbox_mode, sandbox_network, flag)?
    } else {
        TestPosture::resolve(test_cfg, flag, DEFAULT_TEST_NETWORK)
    };
    if let Some(ceiling) = plan.args.ceiling() {
        posture = posture.within(ceiling);
    }
    if let Some(profile) = &plan.test_policy.capability_profile {
        posture.within_capability_profile(profile);
    }
    let (test_sandbox_mode, test_network) = (posture.mode, posture.network);
    let effective_rp_mode = if test_sandbox_mode == TestSandboxMode::Off {
        ReadPatchMode::Off
    } else if test_cfg.cache == TestCacheMode::Require
        && !plan.args.no_test_cache
        && !(is_gate && plan.test_policy.gate_test_cache == GateTestCacheMode::Off)
    {
        ReadPatchMode::Require
    } else {
        read_patch_mode
    };
    let replay_scope = if is_gate
        || (test_cfg.env_isolation == xqua_home::TestEnvIsolation::Strict
            && posture.confines()
            && !test_network)
    {
        "portable"
    } else {
        "local"
    };
    let allow_confined = if is_gate {
        plan.test_policy.gate_test_cache == GateTestCacheMode::VerifiedOrConfined
    } else {
        cfg!(target_os = "macos") && posture.confines()
    };
    let confined_candidate = cfg!(target_os = "macos")
        && posture.confines()
        && !test_network
        && effective_rp_mode != ReadPatchMode::Off;
    let external_path_deps = confined_candidate && has_external_path_deps(host, plan);
    let confined_enabled =
        confined_candidate && test_cfg.strict_ro_workspace && !external_path_deps;
    let expanded_test_inputs = if confined_enabled {
        expand_test_inputs(
            host,
            &plan.inputs.workspace_root,
            &plan.test_policy.test_inputs,
        )?
    } else {
        Vec::new()
    };
    let suite_replay_scope = |local: bool| suite_scope(confined_enabled, replay_scope, local);
    let sandbox_posture = (
        test_sandbox_mode.as_str(),
        test_network,
        test_cfg.strict_ro_workspace,
    );

    let mut historical_durations = load_test_durations(&layout.engine_dir);
    let mut durations_dirty = false;
    let test_units = ordered_test_units(
        graph,
        plan.args.sequential,
        |unit| compiled_test_bytes(graph, layout, unit),
        &historical_durations,
    );
    let mut summary = TestSummary {
        suites_pruned: graph.pruned_suite_ids.len(),
        ..TestSummary::default()
    };
    for pruned_id in &graph.pruned_suite_ids {
        let kind = if pruned_id.ends_with("::doctest") {
            "doctest"
        } else {
            "bin_test"
        };
        summary.suite_reports.push(TestSuiteReport {
            suite: pruned_id.clone(),
            kind: kind.to_string(),
            status: "pruned".to_string(),
            cache_status: "off".to_string(),
            withheld_reason: None,
            read_patch_status: "off".to_string(),
            read_patch_entries: 0,
            impure_samples: Vec::new(),
            test_key: None,
            flaky: false,
            quarantined: false,
            passed: 0,
            failed: 0,
            ignored: 0,
        });
    }
    if test_units.is_empty() && graph.doctests.is_empty() {
        if let Some(profile) = &plan.test_policy.capability_profile {
            summary.capabilities_runtime = Some(CapabilityRuntimeSummary {
                profile: profile.name.clone(),
                enforced_fs_ro: false,
                enforced_net_closed: false,
                enforced_env_strict: test_cfg.env_isolation == xqua_home::TestEnvIsolation::Strict,
                virtual_clock_ms: profile.virtual_clock_ms,
                enforcement: "off".to_string(),
            });
        }
        return Ok(TestRunOutcome {
            exit: 0,
            state: "exited",
            summary,
            diagnostics: Vec::new(),
            fallback_stderr: String::new(),
            notes: Vec::new(),
            why_rerun: Vec::new(),
            observed_read_patch_backend: None,
            test_cache_roots: None,
            witness_cap_exceeded: false,
            remote_stats,
        });
    }

    summary.sandbox = xqua_os::predict_status(&SandboxPolicy {
        mode: test_sandbox_mode.os_mode().unwrap_or(SandboxMode::Off),
        network: test_network,
        ..SandboxPolicy::default()
    })
    .map(|status| status.label())
    .unwrap_or_default();
    if let Some(profile) = &plan.test_policy.capability_profile {
        let enforced = xqua_os::is_enforced_sandbox_label(&summary.sandbox);
        let enforcement = if test_sandbox_mode == TestSandboxMode::Off {
            "off"
        } else if enforced {
            "enforced"
        } else {
            "degraded"
        };
        summary.capabilities_runtime = Some(CapabilityRuntimeSummary {
            profile: profile.name.clone(),
            enforced_fs_ro: test_cfg.strict_ro_workspace && posture.confines() && enforced,
            enforced_net_closed: !test_network && posture.confines() && enforced,
            enforced_env_strict: test_cfg.env_isolation == xqua_home::TestEnvIsolation::Strict,
            virtual_clock_ms: profile.virtual_clock_ms,
            enforcement: enforcement.to_string(),
        });
    }

    let open_network_label = (!is_gate && test_network).then(|| summary.sandbox.clone());
    let open_network_label = open_network_label.as_deref();
    let mut sandbox_notes = if is_gate {
        Vec::new()
    } else {
        let mut notes = posture.refusals(&test_cfg.repo);
        notes.extend(posture.open_network_note(&home.path("config.toml")));
        notes
    };

    let now_ms = host.clock.wall_ms();
    let ws_key = quarantine::workspace_key(host, &plan.inputs.workspace_root);
    let mut ledger = quarantine::load_ledger_readonly(host, home, &ws_key)?
        .unwrap_or_else(|| FlakeLedger::empty(ws_key.clone()));
    let mut ledger_dirty = ledger.expire_ttl(now_ms);
    let mut ledger_ops: Vec<LedgerOp> = Vec::new();

    let needs_tmp =
        !graph.doctests.is_empty() || test_units.iter().any(|&u| graph.is_integration_test(u));
    let tmp = plan.target_dir().join("tmp");
    let local_files = LocalFiles::of(plan, layout, outs, &tmp, local_units);
    if needs_tmp {
        xqua_bridge::validate_target_dir_chain(
            plan.containment_root(),
            plan.target_dir(),
            &tmp,
            true,
        )?;
    }
    let tmp_ready = Mutex::new(false);
    let cargo_bin = rustc_args::cargo_exe(plan).map(PathBuf::from);
    let workers = effective_workers(plan.jobs, plan.args.sequential, test_units.len());

    let global_no_cache_reason = if plan.args.no_test_cache {
        Some(("test_no_cache_flag", "no_test_cache_flag".to_string()))
    } else if is_gate && plan.test_policy.gate_test_cache == GateTestCacheMode::Off {
        Some(("test_no_cache_flag", "gate_test_cache_off".to_string()))
    } else if test_cfg.cache == TestCacheMode::Off {
        Some(("test_no_cache_flag", "test_cache_off".to_string()))
    } else if plan.args.rerun_flaky {
        Some(("test_no_cache_flag", "rerun_flaky".to_string()))
    } else if effective_rp_mode == ReadPatchMode::Off {
        Some(("test_read_patch_unsupported", "readpatch_off".to_string()))
    } else if confined_candidate && !test_cfg.strict_ro_workspace {
        Some((
            "test_confined_requires_ro_workspace",
            "confined_requires_strict_ro_workspace".to_string(),
        ))
    } else if confined_candidate && external_path_deps {
        Some((
            "test_confined_external_path_dep",
            "confined_external_path_dep".to_string(),
        ))
    } else {
        None
    };

    let external_pkgs = external_pkg_dirs(plan);
    let machine_ro = test_access::Machine {
        env: &plan.user_env,
        workspace_root: &plan.inputs.workspace_root,
        xqua_home: home.root(),
    }
    .readable(host, test_network);
    let mut suites = Vec::with_capacity(test_units.len());
    for unit in test_units {
        let Some(exe) = rustc_args::artifacts(graph, layout, unit).link else {
            return Err(Error::invariant(
                "engine.test_io",
                format!("missing compiled binary for {}", graph.label(unit)),
            ));
        };
        let suite_id = suite_id_for_unit(graph, unit);
        let quarantined =
            ledger.is_quarantined(&suite_id, &plan.test_policy.pinned_quarantine, now_ms);
        if is_gate
            && quarantined
            && !plan.test_policy.gate_allow_quarantined
            && !plan.args.rerun_flaky
        {
            return Err(Error::operational(
                "gate.quarantined_test",
                format!(
                    "gate forbids quarantined suite `{suite_id}` (set allow_quarantined = true to permit)"
                ),
            ));
        }
        let suspected = ledger.is_suspected(&suite_id);
        let u = &graph.units[unit];
        let pkg_manifest = &graph.packages[u.key.pkg].manifest;
        let is_it = graph.is_integration_test(unit);
        let own_run = graph.own_run(unit);
        let out_dir = own_run.and_then(|r| outs.get(r).map(PathBuf::as_path));
        let own_directive_envs = own_run
            .and_then(|r| runs.get(r).and_then(|o| o.as_ref()))
            .map(|d| d.envs.as_slice())
            .unwrap_or(&[]);
        let bin_exes = if is_it {
            rustc_args::bin_exes_map(plan, pkg_manifest, &u.key.features)
        } else {
            BTreeMap::new()
        };
        let plugin_search_dirs: Vec<PathBuf> =
            rustc_args::plugin_search_paths(plan, layout, &map.plugins[unit], runs, false)
                .into_iter()
                .map(PathBuf::from)
                .collect();
        // Stands for the temp directory, which every execution makes anew.
        let placeholder_scratch = home.path("build/scratch");
        let mut base_env = rustc_args::resolve_test_env(
            plan,
            layout,
            u.key.pkg,
            &graph.crate_name(unit),
            own_run,
            &map.plugins[unit],
            runs,
            outs,
            &u.key.features,
            is_it,
            Some(&placeholder_scratch),
        );
        if posture.confines() {
            confine_home(
                host,
                plan,
                &mut base_env,
                own_directive_envs,
                &placeholder_scratch,
            );
        }
        let target_label = target_label_for_unit(graph, unit);
        let target_exact_key = match u.key.target {
            Target::LibTest => Some((
                pkg_manifest.name.clone(),
                "lib".to_string(),
                pkg_manifest.name.clone(),
            )),
            Target::BinTest(i) => Some((
                pkg_manifest.name.clone(),
                "bin".to_string(),
                pkg_manifest.bins[i].name.clone(),
            )),
            Target::Test(i) => Some((
                pkg_manifest.name.clone(),
                "test".to_string(),
                pkg_manifest.tests[i].name.clone(),
            )),
            _ => None,
        };
        let mut effective_test_args = plan.args.test_args.clone();
        if plan.args.test_name.is_none()
            && effective_test_args.is_empty()
            && let Some(ref key) = target_exact_key
            && let Some(exact_tests) = plan.args.per_target_tests.get(key)
            && !exact_tests.is_empty()
        {
            effective_test_args.push("--exact".to_string());
            effective_test_args.extend(exact_tests.iter().cloned());
        }
        let eff_confinement =
            confined_enabled.then(|| resolve_effective_confinement(test_cfg.confinement, is_it));
        let confinement_tag = eff_confinement.map(|mode| {
            confined_key_tag(
                mode,
                &plan.inputs.workspace_root,
                &pkg_manifest.dir,
                &expanded_test_inputs,
            )
        });
        let mut suite_key = test_cache::compute_bin_test_key(
            &BinTestKeyInputs {
                target: &plan.target,
                package_name: &pkg_manifest.name,
                target_label: &target_label,
                exe: &exe,
                bin_exes: &bin_exes,
                plugin_search_dirs: &plugin_search_dirs,
                out_dir,
                own_directive_envs,
                test_name: plan.args.test_name.as_deref(),
                test_args: &effective_test_args,
                workers,
                env_exec: &base_env.exec,
                tokens,
                pkg_dir: &pkg_manifest.dir,
                scratch_dir: &placeholder_scratch,
                cargo_exe: cargo_bin.as_deref(),
                isolation_mode: base_env.isolation_mode,
                env_allowlist: &test_cfg.env_allowlist,
                sandbox_posture,
                replay_scope: suite_replay_scope(local_units[unit]),
                confinement_tag: confinement_tag.as_deref(),
            },
            stat,
        )?;
        separate_untracked_records(&mut suite_key, &external_pkgs);
        suite_key.accepts_local = local_files.is_some();
        let tracked_external_ro = staged_sibling_bins(plan, layout, &bin_exes);
        let allowed_external_ro = build_allowed_external_ro(
            plan,
            layout,
            &exe,
            out_dir,
            outs,
            &bin_exes,
            &tracked_external_ro,
            &plugin_search_dirs,
            &tmp,
            test_network,
        );
        let (sandbox_policy, confined) = if let Some(mode) = eff_confinement {
            let mut engine_overrides = vec![
                exe.clone(),
                layout.target_deps.clone(),
                layout.host_deps.clone(),
            ];
            if let Some(parent) = exe.parent() {
                engine_overrides.push(parent.to_path_buf());
            }
            if let Some(out) = out_dir {
                engine_overrides.push(out.to_path_buf());
            }
            engine_overrides.extend(bin_exe_roots(plan, &bin_exes));
            engine_overrides.extend(tracked_external_ro.iter().cloned());
            engine_overrides.extend(plugin_search_dirs.iter().cloned());
            let mut manifest_roots = confined_manifest_roots(
                mode,
                &plan.inputs.workspace_root,
                &pkg_manifest.dir,
                &expanded_test_inputs,
                &external_pkgs,
            );
            for path in &tracked_external_ro {
                if !manifest_roots.contains(path) {
                    manifest_roots.push(path.clone());
                }
            }
            let policy = build_confined_sandbox_policy(
                &plan.inputs.workspace_root,
                &pkg_manifest.dir,
                plan.target_dir(),
                mode,
                test_sandbox_mode,
                &allowed_external_ro,
                &engine_overrides,
                &expanded_test_inputs,
                &tmp,
            )?;
            (
                Some(policy),
                Some(ConfinedManifestConfig {
                    manifest_roots,
                    excludes: vec![tmp.clone(), plan.target_dir().to_path_buf()],
                }),
            )
        } else {
            (
                build_test_sandbox_policy(
                    &plan.inputs.workspace_root,
                    test_sandbox_mode,
                    test_network,
                    test_cfg.strict_ro_workspace,
                    &allowed_external_ro,
                    &machine_ro,
                    &tmp,
                ),
                None,
            )
        };
        let sandbox_policy = hold_roots(sandbox_policy, held_roots);
        let header = format_suite_header(plan, unit, &exe);
        let mut argv = vec![exe.to_string_lossy().into_owned()];
        if let Some(name) = &plan.args.test_name {
            argv.push(name.clone());
        }
        argv.extend(effective_test_args.iter().cloned());
        let workdir = pkg_manifest.dir.clone();
        let no_cache_reason = global_no_cache_reason.clone().or_else(|| {
            if quarantined {
                Some(("test_quarantined", "quarantined".to_string()))
            } else if suspected {
                Some(("test_flaky", "suspected_flaky".to_string()))
            } else if !base_env.env_isolated {
                Some(("test_env_unisolated", "env_unisolated".to_string()))
            } else {
                None
            }
        });
        let cache_eligible = no_cache_reason.is_none();
        suites.push(SuiteSpec {
            unit,
            suite_id,
            unit_label: graph.label(unit),
            exe,
            header,
            workdir,
            argv,
            env: base_env,
            suite_key,
            allowed_external_ro,
            tracked_external_ro,
            sandbox_policy,
            confined,
            quarantined,
            suspected,
            cache_eligible,
            no_cache_reason,
            integration: is_it,
        });
    }

    let rustdoc_tool = if !graph.doctests.is_empty() {
        Some(tool_at(
            "rustdoc",
            &plan.rustdoc,
            plan.inputs.toolchain.identity.id.clone(),
        )?)
    } else {
        None
    };

    let mut doctests = Vec::with_capacity(graph.doctests.len());
    for (dt_idx, dt) in graph.doctests.iter().enumerate() {
        let pkg_manifest = &graph.packages[dt.pkg].manifest;
        let suite_id = format!("{}::doctest", pkg_manifest.name);
        let quarantined =
            ledger.is_quarantined(&suite_id, &plan.test_policy.pinned_quarantine, now_ms);
        if is_gate
            && quarantined
            && !plan.test_policy.gate_allow_quarantined
            && !plan.args.rerun_flaky
        {
            return Err(Error::operational(
                "gate.quarantined_test",
                format!(
                    "gate forbids quarantined suite `{suite_id}` (set allow_quarantined = true to permit)"
                ),
            ));
        }
        let suspected = ledger.is_suspected(&suite_id);
        let own_run = graph.own_run(dt.lib_unit);
        let out_dir = own_run.and_then(|r| outs.get(r).map(PathBuf::as_path));
        let own_directive_envs = own_run
            .and_then(|r| runs.get(r).and_then(|o| o.as_ref()))
            .map(|d| d.envs.as_slice())
            .unwrap_or(&[]);
        let plugin_search_dirs: Vec<PathBuf> =
            rustc_args::plugin_search_paths(plan, layout, &dt.plugins, runs, false)
                .into_iter()
                .map(PathBuf::from)
                .collect();
        // Stands for the temp directory, which every execution makes anew.
        let placeholder_scratch = home.path("build/scratch");
        let (inv, mut base_env, rustdoc_flags) = rustc_args::rustdoc_invocation_with_env(
            plan,
            layout,
            dt,
            runs,
            outs,
            Some(&placeholder_scratch),
        );
        if posture.confines() {
            confine_home(
                host,
                plan,
                &mut base_env,
                own_directive_envs,
                &placeholder_scratch,
            );
        }
        let deps = dt.deps.iter().map(|dep| dep.unit);
        let runs_read = dt.to_link.iter().chain(&dt.plugins).copied();
        let local = deps
            .chain(runs_read)
            .chain([dt.lib_unit])
            .any(|unit| local_units[unit]);
        let mut extern_digests = BTreeMap::new();
        if let Some(key) = unit_keys.get(dt.lib_unit) {
            extern_digests.insert(dt.crate_name.clone(), key.clone());
        }
        for dep in &dt.deps {
            if let Some(name) = &dep.extern_name
                && let Some(key) = unit_keys.get(dep.unit)
            {
                extern_digests.insert(name.clone(), key.clone());
            }
        }
        let eff_confinement =
            confined_enabled.then(|| resolve_effective_confinement(test_cfg.confinement, false));
        let confinement_tag = eff_confinement.map(|mode| {
            confined_key_tag(
                mode,
                &plan.inputs.workspace_root,
                &pkg_manifest.dir,
                &expanded_test_inputs,
            )
        });
        let mut suite_key = test_cache::compute_doctest_key(
            &DoctestKeyInputs {
                target: &plan.target,
                package_name: &pkg_manifest.name,
                crate_name: &dt.crate_name,
                lib_unit_key: unit_keys.get(dt.lib_unit).map(String::as_str).unwrap_or(""),
                rustdoc: rustdoc_tool.as_ref().expect("rustdoc_tool"),
                extern_digests: &extern_digests,
                rustdoc_flags: &rustdoc_flags,
                plugin_search_dirs: &plugin_search_dirs,
                out_dir,
                own_directive_envs,
                test_name: plan.args.test_name.as_deref(),
                test_args: &plan.args.test_args,
                workers: 1,
                env_exec: &base_env.exec,
                tokens,
                pkg_dir: &pkg_manifest.dir,
                scratch_dir: &placeholder_scratch,
                cargo_exe: cargo_bin.as_deref(),
                isolation_mode: base_env.isolation_mode,
                env_allowlist: &test_cfg.env_allowlist,
                sandbox_posture,
                replay_scope: suite_replay_scope(local),
                confinement_tag: confinement_tag.as_deref(),
            },
            stat,
        )?;
        separate_untracked_records(&mut suite_key, &external_pkgs);
        suite_key.accepts_local = local_files.is_some();
        let tracked_external_ro = staged_sibling_bins(plan, layout, &BTreeMap::new());
        let allowed_external_ro = build_allowed_external_ro(
            plan,
            layout,
            &plan.rustdoc,
            out_dir,
            outs,
            &BTreeMap::new(),
            &tracked_external_ro,
            &plugin_search_dirs,
            &tmp,
            test_network,
        );
        let (sandbox_policy, confined) = if let Some(mode) = eff_confinement {
            let mut engine_overrides = vec![layout.target_deps.clone(), layout.host_deps.clone()];
            if let Some(out) = out_dir {
                engine_overrides.push(out.to_path_buf());
            }
            engine_overrides.extend(tracked_external_ro.iter().cloned());
            engine_overrides.extend(plugin_search_dirs.iter().cloned());
            let mut manifest_roots = confined_manifest_roots(
                mode,
                &plan.inputs.workspace_root,
                &pkg_manifest.dir,
                &expanded_test_inputs,
                &external_pkgs,
            );
            for path in &tracked_external_ro {
                if !manifest_roots.contains(path) {
                    manifest_roots.push(path.clone());
                }
            }
            let policy = build_confined_sandbox_policy(
                &plan.inputs.workspace_root,
                &pkg_manifest.dir,
                plan.target_dir(),
                mode,
                test_sandbox_mode,
                &allowed_external_ro,
                &engine_overrides,
                &expanded_test_inputs,
                &tmp,
            )?;
            (
                Some(policy),
                Some(ConfinedManifestConfig {
                    manifest_roots,
                    excludes: vec![tmp.clone(), plan.target_dir().to_path_buf()],
                }),
            )
        } else {
            (
                build_test_sandbox_policy(
                    &plan.inputs.workspace_root,
                    test_sandbox_mode,
                    test_network,
                    test_cfg.strict_ro_workspace,
                    &allowed_external_ro,
                    &machine_ro,
                    &tmp,
                ),
                None,
            )
        };
        let sandbox_policy = hold_roots(sandbox_policy, held_roots);
        let no_cache_reason = global_no_cache_reason.clone().or_else(|| {
            if quarantined {
                Some(("test_quarantined", "quarantined".to_string()))
            } else if suspected {
                Some(("test_flaky", "suspected_flaky".to_string()))
            } else if !base_env.env_isolated {
                Some(("test_env_unisolated", "env_unisolated".to_string()))
            } else {
                None
            }
        });
        let cache_eligible = no_cache_reason.is_none();
        let unit_label = format!("{} {} (doctest)", pkg_manifest.name, pkg_manifest.version);
        doctests.push(DoctestSpec {
            dt_idx,
            suite_id,
            unit_label,
            crate_name: dt.crate_name.clone(),
            program: inv.program,
            argv: inv.argv,
            workdir: inv.cwd,
            env: base_env,
            suite_key,
            allowed_external_ro,
            tracked_external_ro,
            sandbox_policy,
            confined,
            quarantined,
            suspected,
            cache_eligible,
            no_cache_reason,
        });
    }

    let confined_suites = xqua_os::is_enforced_sandbox_label(&summary.sandbox)
        && suites
            .iter()
            .map(|spec| &spec.sandbox_policy)
            .chain(doctests.iter().map(|spec| &spec.sandbox_policy))
            .any(Option::is_some);
    let mut suites_own_loopback = None;
    let mut failure: Option<(i32, &'static str)> = None;
    let mut stopped = false;
    // Suites and doctests that end without a result, and how.
    let mut no_result: Vec<(&str, &str)> = Vec::new();
    let mut diagnostics = Vec::new();
    let mut fallback_stderr = String::new();
    let mut notes = Vec::new();
    let mut why_rerun = Vec::new();
    let mut observed_read_patch_backend: Option<String> = None;
    let mut root_records = BTreeSet::new();
    let mut root_blobs = BTreeSet::new();
    let stat_mutex = Mutex::new(stat);

    let flake_retries = if test_cfg.flake_detect != FlakeDetectMode::Off {
        test_cfg.effective_flake_retries()
    } else {
        0
    };

    if !suites.is_empty() {
        let mut slot_results: Vec<Option<SuiteSlotResult>> = suites
            .iter()
            .map(|spec| pre_results.remove(&spec.unit))
            .collect();
        let mut par_user_terminated = false;
        let mut par_cancelled = false;

        if workers == 1 {
            let _bridge = SignalBridge::new(cancel);
            for (suite_idx, spec) in suites.iter().enumerate() {
                if let Some(existing) = slot_results[suite_idx].as_ref() {
                    match existing {
                        SuiteSlotResult::Cancelled => {}
                        SuiteSlotResult::ReplayedLocal { stdout, stderr, .. }
                        | SuiteSlotResult::ReplayedRemote { stdout, stderr, .. } => {
                            flush_replayed_output(&spec.header, stdout, stderr, json_output);
                        }
                        SuiteSlotResult::Executed(cap) => {
                            let parsed = parse_test_output(&cap.outcome.stdout);
                            flush_suite_output(
                                &spec.header,
                                &cap.outcome,
                                &parsed.failing,
                                json_output,
                            );
                        }
                    }
                    continue;
                }
                if check_cancel(cancel) {
                    par_cancelled = true;
                    stopped = true;
                    break;
                }
                let lookup = if spec.cache_eligible {
                    lookup_cas_or_kept(
                        cas,
                        remote,
                        &layout.engine_dir,
                        &spec.suite_id,
                        &plan.inputs.workspace_root,
                        &stat_mutex,
                        &spec.suite_key,
                        is_gate,
                        test_sandbox_mode,
                        allow_confined,
                        open_network_label,
                    )?
                } else {
                    CacheLookup::Miss {
                        stale_reason: None,
                        remote_warning: None,
                    }
                };
                let slot_res = match lookup {
                    CacheLookup::HitLocal {
                        record,
                        stdout,
                        stderr,
                    } => {
                        flush_replayed_output(&spec.header, &stdout, &stderr, json_output);
                        SuiteSlotResult::ReplayedLocal {
                            record,
                            stdout,
                            stderr,
                        }
                    }
                    CacheLookup::HitRemote {
                        record,
                        stdout,
                        stderr,
                        read_patch_bytes,
                        bytes_down,
                    } => {
                        flush_replayed_output(&spec.header, &stdout, &stderr, json_output);
                        SuiteSlotResult::ReplayedRemote {
                            record,
                            stdout,
                            stderr,
                            read_patch_bytes,
                            bytes_down,
                        }
                    }
                    CacheLookup::Miss {
                        stale_reason,
                        remote_warning,
                    } => {
                        if !spec.header.is_empty() {
                            eprintln!("{}", spec.header);
                        }
                        let mut cap = execute_suite_traced(
                            host,
                            home,
                            plan,
                            sched,
                            cancel,
                            &tmp,
                            needs_tmp,
                            &tmp_ready,
                            &spec.exe,
                            &spec.argv,
                            &spec.workdir,
                            &spec.env,
                            spec.sandbox_policy.clone(),
                            effective_rp_mode,
                            spec.confined.is_some(),
                            Box::new(TestSink { json_output }),
                        )?;
                        cap.stale_reason = stale_reason;
                        cap.remote_warning = remote_warning;
                        if cap.outcome.outcome == ProcessOutcome::Cancelled {
                            SuiteSlotResult::Cancelled
                        } else {
                            SuiteSlotResult::Executed(Box::new(cap))
                        }
                    }
                };
                let will_retry = flake_retries > 0
                    && matches!(
                        &slot_res,
                        SuiteSlotResult::Executed(cap)
                            if matches!(cap.outcome.outcome, ProcessOutcome::Exited { exit } if exit != 0)
                    );
                let should_stop = matches!(slot_res, SuiteSlotResult::Cancelled)
                    || (!plan.args.no_fail_fast
                        && !will_retry
                        && matches!(
                            &slot_res,
                            SuiteSlotResult::Executed(cap)
                                if map_failure(cap.outcome.outcome).is_some()
                                    && !(spec.quarantined
                                        && !plan.args.rerun_flaky
                                        && !is_gate
                                        && test_cfg.quarantine_mode == QuarantineMode::Warn)
                        ));
                slot_results[suite_idx] = Some(slot_res);
                if should_stop {
                    if matches!(slot_results[suite_idx], Some(SuiteSlotResult::Cancelled)) {
                        par_cancelled = true;
                    }
                    stopped = true;
                    break;
                }
            }
        } else {
            let (user_term, cancelled, par_stopped) = run_parallel_suites(
                host,
                home,
                plan,
                &layout.engine_dir,
                cas,
                remote,
                sched,
                cancel,
                &suites,
                workers,
                flake_retries,
                json_output,
                is_gate,
                test_sandbox_mode,
                allow_confined,
                open_network_label,
                effective_rp_mode,
                test_cfg.quarantine_mode,
                &tmp,
                needs_tmp,
                &tmp_ready,
                &stat_mutex,
                &mut slot_results,
            )?;
            par_user_terminated = user_term;
            par_cancelled = cancelled;
            stopped = par_stopped;
        }

        // Coordinator post-join pass in deterministic suite_idx order:
        // process replays, persist remote hits & clean local records, run flake retries.
        let mut saw_cancelled = false;
        for (suite_idx, spec) in suites.iter().enumerate() {
            let Some(slot_res) = slot_results[suite_idx].take() else {
                no_result.push((&spec.suite_id, "not started"));
                continue;
            };
            match slot_res {
                SuiteSlotResult::Cancelled => {
                    no_result.push((&spec.suite_id, "stopped"));
                    saw_cancelled = true;
                    stopped = true;
                }
                SuiteSlotResult::ReplayedLocal { record, .. } => {
                    if observed_read_patch_backend.is_none() {
                        observed_read_patch_backend = Some(record.read_patch_backend.clone());
                    }
                    let is_confined_hit = record.read_patch_status == "confined";
                    summary.suites += 1;
                    if is_confined_hit {
                        summary.suites_replayed_confined += 1;
                    } else {
                        summary.suites_replayed += 1;
                    }
                    summary.passed += record.passed;
                    summary.ignored += record.ignored;
                    record_cache_root(&record, &mut root_records, &mut root_blobs);
                    summary.suite_reports.push(TestSuiteReport {
                        suite: spec.suite_id.clone(),
                        kind: "bin_test".to_string(),
                        status: if is_confined_hit {
                            "replayed_confined".to_string()
                        } else {
                            "replayed_verified".to_string()
                        },
                        cache_status: "replayed_local".to_string(),
                        withheld_reason: None,
                        read_patch_status: record.read_patch_status,
                        read_patch_entries: record.read_patch_entries,
                        impure_samples: Vec::new(),
                        test_key: Some(spec.suite_key.key.clone()),
                        flaky: false,
                        quarantined: false,
                        passed: record.passed,
                        failed: 0,
                        ignored: record.ignored,
                    });
                }
                SuiteSlotResult::ReplayedRemote {
                    record,
                    stdout,
                    stderr,
                    read_patch_bytes,
                    bytes_down,
                } => {
                    ensure_tmp_and_barrier(host, plan, &tmp, false, &tmp_ready)?;
                    test_cache::store_local_record(
                        cas,
                        &record,
                        &read_patch_bytes,
                        &stdout,
                        &stderr,
                    )?;
                    if let Some(r) = remote {
                        r.record_hit(bytes_down);
                    }
                    if let Some(rs) = remote_stats.as_mut() {
                        rs.hits += 1;
                        rs.bytes_down = rs.bytes_down.saturating_add(bytes_down);
                    }
                    if observed_read_patch_backend.is_none() {
                        observed_read_patch_backend = Some(record.read_patch_backend.clone());
                    }
                    let is_confined_hit = record.read_patch_status == "confined";
                    summary.suites += 1;
                    if is_confined_hit {
                        summary.suites_replayed_confined += 1;
                    } else {
                        summary.suites_replayed += 1;
                    }
                    summary.passed += record.passed;
                    summary.ignored += record.ignored;
                    record_cache_root(&record, &mut root_records, &mut root_blobs);
                    summary.suite_reports.push(TestSuiteReport {
                        suite: spec.suite_id.clone(),
                        kind: "bin_test".to_string(),
                        status: if is_confined_hit {
                            "replayed_confined".to_string()
                        } else {
                            "replayed_verified".to_string()
                        },
                        cache_status: "replayed_remote".to_string(),
                        withheld_reason: None,
                        read_patch_status: record.read_patch_status,
                        read_patch_entries: record.read_patch_entries,
                        impure_samples: Vec::new(),
                        test_key: Some(spec.suite_key.key.clone()),
                        flaky: false,
                        quarantined: false,
                        passed: record.passed,
                        failed: 0,
                        ignored: record.ignored,
                    });
                }
                SuiteSlotResult::Executed(mut cap) => {
                    if let Some((code, msg)) = cap.remote_warning.take() {
                        if let Some(r) = remote {
                            r.record_warning(&code, &msg);
                        }
                        if let Some(rs) = remote_stats.as_mut() {
                            rs.errors += 1;
                        }
                        notes.push(Note {
                            kind: "remote.warning",
                            data: json!({ "code": code, "message": msg }),
                        });
                    }

                    let mut parsed = parse_test_output(&cap.outcome.stdout);
                    if workers == 1 {
                        if cap.outcome.stdout_truncated || cap.outcome.stderr_truncated {
                            eprintln!(
                                "note: suite output truncated at budget.output_bytes; re-run with --sequential for untruncated streaming"
                            );
                        }
                        if map_failure(cap.outcome.outcome).is_some() && !parsed.failing.is_empty()
                        {
                            eprintln!(
                                "error: test failed, failing tests: {}",
                                parsed.failing.join(", ")
                            );
                        }
                    }

                    let initial_failed_meta = map_failure(cap.outcome.outcome);
                    let mut flaky = false;

                    if let Some((_, _, _)) = initial_failed_meta {
                        let can_retry =
                            matches!(cap.outcome.outcome, ProcessOutcome::Exited { .. })
                                && flake_retries > 0
                                && !cancel.is_cancelled();
                        if can_retry {
                            for attempt in 0..flake_retries {
                                if check_cancel(cancel) {
                                    failure.get_or_insert((130, "cancelled"));
                                    stopped = true;
                                    break;
                                }
                                let retry_cap = execute_suite_traced(
                                    host,
                                    home,
                                    plan,
                                    sched,
                                    cancel,
                                    &tmp,
                                    needs_tmp,
                                    &tmp_ready,
                                    &spec.exe,
                                    &spec.argv,
                                    &spec.workdir,
                                    &spec.env,
                                    spec.sandbox_policy.clone(),
                                    effective_rp_mode,
                                    spec.confined.is_some(),
                                    Box::new(NullSink),
                                )?;
                                if retry_cap.outcome.outcome == ProcessOutcome::Cancelled {
                                    failure.get_or_insert((130, "cancelled"));
                                    stopped = true;
                                    break;
                                }
                                suites_own_loopback = and_own_loopback(
                                    suites_own_loopback,
                                    &retry_cap.sandbox_status,
                                );
                                if matches!(
                                    retry_cap.outcome.outcome,
                                    ProcessOutcome::Exited { exit: 0 }
                                ) {
                                    flaky = true;
                                    let failing_names = parsed.failing.clone();
                                    eprintln!(
                                        "warning: flaky test suite `{}` passed on retry {} (uncached)",
                                        spec.suite_id,
                                        attempt + 1
                                    );
                                    notes.push(Note {
                                        kind: "test.flaky_detected",
                                        data: json!({
                                            "suite": spec.suite_id,
                                            "attempts": attempt + 2,
                                            "failing_tests": failing_names,
                                        }),
                                    });
                                    ledger_ops.push(LedgerOp::FlakyPass {
                                        suite_id: spec.suite_id.clone(),
                                        test_key: spec.suite_key.key.clone(),
                                        failing_tests: failing_names,
                                    });
                                    ledger_dirty = true;
                                    break;
                                }
                            }
                        }
                    } else if plan.args.rerun_flaky
                        && (spec.quarantined || spec.suspected)
                        && !plan.test_policy.pinned_quarantine.contains(&spec.suite_id)
                    {
                        ledger_ops.push(LedgerOp::RerunFlakyCleanPass {
                            suite_id: spec.suite_id.clone(),
                            test_key: spec.suite_key.key.clone(),
                        });
                        ledger_dirty = true;
                    }

                    if initial_failed_meta.is_some() && !flaky && !is_gate {
                        let real_home = spec.env.own_home.as_ref().map(|own| own.real.as_path());
                        add_sandbox_notes(
                            &mut sandbox_notes,
                            host,
                            home,
                            &posture,
                            test_cfg,
                            real_home,
                            &cap,
                        );
                    }
                    let evaluated = evaluate_executed_capture(
                        host,
                        plan,
                        home,
                        "bin_test",
                        &spec.unit_label,
                        &spec.suite_key,
                        &spec.allowed_external_ro,
                        &spec.tracked_external_ro,
                        &tmp,
                        spec.confined.as_ref(),
                        spec.env.env_isolated,
                        spec.quarantined,
                        flaky,
                        spec.no_cache_reason.clone(),
                        &posture,
                        test_cfg.cache,
                        effective_rp_mode,
                        &parsed,
                        &cap,
                        local_files.as_ref(),
                        &stat_mutex,
                    )?;
                    historical_durations
                        .insert(spec.suite_id.clone(), cap.outcome.duration_ms.max(1));
                    durations_dirty = true;
                    if observed_read_patch_backend.is_none()
                        && evaluated.read_patch_backend != "off"
                    {
                        observed_read_patch_backend = Some(evaluated.read_patch_backend.clone());
                    }

                    summary.suites += 1;
                    summary.suites_executed += 1;
                    suites_own_loopback =
                        and_own_loopback(suites_own_loopback, &cap.sandbox_status);
                    summary.passed += parsed.passed;
                    summary.failed += parsed.failed;
                    summary.ignored += parsed.ignored;
                    if spec.quarantined {
                        summary.suites_quarantined += 1;
                    }
                    if flaky {
                        summary.flaky_suites += 1;
                    }
                    if evaluated.cache_status == "withheld" {
                        summary.cache_withheld += 1;
                    }

                    let warn_lenient = spec.quarantined
                        && !plan.args.rerun_flaky
                        && !is_gate
                        && test_cfg.quarantine_mode == QuarantineMode::Warn;

                    if let Some((exit_code, state_name, _)) = initial_failed_meta {
                        if warn_lenient {
                            summary.quarantined_failed += 1;
                            eprintln!(
                                "warning: quarantined suite `{}` failed (uncached, unverified)",
                                spec.suite_id
                            );
                        } else {
                            collect_suite_failure_diagnostics(
                                &plan.inputs.workspace_root,
                                &spec.unit_label,
                                Some(spec.unit_label.clone()),
                                &cap.outcome,
                                &mut diagnostics,
                                &mut fallback_stderr,
                            );
                            failure.get_or_insert((exit_code, state_name));
                            if !plan.args.no_fail_fast {
                                stopped = true;
                            }
                        }
                    }

                    if let (Some(record), Some(rp_bytes)) =
                        (&evaluated.record, &evaluated.read_patch_bytes)
                    {
                        ensure_tmp_and_barrier(host, plan, &tmp, false, &tmp_ready)?;
                        test_cache::store_local_record(
                            cas,
                            record,
                            rp_bytes,
                            &cap.outcome.stdout,
                            &cap.outcome.stderr,
                        )?;
                        let _ = crate::test_kept::store(
                            &layout.engine_dir,
                            &spec.suite_id,
                            record,
                            rp_bytes,
                            &cap.outcome.stdout,
                            &cap.outcome.stderr,
                            is_gate,
                        );
                        record_cache_root(record, &mut root_records, &mut root_blobs);
                        if let Some(r) = remote
                            && r.can_write()
                            && record.replay_scope == "portable"
                            && record.read_patch_backend != "confined-seatbelt-v1"
                        {
                            match test_cache::push_remote_record(
                                r,
                                record,
                                rp_bytes,
                                &cap.outcome.stdout,
                                &cap.outcome.stderr,
                            ) {
                                Ok(bytes_up) => {
                                    if bytes_up > 0
                                        && let Some(rs) = remote_stats.as_mut()
                                    {
                                        rs.pushes += 1;
                                        rs.bytes_up = rs.bytes_up.saturating_add(bytes_up);
                                    }
                                }
                                Err(err) => {
                                    if r.is_required() {
                                        return Err(err);
                                    }
                                    r.record_warning(&err.code, &err.message);
                                    if let Some(rs) = remote_stats.as_mut() {
                                        rs.errors += 1;
                                    }
                                }
                            }
                        }
                    }

                    if plan.args.why_rerun {
                        why_rerun.push(WhyRerunEntry {
                            unit: spec.suite_id.clone(),
                            reason: evaluated.why_code.to_string(),
                            details: evaluated.why_details.clone(),
                            shared_hit: false,
                        });
                    }

                    summary.suite_reports.push(TestSuiteReport {
                        suite: spec.suite_id.clone(),
                        kind: "bin_test".to_string(),
                        status: if spec.quarantined {
                            "quarantined_executed".to_string()
                        } else {
                            "executed".to_string()
                        },
                        cache_status: evaluated.cache_status.to_string(),
                        withheld_reason: evaluated.withheld_reason,
                        read_patch_status: evaluated.read_patch_status.to_string(),
                        read_patch_entries: evaluated.read_patch_entries,
                        impure_samples: evaluated.impure_samples,
                        test_key: Some(spec.suite_key.key.clone()),
                        flaky,
                        quarantined: spec.quarantined,
                        passed: parsed.passed,
                        failed: parsed.failed,
                        ignored: parsed.ignored,
                    });
                    // Avoid unused mut warning when parsed is read above
                    let _ = &mut parsed;
                }
            }
        }
        if par_user_terminated {
            failure = Some((130, "cancelled"));
        } else if par_cancelled || saw_cancelled {
            failure.get_or_insert((130, "cancelled"));
        }
    }

    let mut doctests_started = 0;
    if !stopped && !doctests.is_empty() {
        let _bridge = SignalBridge::new(cancel);
        for spec in &doctests {
            if check_cancel(cancel) {
                if failure.is_none() {
                    failure = Some((130, "cancelled"));
                }
                break;
            }
            doctests_started += 1;
            let lookup = if spec.cache_eligible {
                lookup_cas_or_kept(
                    cas,
                    remote,
                    &layout.engine_dir,
                    &spec.suite_id,
                    &plan.inputs.workspace_root,
                    &stat_mutex,
                    &spec.suite_key,
                    is_gate,
                    test_sandbox_mode,
                    allow_confined,
                    open_network_label,
                )?
            } else {
                CacheLookup::Miss {
                    stale_reason: None,
                    remote_warning: None,
                }
            };
            match lookup {
                CacheLookup::HitLocal {
                    record,
                    stdout,
                    stderr,
                } => {
                    let header = format!("   Doc-tests {}", spec.crate_name);
                    flush_replayed_output(&header, &stdout, &stderr, json_output);
                    if observed_read_patch_backend.is_none() {
                        observed_read_patch_backend = Some(record.read_patch_backend.clone());
                    }
                    let is_confined_hit = record.read_patch_status == "confined";
                    summary.suites += 1;
                    if is_confined_hit {
                        summary.suites_replayed_confined += 1;
                        summary.doctests_replayed_confined += 1;
                    } else {
                        summary.suites_replayed += 1;
                        summary.doctests_replayed += 1;
                    }
                    summary.doctests_passed += record.passed;
                    record_cache_root(&record, &mut root_records, &mut root_blobs);
                    summary.suite_reports.push(TestSuiteReport {
                        suite: spec.suite_id.clone(),
                        kind: "doctest".to_string(),
                        status: if is_confined_hit {
                            "replayed_confined".to_string()
                        } else {
                            "replayed_verified".to_string()
                        },
                        cache_status: "replayed_local".to_string(),
                        withheld_reason: None,
                        read_patch_status: record.read_patch_status,
                        read_patch_entries: record.read_patch_entries,
                        impure_samples: Vec::new(),
                        test_key: Some(spec.suite_key.key.clone()),
                        flaky: false,
                        quarantined: false,
                        passed: record.passed,
                        failed: 0,
                        ignored: record.ignored,
                    });
                }
                CacheLookup::HitRemote {
                    record,
                    stdout,
                    stderr,
                    read_patch_bytes,
                    bytes_down,
                } => {
                    ensure_tmp_and_barrier(host, plan, &tmp, false, &tmp_ready)?;
                    test_cache::store_local_record(
                        cas,
                        &record,
                        &read_patch_bytes,
                        &stdout,
                        &stderr,
                    )?;
                    if let Some(r) = remote {
                        r.record_hit(bytes_down);
                    }
                    if let Some(rs) = remote_stats.as_mut() {
                        rs.hits += 1;
                        rs.bytes_down = rs.bytes_down.saturating_add(bytes_down);
                    }
                    let header = format!("   Doc-tests {}", spec.crate_name);
                    flush_replayed_output(&header, &stdout, &stderr, json_output);
                    if observed_read_patch_backend.is_none() {
                        observed_read_patch_backend = Some(record.read_patch_backend.clone());
                    }
                    let is_confined_hit = record.read_patch_status == "confined";
                    summary.suites += 1;
                    if is_confined_hit {
                        summary.suites_replayed_confined += 1;
                        summary.doctests_replayed_confined += 1;
                    } else {
                        summary.suites_replayed += 1;
                        summary.doctests_replayed += 1;
                    }
                    summary.doctests_passed += record.passed;
                    record_cache_root(&record, &mut root_records, &mut root_blobs);
                    summary.suite_reports.push(TestSuiteReport {
                        suite: spec.suite_id.clone(),
                        kind: "doctest".to_string(),
                        status: if is_confined_hit {
                            "replayed_confined".to_string()
                        } else {
                            "replayed_verified".to_string()
                        },
                        cache_status: "replayed_remote".to_string(),
                        withheld_reason: None,
                        read_patch_status: record.read_patch_status,
                        read_patch_entries: record.read_patch_entries,
                        impure_samples: Vec::new(),
                        test_key: Some(spec.suite_key.key.clone()),
                        flaky: false,
                        quarantined: false,
                        passed: record.passed,
                        failed: 0,
                        ignored: record.ignored,
                    });
                }
                CacheLookup::Miss {
                    stale_reason,
                    remote_warning,
                } => {
                    if let Some((code, msg)) = remote_warning {
                        if let Some(r) = remote {
                            r.record_warning(&code, &msg);
                        }
                        if let Some(rs) = remote_stats.as_mut() {
                            rs.errors += 1;
                        }
                        notes.push(Note {
                            kind: "remote.warning",
                            data: json!({ "code": code, "message": msg }),
                        });
                    }
                    eprintln!("   Doc-tests {}", spec.crate_name);
                    let mut cap = execute_suite_traced(
                        host,
                        home,
                        plan,
                        sched,
                        cancel,
                        &tmp,
                        needs_tmp,
                        &tmp_ready,
                        &spec.program,
                        &spec.argv,
                        &spec.workdir,
                        &spec.env,
                        spec.sandbox_policy.clone(),
                        effective_rp_mode,
                        spec.confined.is_some(),
                        Box::new(TestSink { json_output }),
                    )?;
                    cap.stale_reason = stale_reason;
                    if cap.outcome.outcome == ProcessOutcome::Cancelled {
                        no_result.push((&spec.suite_id, "stopped"));
                        if failure.is_none() {
                            failure = Some((130, "cancelled"));
                        }
                        break;
                    }
                    let parsed = parse_test_output(&cap.outcome.stdout);
                    let initial_failed_meta = map_failure(cap.outcome.outcome);
                    let mut flaky = false;

                    if initial_failed_meta.is_some() {
                        let can_retry =
                            matches!(cap.outcome.outcome, ProcessOutcome::Exited { .. })
                                && flake_retries > 0
                                && !cancel.is_cancelled();
                        if can_retry {
                            for attempt in 0..flake_retries {
                                if check_cancel(cancel) {
                                    failure.get_or_insert((130, "cancelled"));
                                    stopped = true;
                                    break;
                                }
                                let retry_cap = execute_suite_traced(
                                    host,
                                    home,
                                    plan,
                                    sched,
                                    cancel,
                                    &tmp,
                                    needs_tmp,
                                    &tmp_ready,
                                    &spec.program,
                                    &spec.argv,
                                    &spec.workdir,
                                    &spec.env,
                                    spec.sandbox_policy.clone(),
                                    effective_rp_mode,
                                    spec.confined.is_some(),
                                    Box::new(NullSink),
                                )?;
                                if retry_cap.outcome.outcome == ProcessOutcome::Cancelled {
                                    failure.get_or_insert((130, "cancelled"));
                                    stopped = true;
                                    break;
                                }
                                suites_own_loopback = and_own_loopback(
                                    suites_own_loopback,
                                    &retry_cap.sandbox_status,
                                );
                                if matches!(
                                    retry_cap.outcome.outcome,
                                    ProcessOutcome::Exited { exit: 0 }
                                ) {
                                    flaky = true;
                                    let failing_names = parsed.failing.clone();
                                    eprintln!(
                                        "warning: flaky doctest `{}` passed on retry {} (uncached)",
                                        spec.suite_id,
                                        attempt + 1
                                    );
                                    notes.push(Note {
                                        kind: "test.flaky_detected",
                                        data: json!({
                                            "suite": spec.suite_id,
                                            "attempts": attempt + 2,
                                            "failing_tests": failing_names,
                                        }),
                                    });
                                    ledger_ops.push(LedgerOp::FlakyPass {
                                        suite_id: spec.suite_id.clone(),
                                        test_key: spec.suite_key.key.clone(),
                                        failing_tests: failing_names,
                                    });
                                    ledger_dirty = true;
                                    break;
                                }
                            }
                        }
                    } else if plan.args.rerun_flaky
                        && (spec.quarantined || spec.suspected)
                        && !plan.test_policy.pinned_quarantine.contains(&spec.suite_id)
                    {
                        ledger_ops.push(LedgerOp::RerunFlakyCleanPass {
                            suite_id: spec.suite_id.clone(),
                            test_key: spec.suite_key.key.clone(),
                        });
                        ledger_dirty = true;
                    }

                    if initial_failed_meta.is_some() && !flaky && !is_gate {
                        let real_home = spec.env.own_home.as_ref().map(|own| own.real.as_path());
                        add_sandbox_notes(
                            &mut sandbox_notes,
                            host,
                            home,
                            &posture,
                            test_cfg,
                            real_home,
                            &cap,
                        );
                    }
                    let evaluated = evaluate_executed_capture(
                        host,
                        plan,
                        home,
                        "doctest",
                        &spec.unit_label,
                        &spec.suite_key,
                        &spec.allowed_external_ro,
                        &spec.tracked_external_ro,
                        &tmp,
                        spec.confined.as_ref(),
                        spec.env.env_isolated,
                        spec.quarantined,
                        flaky,
                        spec.no_cache_reason.clone(),
                        &posture,
                        test_cfg.cache,
                        effective_rp_mode,
                        &parsed,
                        &cap,
                        local_files.as_ref(),
                        &stat_mutex,
                    )?;
                    if observed_read_patch_backend.is_none()
                        && evaluated.read_patch_backend != "off"
                    {
                        observed_read_patch_backend = Some(evaluated.read_patch_backend.clone());
                    }

                    summary.suites += 1;
                    summary.suites_executed += 1;
                    suites_own_loopback =
                        and_own_loopback(suites_own_loopback, &cap.sandbox_status);
                    summary.doctests_executed += 1;
                    summary.doctests_passed += parsed.passed;
                    summary.doctests_failed += parsed.failed;
                    if spec.quarantined {
                        summary.suites_quarantined += 1;
                    }
                    if flaky {
                        summary.flaky_suites += 1;
                    }
                    if evaluated.cache_status == "withheld" {
                        summary.cache_withheld += 1;
                    }

                    let warn_lenient = spec.quarantined
                        && !plan.args.rerun_flaky
                        && !is_gate
                        && test_cfg.quarantine_mode == QuarantineMode::Warn;

                    if let Some((exit_code, state_name, _)) = initial_failed_meta {
                        if warn_lenient {
                            summary.quarantined_failed += 1;
                            eprintln!(
                                "warning: quarantined suite `{}` failed (uncached, unverified)",
                                spec.suite_id
                            );
                        } else {
                            collect_suite_failure_diagnostics(
                                &plan.inputs.workspace_root,
                                &spec.unit_label,
                                Some(spec.unit_label.clone()),
                                &cap.outcome,
                                &mut diagnostics,
                                &mut fallback_stderr,
                            );
                            if !parsed.failing.is_empty() {
                                eprintln!(
                                    "error: doctest failed, failing tests: {}",
                                    parsed.failing.join(", ")
                                );
                            }
                            if failure.is_none() {
                                failure = Some((exit_code, state_name));
                            }
                            if !plan.args.no_fail_fast {
                                stopped = true;
                            }
                        }
                    }

                    if let (Some(record), Some(rp_bytes)) =
                        (&evaluated.record, &evaluated.read_patch_bytes)
                    {
                        ensure_tmp_and_barrier(host, plan, &tmp, false, &tmp_ready)?;
                        test_cache::store_local_record(
                            cas,
                            record,
                            rp_bytes,
                            &cap.outcome.stdout,
                            &cap.outcome.stderr,
                        )?;
                        let _ = crate::test_kept::store(
                            &layout.engine_dir,
                            &spec.suite_id,
                            record,
                            rp_bytes,
                            &cap.outcome.stdout,
                            &cap.outcome.stderr,
                            is_gate,
                        );
                        record_cache_root(record, &mut root_records, &mut root_blobs);
                        if let Some(r) = remote
                            && r.can_write()
                            && record.replay_scope == "portable"
                            && record.read_patch_backend != "confined-seatbelt-v1"
                        {
                            match test_cache::push_remote_record(
                                r,
                                record,
                                rp_bytes,
                                &cap.outcome.stdout,
                                &cap.outcome.stderr,
                            ) {
                                Ok(bytes_up) => {
                                    if bytes_up > 0
                                        && let Some(rs) = remote_stats.as_mut()
                                    {
                                        rs.pushes += 1;
                                        rs.bytes_up = rs.bytes_up.saturating_add(bytes_up);
                                    }
                                }
                                Err(err) => {
                                    if r.is_required() {
                                        return Err(err);
                                    }
                                    r.record_warning(&err.code, &err.message);
                                    if let Some(rs) = remote_stats.as_mut() {
                                        rs.errors += 1;
                                    }
                                }
                            }
                        }
                    }

                    if plan.args.why_rerun {
                        why_rerun.push(WhyRerunEntry {
                            unit: spec.suite_id.clone(),
                            reason: evaluated.why_code.to_string(),
                            details: evaluated.why_details.clone(),
                            shared_hit: false,
                        });
                    }

                    summary.suite_reports.push(TestSuiteReport {
                        suite: spec.suite_id.clone(),
                        kind: "doctest".to_string(),
                        status: if spec.quarantined {
                            "quarantined_executed".to_string()
                        } else {
                            "executed".to_string()
                        },
                        cache_status: evaluated.cache_status.to_string(),
                        withheld_reason: evaluated.withheld_reason,
                        read_patch_status: evaluated.read_patch_status.to_string(),
                        read_patch_entries: evaluated.read_patch_entries,
                        impure_samples: evaluated.impure_samples,
                        test_key: Some(spec.suite_key.key.clone()),
                        flaky,
                        quarantined: spec.quarantined,
                        passed: parsed.passed,
                        failed: parsed.failed,
                        ignored: parsed.ignored,
                    });

                    if stopped {
                        break;
                    }
                }
            }
            let _ = spec.dt_idx;
        }
    }
    no_result.extend(
        doctests[doctests_started..]
            .iter()
            .map(|spec| (spec.suite_id.as_str(), "not started")),
    );
    // Without these lines the summary looks complete while results are missing.
    let why = match failure {
        Some((130, _)) | None => "because the run was cancelled",
        Some(_) => "after a failure in another suite; run with --no-fail-fast to see all results",
    };
    for (suite_id, how) in &no_result {
        eprintln!("note: suite {suite_id} {how} {why}");
    }
    summary.suites_cancelled = no_result.len();

    if ledger_dirty {
        quarantine::update_ledger(host, home, &ws_key, |l| {
            let mut changed = l.expire_ttl(now_ms);
            for op in &ledger_ops {
                match op {
                    LedgerOp::FlakyPass {
                        suite_id,
                        test_key,
                        failing_tests,
                    } => {
                        l.record_flaky_pass(
                            suite_id,
                            test_key,
                            failing_tests,
                            now_ms,
                            test_cfg.flake_detect,
                            test_cfg.quarantine_threshold,
                            test_cfg.quarantine_ttl_secs,
                        );
                        changed = true;
                    }
                    LedgerOp::RerunFlakyCleanPass { suite_id, test_key } => {
                        if l.record_rerun_flaky_clean_pass(suite_id, test_key, now_ms) {
                            changed = true;
                        }
                    }
                }
            }
            Ok(changed)
        })?;
    }

    if durations_dirty {
        save_test_durations(host, home, &layout.engine_dir, &historical_durations);
    }
    let (test_cache_roots, witness_cap_exceeded) =
        build_bounded_cache_roots(root_records, root_blobs);
    summary.test_cache_roots = test_cache_roots;
    summary.test_witness_cap_exceeded = witness_cap_exceeded;
    summary.own_loopback = suites_own_loopback == Some(true);
    if !sandbox_notes.is_empty() {
        let text = sandbox_notes.join("\n");
        eprintln!("{text}");
        summary.sandbox_note = Some(text);
    }
    let (exit, state) = failure.unwrap_or((0, "exited"));
    if exit != 0
        && needs_tmp
        && confined_suites
        && let Some(withheld) = plan.withheld_target_dir()
    {
        eprintln!("note: {withheld}");
    }
    Ok(TestRunOutcome {
        exit,
        state,
        summary,
        diagnostics,
        fallback_stderr,
        notes,
        why_rerun,
        observed_read_patch_backend,
        test_cache_roots: None,
        witness_cap_exceeded: false,
        remote_stats,
    })
}

/// Execute or replay one ready root test binary while remaining compile units
/// are still linking. Returns `Ok(None)` when the unit should be deferred to
/// the post-compile pass (for example when quarantined or when local-unit
/// state is not yet final).
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_streamed_unit(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    plan: &EnginePlan,
    layout: &Layout,
    map: &BuildMap,
    tokens: &Tokens,
    stat: &Mutex<StatCache>,
    sched: &Scheduler<'_>,
    remote: Option<&dyn RemoteActionStore>,
    held_roots: &[Arc<HeldDir>],
    sandbox_mode: SandboxMode,
    _sandbox_network: bool,
    read_patch_mode: ReadPatchMode,
    cancel: &CancelToken,
    total_test_units: usize,
    ready: &StreamReadyUnit,
    tmp_ready: &Mutex<bool>,
) -> Result<Option<SuiteSlotResult>> {
    if cancel.is_cancelled() || xqua_os::termination_requested() {
        return Ok(None);
    }
    let graph = &plan.graph;
    let unit = ready.unit;
    let Some(exe) = rustc_args::artifacts(graph, layout, unit).link else {
        return Ok(None);
    };
    if !exe.is_file() {
        return Ok(None);
    }
    let is_gate = plan.ctx.purpose == Purpose::Gate;
    if is_gate {
        return Ok(None);
    }
    let test_cfg = &plan.test_policy.config;
    let flag = plan.args.test_sandbox_override();
    let mut posture = TestPosture::resolve(test_cfg, flag, DEFAULT_TEST_NETWORK);
    if let Some(ceiling) = plan.args.ceiling() {
        posture = posture.within(ceiling);
    }
    if let Some(profile) = &plan.test_policy.capability_profile {
        posture.within_capability_profile(profile);
    }
    let (test_sandbox_mode, test_network) = (posture.mode, posture.network);
    let effective_rp_mode = if test_sandbox_mode == TestSandboxMode::Off {
        ReadPatchMode::Off
    } else if test_cfg.cache == TestCacheMode::Require && !plan.args.no_test_cache {
        ReadPatchMode::Require
    } else {
        read_patch_mode
    };
    let replay_scope = if test_cfg.env_isolation == xqua_home::TestEnvIsolation::Strict
        && posture.confines()
        && !test_network
    {
        "portable"
    } else {
        "local"
    };
    let allow_confined = cfg!(target_os = "macos") && posture.confines();
    let confined_candidate = cfg!(target_os = "macos")
        && posture.confines()
        && !test_network
        && effective_rp_mode != ReadPatchMode::Off;
    let external_path_deps = confined_candidate && has_external_path_deps(host, plan);
    let confined_enabled =
        confined_candidate && test_cfg.strict_ro_workspace && !external_path_deps;
    let expanded_test_inputs = if confined_enabled {
        expand_test_inputs(
            host,
            &plan.inputs.workspace_root,
            &plan.test_policy.test_inputs,
        )?
    } else {
        Vec::new()
    };
    let suite_id = suite_id_for_unit(graph, unit);
    let now_ms = host.clock.wall_ms();
    let ws_key = quarantine::workspace_key(host, &plan.inputs.workspace_root);
    let ledger = quarantine::load_ledger_readonly(host, home, &ws_key)?
        .unwrap_or_else(|| FlakeLedger::empty(ws_key));
    let quarantined = ledger.is_quarantined(&suite_id, &plan.test_policy.pinned_quarantine, now_ms);
    let suspected = ledger.is_suspected(&suite_id);

    let u = &graph.units[unit];
    let pkg_manifest = &graph.packages[u.key.pkg].manifest;
    let is_it = graph.is_integration_test(unit);
    let own_run = graph.own_run(unit);
    let out_dir = own_run.and_then(|r| ready.outs.get(r).map(PathBuf::as_path));
    let own_directive_envs = own_run
        .and_then(|r| ready.runs.get(r).and_then(|o| o.as_ref()))
        .map(|d| d.envs.as_slice())
        .unwrap_or(&[]);
    let bin_exes = if is_it {
        rustc_args::bin_exes_map(plan, pkg_manifest, &u.key.features)
    } else {
        BTreeMap::new()
    };
    let plugin_search_dirs: Vec<PathBuf> =
        rustc_args::plugin_search_paths(plan, layout, &map.plugins[unit], &ready.runs, false)
            .into_iter()
            .map(PathBuf::from)
            .collect();
    let placeholder_scratch = home.path("build/scratch");
    let mut base_env = rustc_args::resolve_test_env(
        plan,
        layout,
        u.key.pkg,
        &graph.crate_name(unit),
        own_run,
        &map.plugins[unit],
        &ready.runs,
        &ready.outs,
        &u.key.features,
        is_it,
        Some(&placeholder_scratch),
    );
    if posture.confines() {
        confine_home(
            host,
            plan,
            &mut base_env,
            own_directive_envs,
            &placeholder_scratch,
        );
    }
    let target_label = target_label_for_unit(graph, unit);
    let target_exact_key = match u.key.target {
        Target::LibTest => Some((
            pkg_manifest.name.clone(),
            "lib".to_string(),
            pkg_manifest.name.clone(),
        )),
        Target::BinTest(i) => Some((
            pkg_manifest.name.clone(),
            "bin".to_string(),
            pkg_manifest.bins[i].name.clone(),
        )),
        Target::Test(i) => Some((
            pkg_manifest.name.clone(),
            "test".to_string(),
            pkg_manifest.tests[i].name.clone(),
        )),
        _ => None,
    };
    let mut effective_test_args = plan.args.test_args.clone();
    if plan.args.test_name.is_none()
        && effective_test_args.is_empty()
        && let Some(ref key) = target_exact_key
        && let Some(exact_tests) = plan.args.per_target_tests.get(key)
        && !exact_tests.is_empty()
    {
        effective_test_args.push("--exact".to_string());
        effective_test_args.extend(exact_tests.iter().cloned());
    }
    let eff_confinement =
        confined_enabled.then(|| resolve_effective_confinement(test_cfg.confinement, is_it));
    let confinement_tag = eff_confinement.map(|mode| {
        confined_key_tag(
            mode,
            &plan.inputs.workspace_root,
            &pkg_manifest.dir,
            &expanded_test_inputs,
        )
    });
    let workers = effective_workers(plan.jobs, plan.args.sequential, total_test_units);
    let cargo_bin = rustc_args::cargo_exe(plan).map(PathBuf::from);
    let sandbox_posture = (
        test_sandbox_mode.as_str(),
        test_network,
        test_cfg.strict_ro_workspace,
    );
    let external_pkgs = external_pkg_dirs(plan);
    let mut suite_key = {
        let mut guard = stat.lock().unwrap_or_else(|e| e.into_inner());
        test_cache::compute_bin_test_key(
            &BinTestKeyInputs {
                target: &plan.target,
                package_name: &pkg_manifest.name,
                target_label: &target_label,
                exe: &exe,
                bin_exes: &bin_exes,
                plugin_search_dirs: &plugin_search_dirs,
                out_dir,
                own_directive_envs,
                test_name: plan.args.test_name.as_deref(),
                test_args: &effective_test_args,
                workers,
                env_exec: &base_env.exec,
                tokens,
                pkg_dir: &pkg_manifest.dir,
                scratch_dir: &placeholder_scratch,
                cargo_exe: cargo_bin.as_deref(),
                isolation_mode: base_env.isolation_mode,
                env_allowlist: &test_cfg.env_allowlist,
                sandbox_posture,
                replay_scope: suite_scope(confined_enabled, replay_scope, ready.is_local),
                confinement_tag: confinement_tag.as_deref(),
            },
            &mut guard,
        )?
    };
    separate_untracked_records(&mut suite_key, &external_pkgs);
    suite_key.accepts_local = ready.accepts_local;

    let tmp = plan.target_dir().join("tmp");
    let needs_tmp = is_it;
    if needs_tmp {
        xqua_bridge::validate_target_dir_chain(
            plan.containment_root(),
            plan.target_dir(),
            &tmp,
            true,
        )?;
    }
    let tracked_external_ro = staged_sibling_bins(plan, layout, &bin_exes);
    let allowed_external_ro = build_allowed_external_ro(
        plan,
        layout,
        &exe,
        out_dir,
        &ready.outs,
        &bin_exes,
        &tracked_external_ro,
        &plugin_search_dirs,
        &tmp,
        test_network,
    );
    let machine_ro = test_access::Machine {
        env: &plan.user_env,
        workspace_root: &plan.inputs.workspace_root,
        xqua_home: home.root(),
    }
    .readable(host, test_network);
    let sandbox_policy = if let Some(mode) = eff_confinement {
        let mut engine_overrides = vec![
            exe.clone(),
            layout.target_deps.clone(),
            layout.host_deps.clone(),
        ];
        if let Some(parent) = exe.parent() {
            engine_overrides.push(parent.to_path_buf());
        }
        if let Some(out) = out_dir {
            engine_overrides.push(out.to_path_buf());
        }
        engine_overrides.extend(bin_exe_roots(plan, &bin_exes));
        engine_overrides.extend(tracked_external_ro.iter().cloned());
        engine_overrides.extend(plugin_search_dirs.iter().cloned());
        Some(build_confined_sandbox_policy(
            &plan.inputs.workspace_root,
            &pkg_manifest.dir,
            plan.target_dir(),
            mode,
            test_sandbox_mode,
            &allowed_external_ro,
            &engine_overrides,
            &expanded_test_inputs,
            &tmp,
        )?)
    } else {
        build_test_sandbox_policy(
            &plan.inputs.workspace_root,
            test_sandbox_mode,
            test_network,
            test_cfg.strict_ro_workspace,
            &allowed_external_ro,
            &machine_ro,
            &tmp,
        )
    };
    let sandbox_policy = hold_roots(sandbox_policy, held_roots);
    let mut argv = vec![exe.to_string_lossy().into_owned()];
    if let Some(name) = &plan.args.test_name {
        argv.push(name.clone());
    }
    argv.extend(effective_test_args.iter().cloned());
    let workdir = pkg_manifest.dir.clone();

    let cache_eligible = !plan.args.no_test_cache
        && test_cfg.cache != TestCacheMode::Off
        && !plan.args.rerun_flaky
        && effective_rp_mode != ReadPatchMode::Off
        && !(confined_candidate && (!test_cfg.strict_ro_workspace || external_path_deps))
        && !quarantined
        && !suspected
        && base_env.env_isolated;

    let open_network_label = test_network
        .then(|| {
            xqua_os::predict_status(&SandboxPolicy {
                mode: test_sandbox_mode.os_mode().unwrap_or(SandboxMode::Off),
                network: test_network,
                ..SandboxPolicy::default()
            })
            .map(|status| status.label())
            .ok()
        })
        .flatten();

    let lookup = if cache_eligible {
        let mut guard = stat.lock().unwrap_or_else(|e| e.into_inner());
        let stat_ref_mutex = Mutex::new(&mut *guard);
        lookup_cas_or_kept(
            cas,
            remote,
            &layout.engine_dir,
            &suite_id,
            &plan.inputs.workspace_root,
            &stat_ref_mutex,
            &suite_key,
            false,
            test_sandbox_mode,
            allow_confined,
            open_network_label.as_deref(),
        )?
    } else {
        CacheLookup::Miss {
            stale_reason: None,
            remote_warning: None,
        }
    };

    let result = match lookup {
        CacheLookup::HitLocal {
            record,
            stdout,
            stderr,
        } => SuiteSlotResult::ReplayedLocal {
            record,
            stdout,
            stderr,
        },
        CacheLookup::HitRemote {
            record,
            stdout,
            stderr,
            read_patch_bytes,
            bytes_down,
        } => SuiteSlotResult::ReplayedRemote {
            record,
            stdout,
            stderr,
            read_patch_bytes,
            bytes_down,
        },
        CacheLookup::Miss {
            stale_reason,
            remote_warning,
        } => {
            let mut exec_env = base_env;
            apply_test_threads_env(&mut exec_env.exec, 1, &plan.args.test_args);
            let mut cap = execute_suite_traced(
                host,
                home,
                plan,
                sched,
                cancel,
                &tmp,
                needs_tmp,
                tmp_ready,
                &exe,
                &argv,
                &workdir,
                &exec_env,
                sandbox_policy,
                effective_rp_mode,
                eff_confinement.is_some(),
                Box::new(NullSink),
            )?;
            cap.stale_reason = stale_reason;
            cap.remote_warning = remote_warning;
            if cap.outcome.outcome == ProcessOutcome::Cancelled {
                SuiteSlotResult::Cancelled
            } else {
                SuiteSlotResult::Executed(Box::new(cap))
            }
        }
    };
    let _ = (sandbox_mode, &ready.unit_key);
    Ok(Some(result))
}

/// Whether every sandboxed suite so far had its own loopback, after one more with
/// `status`. `None` while none ran.
fn and_own_loopback(seen: Option<bool>, status: &SandboxStatus) -> Option<bool> {
    if !status.is_enforced() {
        return seen;
    }
    Some(seen.unwrap_or(true) && status.own_loopback())
}

/// Add what the sandbox may have to do with the failure in `capture`, once per text.
/// Gates get no such notes: the advice in them does not apply there.
fn add_sandbox_notes(
    notes: &mut Vec<String>,
    host: &Host<'_>,
    home: &Home,
    posture: &TestPosture,
    config: &TestConfig,
    real_home: Option<&Path>,
    capture: &ExecutedCapture,
) {
    let Some(policy) = &capture.sandbox_policy else {
        return;
    };
    let suite = FailedSuite {
        policy,
        status: &capture.sandbox_status,
        trace: &capture.trace,
        real_home,
    };
    let config_toml = home.path("config.toml");
    for note in suite.notes(host, posture, config.generated_posture, &config_toml) {
        if !notes.contains(&note) {
            notes.push(note);
        }
    }
}

enum LedgerOp {
    FlakyPass {
        suite_id: String,
        test_key: String,
        failing_tests: Vec<String>,
    },
    RerunFlakyCleanPass {
        suite_id: String,
        test_key: String,
    },
}

#[allow(clippy::too_many_arguments)]
fn run_parallel_suites(
    host: &Host<'_>,
    home: &Home,
    plan: &EnginePlan,
    engine_dir: &Path,
    cas: &Cas<'_>,
    remote: Option<&dyn RemoteActionStore>,
    sched: &Scheduler<'_>,
    cancel: &CancelToken,
    suites: &[SuiteSpec],
    workers: u32,
    flake_retries: u32,
    json_output: bool,
    is_gate: bool,
    test_sandbox_mode: TestSandboxMode,
    allow_confined: bool,
    open_network_label: Option<&str>,
    effective_rp_mode: ReadPatchMode,
    quarantine_mode: QuarantineMode,
    tmp: &Path,
    needs_tmp: bool,
    tmp_ready: &Mutex<bool>,
    stat_mutex: &Mutex<&mut StatCache>,
    slot_results: &mut [Option<SuiteSlotResult>],
) -> Result<(bool, bool, bool)> {
    let (ev_tx, ev_rx) = mpsc::channel::<RunnerEvent>();
    let next_idx = AtomicUsize::new(0);
    let stop_dispatch = AtomicBool::new(false);
    let jobs = plan.jobs.max(1);
    let budget = JobBudget::new(jobs);
    let mut fatal_err: Option<Error> = None;
    let mut any_cancelled = false;
    let mut any_failed = false;
    let mut user_terminated = false;
    let mut next_flush_idx = 0usize;
    let pre_done: Vec<bool> = slot_results.iter().map(Option::is_some).collect();

    let flush_slot = |idx: usize, slot: &SuiteSlotResult, json_output: bool| {
        let header = &suites[idx].header;
        match slot {
            SuiteSlotResult::Cancelled => {}
            SuiteSlotResult::ReplayedLocal { stdout, stderr, .. }
            | SuiteSlotResult::ReplayedRemote { stdout, stderr, .. } => {
                flush_replayed_output(header, stdout, stderr, json_output);
            }
            SuiteSlotResult::Executed(cap) => {
                let parsed = parse_test_output(&cap.outcome.stdout);
                flush_suite_output(header, &cap.outcome, &parsed.failing, json_output);
            }
        }
    };

    while next_flush_idx < suites.len() {
        let Some(slot) = slot_results[next_flush_idx].as_ref() else {
            break;
        };
        flush_slot(next_flush_idx, slot, json_output);
        next_flush_idx += 1;
    }

    let remaining_to_run = pre_done.iter().filter(|&&done| !done).count();
    if remaining_to_run == 0 {
        for (suite_idx, slot_opt) in slot_results.iter().enumerate() {
            match slot_opt {
                Some(SuiteSlotResult::Cancelled) => any_cancelled = true,
                Some(SuiteSlotResult::Executed(cap)) => {
                    let warn_lenient = suites[suite_idx].quarantined
                        && !plan.args.rerun_flaky
                        && !is_gate
                        && quarantine_mode == QuarantineMode::Warn;
                    if !warn_lenient && map_failure(cap.outcome.outcome).is_some() {
                        any_failed = true;
                    }
                }
                _ => {}
            }
        }
        let cancelled = user_terminated || any_cancelled || cancel.is_cancelled();
        let stopped = (any_failed && !plan.args.no_fail_fast && flake_retries == 0) || cancelled;
        return Ok((user_terminated, cancelled, stopped));
    }

    std::thread::scope(|s| {
        for _ in 0..workers {
            let tx = ev_tx.clone();
            let pre_done = &pre_done;
            let next_idx = &next_idx;
            let stop_dispatch = &stop_dispatch;
            let budget = &budget;
            s.spawn(move || {
                let _floor = xqua_os::rank_floor(28);
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut guard = WorkerPanicGuard {
                        armed: true,
                        stop_dispatch,
                        cancel,
                        ev_tx: &tx,
                    };
                    while !stop_dispatch.load(Ordering::Acquire) {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= suites.len() || check_cancel(cancel) {
                            break;
                        }
                        if pre_done[idx] {
                            continue;
                        }
                        #[cfg(feature = "test-hooks")]
                        maybe_test_worker_panic(idx);
                        let spec = &suites[idx];
                        let remaining = suites.len() - idx - 1;
                        let grant = budget.claim(desired_suite_threads(
                            spec.integration,
                            jobs,
                            remaining,
                        ));
                        let lookup = if spec.cache_eligible {
                            lookup_cas_or_kept(
                                cas,
                                remote,
                                engine_dir,
                                &spec.suite_id,
                                &plan.inputs.workspace_root,
                                stat_mutex,
                                &spec.suite_key,
                                is_gate,
                                test_sandbox_mode,
                                allow_confined,
                                open_network_label,
                            )
                        } else {
                            Ok(CacheLookup::Miss {
                                stale_reason: None,
                                remote_warning: None,
                            })
                        };
                        let slot_result = match lookup {
                            Ok(CacheLookup::HitLocal {
                                record,
                                stdout,
                                stderr,
                            }) => Ok(SuiteSlotResult::ReplayedLocal {
                                record,
                                stdout,
                                stderr,
                            }),
                            Ok(CacheLookup::HitRemote {
                                record,
                                stdout,
                                stderr,
                                read_patch_bytes,
                                bytes_down,
                            }) => Ok(SuiteSlotResult::ReplayedRemote {
                                record,
                                stdout,
                                stderr,
                                read_patch_bytes,
                                bytes_down,
                            }),
                            Ok(CacheLookup::Miss {
                                stale_reason,
                                remote_warning,
                            }) => {
                                // Claimed threads are execution-only. TestSuiteKey is
                                // computed before this assignment, so a different token
                                // count does not bust TestResultRecord.
                                let mut exec_env = spec.env.clone();
                                apply_test_threads_env(
                                    &mut exec_env.exec,
                                    grant.claimed(),
                                    &plan.args.test_args,
                                );
                                execute_suite_traced(
                                    host,
                                    home,
                                    plan,
                                    sched,
                                    cancel,
                                    tmp,
                                    needs_tmp,
                                    tmp_ready,
                                    &spec.exe,
                                    &spec.argv,
                                    &spec.workdir,
                                    &exec_env,
                                    spec.sandbox_policy.clone(),
                                    effective_rp_mode,
                                    spec.confined.is_some(),
                                    Box::new(NullSink),
                                )
                            }
                            .map(|mut cap| {
                                cap.stale_reason = stale_reason;
                                cap.remote_warning = remote_warning;
                                if cap.outcome.outcome == ProcessOutcome::Cancelled {
                                    SuiteSlotResult::Cancelled
                                } else {
                                    SuiteSlotResult::Executed(Box::new(cap))
                                }
                            }),
                            Err(err) => Err(err),
                        };

                        match slot_result {
                            Ok(res) => {
                                let warn_lenient = spec.quarantined
                                    && !plan.args.rerun_flaky
                                    && !is_gate
                                    && quarantine_mode == QuarantineMode::Warn;
                                let will_retry = flake_retries > 0
                                    && matches!(
                                        &res,
                                        SuiteSlotResult::Executed(cap)
                                            if matches!(cap.outcome.outcome, ProcessOutcome::Exited { exit } if exit != 0)
                                    );
                                if !plan.args.no_fail_fast
                                    && !warn_lenient
                                    && !will_retry
                                    && matches!(
                                        &res,
                                        SuiteSlotResult::Executed(cap)
                                            if matches!(
                                                cap.outcome.outcome,
                                                ProcessOutcome::Exited { exit } if exit != 0
                                            ) || matches!(
                                                cap.outcome.outcome,
                                                ProcessOutcome::Signaled { .. }
                                            )
                                    )
                                {
                                    stop_dispatch.store(true, Ordering::Release);
                                    cancel.cancel();
                                }
                                let _ = tx.send(RunnerEvent::SuiteDone {
                                    suite_idx: idx,
                                    result: Box::new(res),
                                });
                            }
                            Err(err) => {
                                stop_dispatch.store(true, Ordering::Release);
                                cancel.cancel();
                                let _ = tx.send(RunnerEvent::SuiteError(err));
                                break;
                            }
                        }
                    }
                    guard.armed = false;
                    let _ = tx.send(RunnerEvent::WorkerDone);
                }));
                drop(tx);
            });
        }
        drop(ev_tx);

        let mut active_workers = workers;
        while active_workers > 0 {
            if xqua_os::termination_requested() {
                user_terminated = true;
                stop_dispatch.store(true, Ordering::Release);
                cancel.cancel();
            }
            match ev_rx.recv_timeout(Duration::from_millis(20)) {
                Ok(RunnerEvent::SuiteDone { suite_idx, result }) => {
                    let result = *result;
                    match &result {
                        SuiteSlotResult::Cancelled => {
                            any_cancelled = true;
                        }
                        SuiteSlotResult::Executed(cap) => {
                            let warn_lenient = suites[suite_idx].quarantined
                                && !plan.args.rerun_flaky
                                && !is_gate
                                && quarantine_mode == QuarantineMode::Warn;
                            let will_retry = flake_retries > 0
                                && matches!(cap.outcome.outcome, ProcessOutcome::Exited { exit } if exit != 0);
                            if !warn_lenient && map_failure(cap.outcome.outcome).is_some() {
                                any_failed = true;
                                if !plan.args.no_fail_fast && !will_retry {
                                    stop_dispatch.store(true, Ordering::Release);
                                    cancel.cancel();
                                }
                            }
                        }
                        _ => {}
                    }
                    slot_results[suite_idx] = Some(result);
                    while next_flush_idx < suites.len() {
                        let Some(slot) = slot_results[next_flush_idx].as_ref() else {
                            break;
                        };
                        flush_slot(next_flush_idx, slot, json_output);
                        next_flush_idx += 1;
                    }
                }
                Ok(RunnerEvent::SuiteError(err)) => {
                    if fatal_err.is_none() {
                        fatal_err = Some(err);
                    }
                    stop_dispatch.store(true, Ordering::Release);
                    cancel.cancel();
                }
                Ok(RunnerEvent::WorkerDone) => {
                    active_workers -= 1;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });

    if let Some(err) = fatal_err {
        return Err(err);
    }
    while next_flush_idx < suites.len() {
        if let Some(slot) = slot_results[next_flush_idx].as_ref() {
            flush_slot(next_flush_idx, slot, json_output);
        }
        next_flush_idx += 1;
    }
    let cancelled = user_terminated || any_cancelled || cancel.is_cancelled();
    let stopped = (any_failed && !plan.args.no_fail_fast && flake_retries == 0) || cancelled;
    Ok((user_terminated, cancelled, stopped))
}

#[cfg(test)]
mod tests {
    use xqua_build::capture_confined_manifest;

    use super::*;

    #[test]
    fn test_local_suite_scope_wins_over_confinement() {
        for confined in [false, true] {
            for scope in ["portable", "local"] {
                assert_eq!(suite_scope(confined, scope, true), "local");
            }
        }
        assert_eq!(suite_scope(true, "local", false), "portable");
        assert_eq!(suite_scope(false, "local", false), "local");
        assert_eq!(suite_scope(false, "portable", false), "portable");
    }

    #[test]
    fn own_loopback_needs_every_sandboxed_suite() {
        let closed = |net| SandboxStatus::Enforced {
            backend: xqua_os::SandboxBackend::Landlock { abi: 7 },
            net: xqua_os::NetState::Closed(net),
        };
        let own = closed(xqua_os::ClosedNet::OwnLoopback);
        let none = closed(xqua_os::ClosedNet::NoLocalTcp(None));
        let all = |suites: &[&SandboxStatus]| {
            let mut seen = None;
            for status in suites {
                seen = and_own_loopback(seen, status);
            }
            seen
        };
        assert_eq!(all(&[]), None);
        assert_eq!(all(&[&SandboxStatus::Off]), None);
        assert_eq!(all(&[&own, &SandboxStatus::Off, &own]), Some(true));
        assert_eq!(all(&[&own, &none]), Some(false));
        assert_eq!(all(&[&none, &own]), Some(false));
    }

    #[test]
    fn confined_manifest_with_external_packages_is_not_replayable() {
        let dir = xqua_test_support::scratch("confined-external");
        let ws = dir.join("ws");
        let ext = dir.join("ext");
        for root in [&ws, &ext] {
            std::fs::create_dir_all(root).expect("dir");
            std::fs::write(root.join("f"), "x").expect("file");
        }
        for mode in [
            EffectiveConfinement::Package,
            EffectiveConfinement::Workspace,
        ] {
            for (external, outside) in [(vec![], false), (vec![ext.clone()], true)] {
                let roots = confined_manifest_roots(mode, &ws, &ws, &[], &external);
                let clock = CaptureClock {
                    dev: 0,
                    mtime_ns: 0,
                    t0_wall_ns: 0,
                };
                let captured = capture_confined_manifest(&ws, &roots, &[], clock).expect("capture");
                assert_eq!(captured.patch.expect("patch").outside_root, outside);
            }
        }
    }

    #[test]
    fn test_parse_test_output() {
        let sample = b"\
running 3 tests
test alpha::ok ... ok
test beta::fail ... FAILED
test gamma::skip ... ignored

failures:

---- beta::fail stdout ----
assertion failed

test result: FAILED. 1 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s
";
        let parsed = parse_test_output(sample);
        assert_eq!(parsed.passed, 1);
        assert_eq!(parsed.failed, 1);
        assert_eq!(parsed.ignored, 1);
        assert_eq!(parsed.failing, ["beta::fail"]);

        let doc_sample = b"\
running 2 tests
test src/lib.rs - foo (line 3) ... ok
test src/lib.rs - bar (line 10) ... FAILED

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s
";
        let doc_parsed = parse_test_output(doc_sample);
        assert_eq!(doc_parsed.passed, 1);
        assert_eq!(doc_parsed.failed, 1);
        assert_eq!(doc_parsed.ignored, 0);
        assert_eq!(doc_parsed.failing, ["src/lib.rs - bar (line 10)"]);
    }

    #[test]
    fn test_effective_workers() {
        assert_eq!(effective_workers(8, false, 0), 1);
        assert_eq!(effective_workers(8, false, 1), 1);
        assert_eq!(effective_workers(8, true, 4), 1);
        assert_eq!(effective_workers(1, false, 4), 1);
        assert_eq!(effective_workers(0, false, 4), 1);
        assert_eq!(effective_workers(8, false, 3), 3);
        assert_eq!(effective_workers(2, false, 5), 2);
        assert_eq!(effective_workers(u32::MAX, false, 4), 4);
    }

    #[test]
    fn test_apply_test_threads_env() {
        let mut env = BTreeMap::new();
        apply_test_threads_env(&mut env, 0, &[]);
        assert_eq!(xqua_os::env_get(&env, "RUST_TEST_THREADS"), None);

        let mut env = BTreeMap::new();
        apply_test_threads_env(&mut env, 4, &[]);
        assert_eq!(xqua_os::env_get(&env, "RUST_TEST_THREADS"), Some("4"));

        let mut env = BTreeMap::new();
        apply_test_threads_env(&mut env, 4, &["--test-threads=3".to_string()]);
        assert_eq!(xqua_os::env_get(&env, "RUST_TEST_THREADS"), None);

        let mut env = BTreeMap::new();
        apply_test_threads_env(
            &mut env,
            4,
            &["--test-threads".to_string(), "3".to_string()],
        );
        assert_eq!(xqua_os::env_get(&env, "RUST_TEST_THREADS"), None);

        let mut env = BTreeMap::new();
        xqua_os::env_upsert(&mut env, "RUST_TEST_THREADS", "6".to_string());
        apply_test_threads_env(&mut env, 4, &[]);
        assert_eq!(xqua_os::env_get(&env, "RUST_TEST_THREADS"), Some("6"));
    }

    fn lpt_row(id: usize, target: Target, bytes: u64, name: &str) -> LptRecord {
        LptRecord {
            id,
            class: lpt_class(target),
            bytes,
            duration_ms: None,
            name: name.to_string(),
        }
    }

    #[test]
    fn test_lpt_prefers_historical_duration_over_binary_size() {
        let mut fast_big = lpt_row(0, Target::Test(0), 100_000, "big_fast");
        fast_big.duration_ms = Some(120);
        let mut slow_small = lpt_row(1, Target::LibTest, 10_000, "small_slow");
        slow_small.duration_ms = Some(4_500);
        let unseen = lpt_row(2, Target::Test(1), 200_000, "unseen");
        let sorted = sort_lpt_records(vec![unseen, fast_big, slow_small], false);
        assert_eq!(
            sorted.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![1, 0, 2]
        );
    }

    #[test]
    fn test_lpt_orders_integration_before_lib_and_bin() {
        let rows = vec![
            lpt_row(0, Target::Lib, 100, "lib"),
            lpt_row(1, Target::Bin(0), 90, "cli"),
            lpt_row(2, Target::LibTest, 80, "lib"),
            lpt_row(3, Target::BinTest(0), 70, "app"),
            lpt_row(4, Target::Test(0), 10, "zeta"),
            lpt_row(5, Target::Test(1), 40, "engine"),
            lpt_row(6, Target::Test(2), 40, "alpha"),
        ];
        let sequential = sort_lpt_records(rows.clone(), true);
        assert_eq!(
            sequential.iter().map(|row| row.id).collect::<Vec<_>>(),
            vec![0, 1, 2, 3, 4, 5, 6]
        );
        let parallel = sort_lpt_records(rows, false);
        assert_eq!(
            parallel.iter().map(|row| row.id).collect::<Vec<_>>(),
            vec![6, 5, 4, 0, 1, 2, 3]
        );
        let last_integration = parallel
            .iter()
            .rposition(|row| row.class == lpt_class(Target::Test(0)))
            .expect("integration");
        let first_unit = parallel
            .iter()
            .position(|row| {
                row.class == lpt_class(Target::Lib) || row.class == lpt_class(Target::Bin(0))
            })
            .expect("unit");
        assert!(last_integration < first_unit);
    }

    #[test]
    fn test_job_budget_never_oversubscribes() {
        let budget = JobBudget::new(4);
        assert_eq!(desired_suite_threads(true, 4, 3), 2);
        assert_eq!(desired_suite_threads(false, 4, 3), 1);
        assert_eq!(desired_suite_threads(false, 4, 0), 4);
        assert_eq!(desired_suite_threads(true, 1, 3), 1);

        let integration = budget.claim(desired_suite_threads(true, 4, 3));
        assert!(integration.claimed() > 1);
        assert!(budget.in_use() <= budget.jobs);

        let unit = budget.claim(desired_suite_threads(false, 4, 2));
        assert_eq!(unit.claimed(), 1);
        let eager = budget.claim(4);
        assert_eq!(
            eager.claimed(),
            1,
            "must take the free token without waiting"
        );
        assert_eq!(budget.available(), 0);
        assert_eq!(budget.in_use(), 4);
        drop(eager);
        drop(unit);
        drop(integration);
        assert_eq!(budget.available(), 4);
        assert_eq!(budget.in_use(), 0);

        let drained = budget.claim(desired_suite_threads(true, 4, 0));
        assert_eq!(drained.claimed(), 4);
        drop(drained);
        assert_eq!(budget.in_use(), 0);

        let busy = budget.claim(1);
        let tail = budget.claim(desired_suite_threads(false, 4, 0));
        assert_eq!(tail.claimed(), 3);
        assert!(budget.in_use() <= 4);
        drop(busy);
        drop(tail);
        assert_eq!(budget.available(), 4);

        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let grant = budget.claim(3);
                    assert!(grant.claimed() >= 1);
                    assert!(grant.claimed() <= 4);
                    assert!(budget.in_use() <= 4);
                    std::thread::yield_now();
                });
            }
        });
        assert_eq!(budget.available(), 4);
        assert_eq!(budget.in_use(), 0);
    }

    fn await_waiting(budget: &JobBudget, count: u64) {
        while budget.waiting() != count {
            std::thread::yield_now();
        }
    }

    #[test]
    fn test_job_budget_serves_claims_in_arrival_order() {
        let budget = JobBudget::new(1);
        let order = Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            let running = budget.claim(1);
            for id in 0..3u64 {
                let (budget, order) = (&budget, &order);
                scope.spawn(move || {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let _grant = budget.claim(1);
                        order.lock().unwrap().push(id);
                        if id == 1 {
                            // A panicking holder must still pass its token on.
                            std::panic::resume_unwind(Box::new("boom"));
                        }
                    }));
                });
                await_waiting(budget, id + 1);
            }
            // A worker that finishes a suite claims again at once.
            drop(running);
            let _newcomer = budget.claim(1);
            order.lock().unwrap().push(3);
        });
        assert_eq!(order.into_inner().unwrap(), vec![0, 1, 2, 3]);
        assert_eq!(budget.available(), 1);
    }

    #[test]
    fn test_job_budget_wakes_every_waiter_that_fits() {
        // Repeated because the waiters wake in either order.
        for _ in 0..200 {
            let budget = JobBudget::new(2);
            std::thread::scope(|scope| {
                let (tx, rx) = mpsc::channel();
                let running = budget.claim(2);
                for count in 1..=2 {
                    let (budget, tx) = (&budget, tx.clone());
                    scope.spawn(move || {
                        let _ = tx.send(budget.claim(1));
                    });
                    await_waiting(budget, count);
                }
                drop(running);
                // Both grants stay held, so the second needs the leftover token.
                // The timeout only turns a lost wakeup into a failure.
                let held: Vec<_> = (0..2)
                    .map(|_| {
                        rx.recv_timeout(std::time::Duration::from_secs(30))
                            .expect("a waiter slept while a token was free")
                    })
                    .collect();
                assert_eq!(held.len(), 2);
                assert_eq!(budget.in_use(), 2);
            });
            assert_eq!(budget.available(), 2);
        }
    }

    #[test]
    fn test_worker_panic_guard() {
        let stop = AtomicBool::new(false);
        let cancel = CancelToken::new();
        let (tx, rx) = mpsc::channel();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = WorkerPanicGuard {
                armed: true,
                stop_dispatch: &stop,
                cancel: &cancel,
                ev_tx: &tx,
            };
            panic!("boom");
        }));
        assert!(stop.load(Ordering::Acquire));
        assert!(cancel.is_cancelled());
        match rx.try_recv().expect("suite error") {
            RunnerEvent::SuiteError(err) => {
                assert_eq!(err.code, "engine.worker_panic");
                assert_eq!(err.exit, 4);
            }
            _ => panic!("expected SuiteError"),
        }
        assert!(matches!(
            rx.try_recv().expect("worker done"),
            RunnerEvent::WorkerDone
        ));
        assert!(rx.try_recv().is_err());

        let stop2 = AtomicBool::new(false);
        let cancel2 = CancelToken::new();
        let (tx2, rx2) = mpsc::channel();
        {
            let mut guard = WorkerPanicGuard {
                armed: true,
                stop_dispatch: &stop2,
                cancel: &cancel2,
                ev_tx: &tx2,
            };
            guard.armed = false;
        }
        assert!(!stop2.load(Ordering::Acquire));
        assert!(!cancel2.is_cancelled());
        assert!(rx2.try_recv().is_err());
    }

    #[test]
    fn test_collect_suite_failure_diagnostics() {
        let ws = Path::new("/ws");
        let outcome = EphemeralOutcome {
            outcome: ProcessOutcome::Exited { exit: 101 },
            stdout: b"running 1 test\ntest tests::adds_two ... FAILED\n\nfailures:\n\n---- tests::adds_two stdout ----\n\nthread 'tests::adds_two' panicked at /xq/ws/a/src/lib.rs:10:9:\nassertion `left == right` failed\n  left: 4\n right: 5\n\nfailures:\n    tests::adds_two\n\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n".to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 1,
            sandbox: "off".to_string(),
            own_loopback: Some(false),
        };
        let mut diags = Vec::new();
        let mut fallback = String::new();
        collect_suite_failure_diagnostics(
            ws,
            "a 0.1.0 (lib test)",
            Some("a 0.1.0 (lib test)".to_string()),
            &outcome,
            &mut diags,
            &mut fallback,
        );
        assert!(fallback.is_empty());
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].level, DiagnosticLevel::Error);
        assert_eq!(
            diags[0]
                .primary_span
                .as_ref()
                .map(|s| (&s.file[..], s.line_start, s.col_start)),
            Some(("a/src/lib.rs", 10, 9))
        );
        let diff = diags[0].test_diff.as_ref().unwrap();
        assert_eq!(diff.left.as_deref(), Some("4"));
        assert_eq!(diff.right.as_deref(), Some("5"));

        // Non-libtest harness failure populates fallback_stderr instead of diags.
        let harness_false = EphemeralOutcome {
            outcome: ProcessOutcome::Exited { exit: 1 },
            stdout: Vec::new(),
            stderr: b"\x1b[31mcustom harness aborted\x1b[0m\n".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 1,
            sandbox: "off".to_string(),
            own_loopback: Some(false),
        };
        let mut diags2 = Vec::new();
        let mut fallback2 = String::new();
        collect_suite_failure_diagnostics(
            ws,
            "a 0.1.0 (test custom)",
            Some("a 0.1.0 (test custom)".to_string()),
            &harness_false,
            &mut diags2,
            &mut fallback2,
        );
        assert!(diags2.is_empty());
        assert_eq!(fallback2, "custom harness aborted\n");
    }

    #[test]
    fn test_summary_proof_counts_splits_executed_and_replayed() {
        let summary = TestSummary {
            suites: 3,
            passed: 7,
            failed: 1,
            ignored: 0,
            doctests_passed: 3,
            doctests_failed: 0,
            no_run: false,
            sandbox: String::new(),
            own_loopback: false,
            sandbox_note: None,
            suites_executed: 2,
            suites_replayed: 1,
            suites_replayed_confined: 0,
            suites_pruned: 1,
            suites_quarantined: 0,
            suites_cancelled: 0,
            quarantined_failed: 0,
            flaky_suites: 0,
            doctests_executed: 0,
            doctests_replayed: 1,
            doctests_replayed_confined: 0,
            cache_withheld: 1,
            capabilities_runtime: None,
            suite_reports: vec![
                TestSuiteReport {
                    suite: "app::lib".into(),
                    kind: "bin_test".into(),
                    status: "executed".into(),
                    cache_status: "withheld".into(),
                    withheld_reason: Some("unexpected_write:/tmp/x".into()),
                    read_patch_status: "verified".into(),
                    read_patch_entries: 1,
                    impure_samples: vec!["/tmp/x".into()],
                    test_key: None,
                    flaky: false,
                    quarantined: false,
                    passed: 2,
                    failed: 0,
                    ignored: 0,
                },
                TestSuiteReport {
                    suite: "app::test:it".into(),
                    kind: "bin_test".into(),
                    status: "replayed_verified".into(),
                    cache_status: "replayed_local".into(),
                    withheld_reason: None,
                    read_patch_status: "verified".into(),
                    read_patch_entries: 2,
                    impure_samples: Vec::new(),
                    test_key: None,
                    flaky: false,
                    quarantined: false,
                    passed: 5,
                    failed: 0,
                    ignored: 0,
                },
                TestSuiteReport {
                    suite: "app::doctest".into(),
                    kind: "doctest".into(),
                    status: "replayed_verified".into(),
                    cache_status: "replayed_remote".into(),
                    withheld_reason: None,
                    read_patch_status: "verified".into(),
                    read_patch_entries: 1,
                    impure_samples: Vec::new(),
                    test_key: None,
                    flaky: false,
                    quarantined: false,
                    passed: 3,
                    failed: 0,
                    ignored: 0,
                },
            ],
            test_cache_roots: None,
            test_witness_cap_exceeded: false,
        };
        let counts = summary.proof_counts();
        assert_eq!(counts.exec_passed, 2);
        assert_eq!(counts.replayed_passed, 5);
        assert_eq!(counts.doc_replayed_passed, 3);
        assert_eq!(counts.impure_suites, 1);
        assert_eq!(counts.untraced_suites, 0);
    }

    #[test]
    fn test_build_test_sandbox_policy_filters_nonexistent_and_virtual_paths() {
        let dir = xqua_test_support::scratch("sandbox-policy-filter");
        let existing_ro = dir.join("existing_ro");
        let missing_ro = dir.join("missing_ro");
        let tmp = dir.join("target/tmp");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&existing_ro).unwrap();
        std::fs::create_dir_all(&ws).unwrap();

        let mut allowed = vec![
            existing_ro.clone(),
            missing_ro.clone(),
            PathBuf::from("/rustc"),
            PathBuf::from("/xq"),
            tmp.clone(),
        ];
        allowed.extend(xqua_os::system_optional_ro(false));

        let pol = build_test_sandbox_policy(
            &ws,
            TestSandboxMode::Auto,
            false,
            false,
            &allowed,
            &[],
            &tmp,
        )
        .expect("Auto returns Some");
        assert!(pol.ro_paths.contains(&existing_ro));
        assert!(!pol.ro_paths.contains(&missing_ro));
        assert!(!pol.ro_paths.contains(&PathBuf::from("/rustc")));
        assert!(!pol.ro_paths.contains(&PathBuf::from("/xq")));
        assert!(!pol.ro_paths.contains(&tmp));
        assert!(!pol.rw_paths.contains(&tmp));
        for opt in xqua_os::system_optional_ro(false) {
            assert!(!pol.ro_paths.contains(&opt));
        }
    }

    #[test]
    fn test_summary_proof_counts_confined_disjoint_and_not_untraced() {
        let summary = TestSummary {
            suites: 3,
            passed: 7,
            failed: 0,
            ignored: 0,
            doctests_passed: 4,
            doctests_failed: 0,
            no_run: false,
            sandbox: String::new(),
            own_loopback: false,
            sandbox_note: None,
            suites_executed: 1,
            suites_replayed: 0,
            suites_replayed_confined: 2,
            suites_pruned: 0,
            suites_quarantined: 0,
            suites_cancelled: 0,
            quarantined_failed: 0,
            flaky_suites: 0,
            doctests_executed: 0,
            doctests_replayed: 0,
            doctests_replayed_confined: 1,
            cache_withheld: 0,
            capabilities_runtime: None,
            suite_reports: vec![
                TestSuiteReport {
                    suite: "app::lib".into(),
                    kind: "bin_test".into(),
                    status: "executed".into(),
                    cache_status: "cached".into(),
                    withheld_reason: None,
                    read_patch_status: "confined".into(),
                    read_patch_entries: 3,
                    impure_samples: Vec::new(),
                    test_key: None,
                    flaky: false,
                    quarantined: false,
                    passed: 2,
                    failed: 0,
                    ignored: 0,
                },
                TestSuiteReport {
                    suite: "app::test:it".into(),
                    kind: "bin_test".into(),
                    status: "replayed_confined".into(),
                    cache_status: "replayed_local".into(),
                    withheld_reason: None,
                    read_patch_status: "confined".into(),
                    read_patch_entries: 5,
                    impure_samples: Vec::new(),
                    test_key: None,
                    flaky: false,
                    quarantined: false,
                    passed: 5,
                    failed: 0,
                    ignored: 0,
                },
                TestSuiteReport {
                    suite: "app::doctest".into(),
                    kind: "doctest".into(),
                    status: "replayed_confined".into(),
                    cache_status: "replayed_local".into(),
                    withheld_reason: None,
                    read_patch_status: "confined".into(),
                    read_patch_entries: 2,
                    impure_samples: Vec::new(),
                    test_key: None,
                    flaky: false,
                    quarantined: false,
                    passed: 4,
                    failed: 0,
                    ignored: 0,
                },
            ],
            test_cache_roots: None,
            test_witness_cap_exceeded: false,
        };
        let counts = summary.proof_counts();
        assert_eq!(counts.suites_replayed, 0);
        assert_eq!(counts.replayed_passed, 0);
        assert_eq!(counts.doc_replayed_passed, 0);
        assert_eq!(counts.suites_replayed_confined, 2);
        assert_eq!(counts.replayed_confined_passed, 5);
        assert_eq!(counts.doc_replayed_confined_passed, 4);
        assert_eq!(counts.untraced_suites, 0);
    }

    #[test]
    fn test_resolve_effective_confinement_hybrid_auto_and_overrides() {
        assert_eq!(
            resolve_effective_confinement(TestConfinementMode::Auto, false),
            EffectiveConfinement::Package
        );
        assert_eq!(
            resolve_effective_confinement(TestConfinementMode::Auto, true),
            EffectiveConfinement::Workspace
        );
        assert_eq!(
            resolve_effective_confinement(TestConfinementMode::Package, true),
            EffectiveConfinement::Package
        );
        assert_eq!(
            resolve_effective_confinement(TestConfinementMode::Workspace, false),
            EffectiveConfinement::Workspace
        );
    }

    #[test]
    fn test_expand_test_inputs_globs_rejects_symlinks_and_forbidden_paths() {
        let dir = xqua_test_support::scratch("expand-test-inputs");
        let ws = dir.join("ws");
        std::fs::create_dir_all(ws.join("fixtures/sub")).unwrap();
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join("target")).unwrap();
        std::fs::write(ws.join("fixtures/a.json"), b"a").unwrap();
        std::fs::write(ws.join("fixtures/sub/b.json"), b"b").unwrap();
        std::fs::write(ws.join(".git/HEAD"), b"ref").unwrap();
        std::fs::write(ws.join("target/x.json"), b"t").unwrap();
        let host = Host::real();

        let matched = expand_test_inputs(&host, &ws, &["fixtures/**/*.json".to_string()]).unwrap();
        assert_eq!(
            matched,
            vec![ws.join("fixtures/a.json"), ws.join("fixtures/sub/b.json")]
        );
        let broad = expand_test_inputs(&host, &ws, &["**/*.json".to_string()]).unwrap();
        assert!(!broad.iter().any(|p| p.starts_with(ws.join("target"))));
        assert!(!broad.iter().any(|p| p.starts_with(ws.join(".git"))));

        for bad in [
            ".",
            ".git",
            ".git/HEAD",
            "target",
            "target/debug",
            "../outside",
            "/etc/passwd",
            "a\\b",
        ] {
            let err = expand_test_inputs(&host, &ws, &[bad.to_string()]).unwrap_err();
            assert_eq!(err.code, "workspace.invalid_schema", "pattern={bad}");
        }

        #[cfg(unix)]
        {
            let ext = dir.join("secret.txt");
            std::fs::write(&ext, b"secret").unwrap();
            std::os::unix::fs::symlink(&ext, ws.join("fixtures/link.txt")).unwrap();
            let err =
                expand_test_inputs(&host, &ws, &["fixtures/link.txt".to_string()]).unwrap_err();
            assert_eq!(err.code, "sandbox.setup_failed");
        }
    }

    #[test]
    fn test_build_confined_sandbox_policy_rules_and_sbpl_limit() {
        let dir = xqua_test_support::scratch("confined-sandbox-policy");
        let ws = dir.join("ws");
        let pkg = ws.join("crates/app");
        let target_dir = ws.join("target");
        let deps = target_dir.join("debug/deps");
        let exe = deps.join("app-123");
        let fixture = ws.join("fixtures/data.txt");
        let tmp = target_dir.join("tmp");
        for d in [
            pkg.clone(),
            ws.join(".git"),
            deps.clone(),
            ws.join("fixtures"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(&exe, b"bin").unwrap();
        std::fs::write(&fixture, b"data").unwrap();

        let allowed = vec![deps.clone(), exe.clone(), tmp.clone()];
        let overrides = vec![deps.clone(), exe.clone()];
        let pol = build_confined_sandbox_policy(
            &ws,
            &pkg,
            &target_dir,
            EffectiveConfinement::Package,
            TestSandboxMode::Auto,
            &allowed,
            &overrides,
            std::slice::from_ref(&fixture),
            &tmp,
        )
        .unwrap();
        assert!(!pol.network);
        assert!(pol.ro_paths.contains(&pkg));
        assert!(pol.ro_paths.contains(&fixture));
        assert!(!pol.ro_paths.contains(&deps));
        assert!(!pol.ro_paths.contains(&exe));
        assert!(!pol.rw_paths.contains(&ws));
        assert!(!pol.rw_paths.contains(&pkg));
        assert!(pol.deny_ro_paths.contains(&ws.join(".git")));
        assert!(pol.deny_ro_paths.contains(&target_dir));
        assert!(pol.ro_override_paths.contains(&deps));
        assert!(pol.ro_override_paths.contains(&exe));

        let tag_a = confined_key_tag(
            EffectiveConfinement::Package,
            &ws,
            &pkg,
            std::slice::from_ref(&fixture),
        );
        let tag_b = confined_key_tag(
            EffectiveConfinement::Package,
            &ws,
            &pkg,
            std::slice::from_ref(&fixture),
        );
        let tag_c = confined_key_tag(EffectiveConfinement::Workspace, &ws, &pkg, &[fixture]);
        assert_eq!(tag_a, tag_b);
        assert_ne!(tag_a, tag_c);

        let huge_inputs: Vec<PathBuf> = (0..5_000)
            .map(|i| ws.join(format!("fixtures/{}-{i}", "x".repeat(500))))
            .collect();
        let huge_pol = SandboxPolicy {
            ro_paths: huge_inputs,
            ..pol
        };
        assert!(estimate_sbpl_bytes(&huge_pol) > MAX_SBPL_BYTES);
    }

    #[test]
    fn parse_test_output_ignores_captured_child_failure_summaries() {
        let out = b"\
running 2 tests
test ok_case ... ok
test outer_case ... FAILED

failures:

---- outer_case stdout ----
running 1 test
test inner_child ... FAILED

failures:

---- inner_child stdout ----
thread 'inner_child' panicked at src/lib.rs:3:1:
boom

failures:
    inner_child

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

failures:
    outer_case

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
";
        let parsed = parse_test_output(out);
        assert_eq!(parsed.passed, 1);
        assert_eq!(parsed.failed, 1);
        assert_eq!(parsed.ignored, 0);
        assert_eq!(parsed.failing, vec!["outer_case".to_string()]);
    }
}
