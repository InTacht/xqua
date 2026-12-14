//! Native test runner: executes compiled test binaries in parallel (or
//! sequentially with `--sequential` / `-j 1`) and `rustdoc --test` doctests
//! sequentially in Cargo order through [`Scheduler::run_ephemeral`].

use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use xqua_build::{
    CancelToken, DiagnosticLevel, DiagnosticSpan, DiagnosticSummary, EphemeralOutcome,
    EphemeralRequest, EphemeralStdio, ProcessOutcome, Scheduler, Sink, Stream,
    parse_libtest_failure_diffs,
};
use xqua_os::{Error, Host, Result};

use crate::{
    graph::{DoctestPlan, Target, UnitGraph},
    plan::EnginePlan,
    rustc_args::{self, BuildMap, Layout},
    script::Directives,
};

/// Summary of executed test suites and doctests for `--json` and receipts.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestSummary {
    pub suites: usize,
    pub passed: usize,
    pub failed: usize,
    pub ignored: usize,
    pub doctests_passed: usize,
    pub doctests_failed: usize,
    pub no_run: bool,
}

pub(crate) struct TestRunOutcome {
    pub(crate) exit: i32,
    pub(crate) state: &'static str,
    pub(crate) summary: TestSummary,
    pub(crate) diagnostics: Vec<DiagnosticSummary>,
    pub(crate) fallback_stderr: String,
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

struct NullSink;

impl Sink for NullSink {
    fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
}

struct SuiteSpec {
    unit: usize,
    exe: PathBuf,
    header: String,
    workdir: PathBuf,
    argv: Vec<String>,
}

enum RunnerEvent {
    SuiteDone {
        suite_idx: usize,
        outcome: EphemeralOutcome,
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
    jobs: u32,
    workers: u32,
    test_args: &[String],
) {
    if workers <= 1 {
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
    let per_suite = (jobs / workers).max(1);
    xqua_os::env_upsert(env, "RUST_TEST_THREADS", per_suite.to_string());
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
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("test result:")
            && let Some((_, stats)) = rest.split_once('.')
        {
            for part in stats.split(';') {
                let mut words = part.split_whitespace();
                if let (Some(num), Some(label)) = (words.next(), words.next())
                    && let Ok(count) = num.parse::<usize>()
                {
                    match label {
                        "passed" => parsed.passed += count,
                        "failed" => parsed.failed += count,
                        "ignored" => parsed.ignored += count,
                        _ => {}
                    }
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("test ")
            && let Some(name) = rest.strip_suffix(" ... FAILED")
        {
            parsed.failing.push(name.to_string());
        }
    }
    parsed
}

fn ordered_test_units(graph: &UnitGraph) -> Vec<usize> {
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
    }
    out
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
        _ => String::new(),
    }
}

fn check_cancel(cancel: &CancelToken) -> bool {
    if xqua_os::termination_requested() && !cancel.is_cancelled() {
        cancel.cancel();
    }
    cancel.is_cancelled()
}

fn map_failure(outcome: ProcessOutcome) -> Option<(i32, &'static str, bool)> {
    match outcome {
        ProcessOutcome::Exited { exit: 0 } => None,
        ProcessOutcome::Cancelled => Some((130, "cancelled", true)),
        ProcessOutcome::Signaled { signal } => Some((128 + signal, "signaled", false)),
        ProcessOutcome::Exited { .. } => Some((101, "exited", false)),
    }
}

/// Run compiled test binaries (parallel by default) and doctests sequentially
/// in Cargo order.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run(
    host: &Host<'_>,
    plan: &EnginePlan,
    layout: &Layout,
    map: &BuildMap,
    runs: &[Option<Directives>],
    outs: &[PathBuf],
    sched: &Scheduler<'_>,
    cancel: &CancelToken,
    json_output: bool,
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
    let test_units = ordered_test_units(graph);
    let mut summary = TestSummary {
        suites: 0,
        passed: 0,
        failed: 0,
        ignored: 0,
        doctests_passed: 0,
        doctests_failed: 0,
        no_run: false,
    };
    if test_units.is_empty() && graph.doctests.is_empty() {
        return Ok(TestRunOutcome {
            exit: 0,
            state: "exited",
            summary,
            diagnostics: Vec::new(),
            fallback_stderr: String::new(),
        });
    }
    let needs_tmp = !graph.doctests.is_empty()
        || test_units
            .iter()
            .any(|&u| matches!(graph.units[u].key.target, Target::Test(_)));
    let tmp = plan.target_dir().join("tmp");
    if needs_tmp {
        xqua_bridge::validate_target_dir_chain(
            plan.containment_root(),
            plan.target_dir(),
            &tmp,
            true,
        )?;
    }
    // Flush any deferred WAL journal frames on the coordinator thread before
    // creating target/tmp or spawning any worker/signal threads.
    host.barrier()?;
    if needs_tmp {
        std::fs::create_dir_all(&tmp)
            .map_err(|e| Error::invariant("engine.test_io", e.to_string()))?;
        xqua_bridge::validate_target_dir_chain(
            plan.containment_root(),
            plan.target_dir(),
            &tmp,
            true,
        )?;
    }

    let mut suites = Vec::with_capacity(test_units.len());
    for unit in test_units {
        let Some(exe) = rustc_args::artifacts(graph, layout, unit).link else {
            return Err(Error::invariant(
                "engine.test_io",
                format!("missing compiled binary for {}", graph.label(unit)),
            ));
        };
        let header = format_suite_header(plan, unit, &exe);
        let mut argv = vec![exe.to_string_lossy().into_owned()];
        if let Some(name) = &plan.args.test_name {
            argv.push(name.clone());
        }
        argv.extend(plan.args.test_args.iter().cloned());
        let workdir = graph.pkg(unit).manifest.dir.clone();
        suites.push(SuiteSpec {
            unit,
            exe,
            header,
            workdir,
            argv,
        });
    }

    let workers = effective_workers(plan.jobs, plan.args.sequential, suites.len());
    let mut failure: Option<(i32, &'static str)> = None;
    let mut stopped = false;
    let mut diagnostics = Vec::new();
    let mut fallback_stderr = String::new();

    if !suites.is_empty() {
        if workers == 1 {
            let _bridge = SignalBridge::new(cancel);
            for spec in &suites {
                if check_cancel(cancel) {
                    if failure.is_none() {
                        failure = Some((130, "cancelled"));
                    }
                    stopped = true;
                    break;
                }
                if !spec.header.is_empty() {
                    eprintln!("{}", spec.header);
                }
                let u = &graph.units[spec.unit];
                let is_it = matches!(u.key.target, Target::Test(_));
                let env = rustc_args::test_binary_env(
                    plan,
                    layout,
                    u.key.pkg,
                    &graph.crate_name(spec.unit),
                    graph.own_run(spec.unit),
                    &map.plugins[spec.unit],
                    runs,
                    outs,
                    &u.key.features,
                    is_it,
                );
                let outcome = sched.run_ephemeral(EphemeralRequest {
                    program: spec.exe.clone(),
                    argv: spec.argv.clone(),
                    workdir: spec.workdir.clone(),
                    env,
                    cancel: Some(cancel.clone()),
                    sink: Box::new(TestSink { json_output }),
                    sandbox: None,
                    stdio: EphemeralStdio::PipedNullStdin,
                })?;
                if outcome.outcome == ProcessOutcome::Cancelled {
                    if failure.is_none() {
                        failure = Some((130, "cancelled"));
                    }
                    stopped = true;
                    break;
                }
                let parsed = parse_test_output(&outcome.stdout);
                summary.suites += 1;
                summary.passed += parsed.passed;
                summary.failed += parsed.failed;
                summary.ignored += parsed.ignored;
                if let Some((exit, state, _)) = map_failure(outcome.outcome) {
                    let unit_label = graph.label(spec.unit);
                    collect_suite_failure_diagnostics(
                        &plan.inputs.workspace_root,
                        &unit_label,
                        Some(unit_label.clone()),
                        &outcome,
                        &mut diagnostics,
                        &mut fallback_stderr,
                    );
                    if !parsed.failing.is_empty() {
                        eprintln!(
                            "error: test failed, failing tests: {}",
                            parsed.failing.join(", ")
                        );
                    }
                    if failure.is_none() {
                        failure = Some((exit, state));
                    }
                    if !plan.args.no_fail_fast {
                        stopped = true;
                        break;
                    }
                }
            }
        } else {
            let (par_failure, par_stopped) = run_parallel_suites(
                plan,
                layout,
                map,
                runs,
                outs,
                sched,
                cancel,
                &suites,
                workers,
                json_output,
                &mut summary,
                &mut diagnostics,
                &mut fallback_stderr,
            )?;
            failure = par_failure;
            stopped = par_stopped;
        }
    }

    if !stopped && !graph.doctests.is_empty() {
        let _bridge = SignalBridge::new(cancel);
        for dt in &graph.doctests {
            if check_cancel(cancel) {
                if failure.is_none() {
                    failure = Some((130, "cancelled"));
                }
                break;
            }
            run_doctest(
                plan,
                layout,
                dt,
                runs,
                outs,
                sched,
                cancel,
                json_output,
                &mut summary,
                &mut failure,
                &mut stopped,
                &mut diagnostics,
                &mut fallback_stderr,
            )?;
            if stopped {
                break;
            }
        }
    }

    let (exit, state) = failure.unwrap_or((0, "exited"));
    Ok(TestRunOutcome {
        exit,
        state,
        summary,
        diagnostics,
        fallback_stderr,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_parallel_suites(
    plan: &EnginePlan,
    layout: &Layout,
    map: &BuildMap,
    runs: &[Option<Directives>],
    outs: &[PathBuf],
    sched: &Scheduler<'_>,
    cancel: &CancelToken,
    suites: &[SuiteSpec],
    workers: u32,
    json_output: bool,
    summary: &mut TestSummary,
    diagnostics: &mut Vec<DiagnosticSummary>,
    fallback_stderr: &mut String,
) -> Result<(Option<(i32, &'static str)>, bool)> {
    let graph = &plan.graph;
    let (ev_tx, ev_rx) = mpsc::channel::<RunnerEvent>();
    let next_idx = AtomicUsize::new(0);
    let stop_dispatch = AtomicBool::new(false);
    let mut fatal_err: Option<Error> = None;
    let mut primary_failure: Option<(i32, &'static str)> = None;
    let mut any_cancelled = false;
    let mut user_terminated = false;

    std::thread::scope(|s| {
        for _ in 0..workers {
            let tx = ev_tx.clone();
            s.spawn(|| {
                let _floor = xqua_os::rank_floor(91);
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut guard = WorkerPanicGuard {
                        armed: true,
                        stop_dispatch: &stop_dispatch,
                        cancel,
                        ev_tx: &tx,
                    };
                    while !stop_dispatch.load(Ordering::Acquire) {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= suites.len() || check_cancel(cancel) {
                            break;
                        }
                        #[cfg(feature = "test-hooks")]
                        maybe_test_worker_panic(idx);
                        let spec = &suites[idx];
                        let u = &graph.units[spec.unit];
                        let is_it = matches!(u.key.target, Target::Test(_));
                        let mut env = rustc_args::test_binary_env(
                            plan,
                            layout,
                            u.key.pkg,
                            &graph.crate_name(spec.unit),
                            graph.own_run(spec.unit),
                            &map.plugins[spec.unit],
                            runs,
                            outs,
                            &u.key.features,
                            is_it,
                        );
                        apply_test_threads_env(&mut env, plan.jobs, workers, &plan.args.test_args);
                        match sched.run_ephemeral(EphemeralRequest {
                            program: spec.exe.clone(),
                            argv: spec.argv.clone(),
                            workdir: spec.workdir.clone(),
                            env,
                            cancel: Some(cancel.clone()),
                            sink: Box::new(NullSink),
                            sandbox: None,
                            stdio: EphemeralStdio::PipedNullStdin,
                        }) {
                            Ok(outcome) => {
                                if !plan.args.no_fail_fast
                                    && (matches!(
                                        outcome.outcome,
                                        ProcessOutcome::Exited { exit } if exit != 0
                                    ) || matches!(
                                        outcome.outcome,
                                        ProcessOutcome::Signaled { .. }
                                    ))
                                {
                                    stop_dispatch.store(true, Ordering::Release);
                                    cancel.cancel();
                                }
                                let _ = tx.send(RunnerEvent::SuiteDone {
                                    suite_idx: idx,
                                    outcome,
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
                Ok(RunnerEvent::SuiteDone { suite_idx, outcome }) => {
                    if outcome.outcome == ProcessOutcome::Cancelled {
                        any_cancelled = true;
                    } else {
                        let parsed = parse_test_output(&outcome.stdout);
                        flush_suite_output(
                            &suites[suite_idx].header,
                            &outcome,
                            &parsed.failing,
                            json_output,
                        );
                        summary.suites += 1;
                        summary.passed += parsed.passed;
                        summary.failed += parsed.failed;
                        summary.ignored += parsed.ignored;
                        if let Some((exit, state, false)) = map_failure(outcome.outcome) {
                            let unit_label = graph.label(suites[suite_idx].unit);
                            collect_suite_failure_diagnostics(
                                &plan.inputs.workspace_root,
                                &unit_label,
                                Some(unit_label.clone()),
                                &outcome,
                                diagnostics,
                                fallback_stderr,
                            );
                            primary_failure.get_or_insert((exit, state));
                            if !plan.args.no_fail_fast {
                                stop_dispatch.store(true, Ordering::Release);
                                cancel.cancel();
                            }
                        }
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
    let cancelled = user_terminated || any_cancelled || cancel.is_cancelled();
    let failure = primary_failure.or_else(|| cancelled.then_some((130, "cancelled")));
    let stopped = failure.is_some() && (!plan.args.no_fail_fast || cancelled);
    Ok((failure, stopped))
}

#[allow(clippy::too_many_arguments)]
fn run_doctest(
    plan: &EnginePlan,
    layout: &Layout,
    dt: &DoctestPlan,
    runs: &[Option<Directives>],
    outs: &[PathBuf],
    sched: &Scheduler<'_>,
    cancel: &CancelToken,
    json_output: bool,
    summary: &mut TestSummary,
    failure: &mut Option<(i32, &'static str)>,
    stopped: &mut bool,
    diagnostics: &mut Vec<DiagnosticSummary>,
    fallback_stderr: &mut String,
) -> Result<()> {
    eprintln!("   Doc-tests {}", dt.crate_name);
    let inv = rustc_args::rustdoc_invocation(plan, layout, dt, runs, outs);
    let outcome = sched.run_ephemeral(EphemeralRequest {
        program: inv.program,
        argv: inv.argv,
        workdir: inv.cwd,
        env: inv.env,
        cancel: Some(cancel.clone()),
        sink: Box::new(TestSink { json_output }),
        sandbox: None,
        stdio: EphemeralStdio::PipedNullStdin,
    })?;
    if outcome.outcome == ProcessOutcome::Cancelled {
        if failure.is_none() {
            *failure = Some((130, "cancelled"));
        }
        *stopped = true;
        return Ok(());
    }
    let parsed = parse_test_output(&outcome.stdout);
    summary.suites += 1;
    summary.doctests_passed += parsed.passed;
    summary.doctests_failed += parsed.failed;
    if let Some((exit, state, _)) = map_failure(outcome.outcome) {
        let pkg = &plan.graph.packages[dt.pkg].manifest;
        let unit_label = format!("{} {} (doctest)", pkg.name, pkg.version);
        collect_suite_failure_diagnostics(
            &plan.inputs.workspace_root,
            &unit_label,
            Some(unit_label.clone()),
            &outcome,
            diagnostics,
            fallback_stderr,
        );
        if !parsed.failing.is_empty() {
            eprintln!(
                "error: doctest failed, failing tests: {}",
                parsed.failing.join(", ")
            );
        }
        if failure.is_none() {
            *failure = Some((exit, state));
        }
        if !plan.args.no_fail_fast {
            *stopped = true;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        apply_test_threads_env(&mut env, 8, 1, &[]);
        assert_eq!(xqua_os::env_get(&env, "RUST_TEST_THREADS"), None);

        let mut env = BTreeMap::new();
        apply_test_threads_env(&mut env, 8, 2, &[]);
        assert_eq!(xqua_os::env_get(&env, "RUST_TEST_THREADS"), Some("4"));

        let mut env = BTreeMap::new();
        apply_test_threads_env(&mut env, 3, 2, &[]);
        assert_eq!(xqua_os::env_get(&env, "RUST_TEST_THREADS"), Some("1"));

        let mut env = BTreeMap::new();
        apply_test_threads_env(&mut env, 8, 2, &["--test-threads=3".to_string()]);
        assert_eq!(xqua_os::env_get(&env, "RUST_TEST_THREADS"), None);

        let mut env = BTreeMap::new();
        apply_test_threads_env(
            &mut env,
            8,
            2,
            &["--test-threads".to_string(), "3".to_string()],
        );
        assert_eq!(xqua_os::env_get(&env, "RUST_TEST_THREADS"), None);

        let mut env = BTreeMap::new();
        xqua_os::env_upsert(&mut env, "RUST_TEST_THREADS", "6".to_string());
        apply_test_threads_env(&mut env, 8, 2, &[]);
        assert_eq!(xqua_os::env_get(&env, "RUST_TEST_THREADS"), Some("6"));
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
}
