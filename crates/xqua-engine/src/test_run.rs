//! Native test runner: executes compiled test binaries and `rustdoc --test`
//! doctests sequentially in Cargo order through [`Scheduler::run_ephemeral`].

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use xqua_build::{
    CancelToken, EphemeralRequest, EphemeralStdio, ProcessOutcome, Scheduler, Sink, Stream,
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
}

struct TestSink {
    json_output: bool,
}

impl Sink for TestSink {
    fn data(&mut self, stream: Stream, bytes: &[u8]) {
        use std::io::Write;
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

fn suite_header(plan: &EnginePlan, unit: usize, exe: &Path) {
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
            eprintln!(
                "     Running unittests {} ({})",
                shown.display(),
                exe.display()
            );
        }
        Target::BinTest(i) => {
            let shown = display_source(plan, pkg, &m.bins[i].path);
            eprintln!(
                "     Running unittests {} ({})",
                shown.display(),
                exe.display()
            );
        }
        Target::Test(i) => {
            let shown = display_source(plan, pkg, &m.tests[i].path);
            eprintln!("     Running {} ({})", shown.display(), exe.display());
        }
        _ => {}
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

/// Run compiled test binaries and doctests sequentially in Cargo order.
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
        });
    }
    let needs_tmp = !graph.doctests.is_empty()
        || test_units
            .iter()
            .any(|&u| matches!(graph.units[u].key.target, Target::Test(_)));
    if needs_tmp {
        host.barrier()?;
        let tmp = plan.ctx.root.join("target/tmp");
        std::fs::create_dir_all(&tmp)
            .map_err(|e| Error::invariant("engine.test_io", e.to_string()))?;
    }

    let mut failure: Option<(i32, &'static str)> = None;
    let mut stopped = false;

    for unit in test_units {
        if check_cancel(cancel) {
            if failure.is_none() {
                failure = Some((130, "cancelled"));
            }
            stopped = true;
            break;
        }
        let Some(exe) = rustc_args::artifacts(graph, layout, unit).link else {
            return Err(Error::invariant(
                "engine.test_io",
                format!("missing compiled binary for {}", graph.label(unit)),
            ));
        };
        suite_header(plan, unit, &exe);
        let mut argv = vec![exe.to_string_lossy().into_owned()];
        if let Some(name) = &plan.args.test_name {
            argv.push(name.clone());
        }
        argv.extend(plan.args.test_args.iter().cloned());
        let u = &graph.units[unit];
        let is_it = matches!(u.key.target, Target::Test(_));
        let env = rustc_args::test_binary_env(
            plan,
            layout,
            u.key.pkg,
            &graph.crate_name(unit),
            graph.own_run(unit),
            &map.plugins[unit],
            runs,
            outs,
            &u.key.features,
            is_it,
        );
        let outcome = sched.run_ephemeral(EphemeralRequest {
            program: exe,
            argv,
            workdir: graph.pkg(unit).manifest.dir.clone(),
            env,
            cancel: Some(cancel.clone()),
            sink: Box::new(TestSink { json_output }),
            sandbox: None,
            stdio: EphemeralStdio::PipedNullStdin,
        })?;
        let parsed = parse_test_output(&outcome.stdout);
        summary.suites += 1;
        summary.passed += parsed.passed;
        summary.failed += parsed.failed;
        summary.ignored += parsed.ignored;
        if let Some((exit, state, cancelled)) = map_failure(outcome.outcome) {
            if !parsed.failing.is_empty() {
                eprintln!(
                    "error: test failed, failing tests: {}",
                    parsed.failing.join(", ")
                );
            }
            if failure.is_none() {
                failure = Some((exit, state));
            }
            if cancelled || !plan.args.no_fail_fast {
                stopped = true;
                break;
            }
        }
    }

    if !stopped {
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
    })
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
    let parsed = parse_test_output(&outcome.stdout);
    summary.suites += 1;
    summary.doctests_passed += parsed.passed;
    summary.doctests_failed += parsed.failed;
    if let Some((exit, state, cancelled)) = map_failure(outcome.outcome) {
        if !parsed.failing.is_empty() {
            eprintln!(
                "error: doctest failed, failing tests: {}",
                parsed.failing.join(", ")
            );
        }
        if failure.is_none() {
            *failure = Some((exit, state));
        }
        if cancelled || !plan.args.no_fail_fast {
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
}
