//! Native benchmark runner (`xqua bench`) and repo-agnostic dev-loop profiler
//! (`xqua bench loop`).

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use xqua_build::{EphemeralStdio, IN_ACTION_ENV, Sink, Stream};
use xqua_eco_rust::{
    build_manifest::{BuildDepKind, parse_build_manifest},
    manifest::{discover_root, load_workspace},
};
use xqua_engine::{BenchBin, EngineArgs, NativeCeiling, RootBin, parse_engine_argv};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, ReadPatchMode, Result, SandboxMode};

use crate::{
    build,
    exec::{BinRun, run_bin},
    output::ProgressArg,
};

/// `xqua bench` arguments (and `xqua bench loop` subcommand).
#[derive(Args, Debug)]
#[command(args_conflicts_with_subcommands = true)]
pub struct BenchArgs {
    #[command(subcommand)]
    pub sub: Option<BenchSub>,
    /// Session to benchmark in; defaults to the session whose worktree contains cwd.
    #[arg(long = "in")]
    pub in_session: Option<String>,
    /// Path to Cargo.toml.
    #[arg(long = "manifest-path", value_name = "PATH")]
    pub manifest_path: Option<PathBuf>,
    /// Directory for all generated artifacts.
    #[arg(long = "target-dir", value_name = "PATH")]
    pub target_dir: Option<PathBuf>,
    /// Package(s) to benchmark.
    #[arg(short = 'p', long = "package", value_name = "SPEC")]
    pub packages: Vec<String>,
    /// Benchmark all packages in the workspace.
    #[arg(long = "workspace", alias = "all")]
    pub workspace: bool,
    /// Exclude package(s) from workspace benchmarking.
    #[arg(long = "exclude", value_name = "SPEC")]
    pub exclude: Vec<String>,
    /// Benchmark only the specified `[[bench]]` target(s).
    #[arg(long = "bench", value_name = "NAME")]
    pub bench: Vec<String>,
    /// Space- or comma-separated features to activate.
    #[arg(short = 'F', long = "features", value_name = "FEATURES")]
    pub features: Vec<String>,
    /// Activate all available features.
    #[arg(long = "all-features")]
    pub all_features: bool,
    /// Do not activate the `default` feature.
    #[arg(long = "no-default-features")]
    pub no_default_features: bool,
    /// Number of parallel build jobs.
    #[arg(short = 'j', long = "jobs", value_name = "N")]
    pub jobs: Option<u32>,
    /// Compile benchmarks without running them.
    #[arg(long = "no-run")]
    pub no_run: bool,
    /// Restrict benchmarks to packages affected by current changes.
    #[arg(long = "affected")]
    pub affected: bool,
    /// Base git ref for `--affected` diffing.
    #[arg(long = "base", value_name = "REF")]
    pub base: Option<String>,
    /// Sandbox mode: auto, require, or off.
    #[arg(long, value_name = "MODE")]
    pub sandbox: Option<String>,
    /// Input verification mode: auto, require, or off.
    #[arg(long = "read-patch", value_name = "MODE")]
    pub read_patch: Option<String>,
    /// Save benchmark timings under `<engine_dir>/bench-baselines/<NAME>.json`.
    #[arg(long = "save-baseline", value_name = "NAME")]
    pub save_baseline: Option<String>,
    /// Compare benchmark timings against a previously saved baseline.
    #[arg(long = "compare", value_name = "NAME")]
    pub compare: Option<String>,
    /// Maximum allowed regression percentage before failing with `bench.regression`.
    #[arg(long = "max-regression", value_name = "PCT", default_value_t = 5.0)]
    pub max_regression: f64,
    /// Suppress progress output.
    #[arg(short = 'q', long)]
    pub quiet: bool,
    /// Progress output mode: auto, plain, or off.
    #[arg(long, value_enum, default_value_t = ProgressArg::Auto)]
    pub progress: ProgressArg,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
    /// Arguments passed through to each benchmark binary after `--`.
    #[arg(last = true, allow_hyphen_values = true, value_name = "BENCH_ARG")]
    pub bench_args: Vec<String>,
    /// The bound of a native run.
    #[arg(skip)]
    pub ceiling: Option<NativeCeiling>,
}

/// Subcommands of `xqua bench`.
#[derive(Subcommand, Debug)]
pub enum BenchSub {
    /// Repo-agnostic dev-loop self-profiler (warm no-op, reversible edit, optional test replay).
    Loop(BenchLoopArgs),
}

/// Arguments for `xqua bench loop`.
#[derive(Args, Debug)]
pub struct BenchLoopArgs {
    /// Session to profile in; defaults to the session whose worktree contains cwd.
    #[arg(long = "in")]
    pub in_session: Option<String>,
    /// Path to Cargo.toml.
    #[arg(long = "manifest-path", value_name = "PATH")]
    pub manifest_path: Option<PathBuf>,
    /// Number of measured iterations per phase (default: 3).
    #[arg(long = "runs", value_name = "N", default_value_t = 3)]
    pub runs: u32,
    /// Leaf `.rs` file to apply a reversible comment edit to (auto-selected when omitted).
    #[arg(long = "edit-file", value_name = "PATH")]
    pub edit_file: Option<PathBuf>,
    /// Package to check/test during profiling.
    #[arg(short = 'p', long = "package", value_name = "PKG")]
    pub package: Option<String>,
    /// Also measure cached `xqua test` replay timings.
    #[arg(long = "test")]
    pub test: bool,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
}

impl BenchArgs {
    /// True when `--json` was requested on either `xqua bench` or `xqua bench loop`.
    pub fn json(&self) -> bool {
        match &self.sub {
            Some(BenchSub::Loop(loop_args)) => loop_args.json,
            None => self.json,
        }
    }

    /// Canonical command name for JSON envelopes.
    pub fn command(&self) -> &'static str {
        match &self.sub {
            Some(BenchSub::Loop(_)) => "bench loop",
            None => "bench",
        }
    }
}

/// One parsed `test <name> ... bench: <ns> ns/iter` entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BenchCase {
    pub name: String,
    pub ns_per_iter: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deviation_ns: Option<f64>,
}

/// Execution summary for one compiled benchmark target binary.
#[derive(Clone, Debug, Serialize)]
struct BenchTargetResult {
    package: String,
    bench: String,
    harness: bool,
    exit: i32,
    wall_ms: u64,
    cases: Vec<BenchCase>,
    #[serde(skip_serializing_if = "String::is_empty")]
    stdout: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    stderr: String,
}

/// Stored baseline file at `<engine_dir>/bench-baselines/<name>.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct BenchBaseline {
    v: u32,
    name: String,
    saved_at_ms: u64,
    entries: BTreeMap<String, BaselineEntry>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct BaselineEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    ns_per_iter: Option<f64>,
    wall_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
struct ComparisonItem {
    key: String,
    metric: &'static str,
    baseline: f64,
    current: f64,
    delta_pct: f64,
    regressed: bool,
}

struct NullSink;

impl Sink for NullSink {
    fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
}

/// RAII guard that ALWAYS restores exact original file bytes on drop.
struct FileRestoreGuard {
    path: PathBuf,
    original: Vec<u8>,
}

impl FileRestoreGuard {
    fn new(path: PathBuf) -> Result<Self> {
        let original = std::fs::read(&path).map_err(|e| Error::from_io("bench.edit_read", e))?;
        Ok(Self { path, original })
    }

    fn write_probe(&self, iteration: u32) -> Result<()> {
        let mut content = self.original.clone();
        if !content.is_empty() && !content.ends_with(b"\n") {
            content.push(b'\n');
        }
        content.extend_from_slice(format!("// xqua-bench-loop-probe-{iteration}\n").as_bytes());
        std::fs::write(&self.path, &content).map_err(|e| Error::from_io("bench.edit_write", e))
    }

    fn restore_now(&self) -> Result<()> {
        std::fs::write(&self.path, &self.original)
            .map_err(|e| Error::from_io("bench.edit_restore", e))
    }
}

impl Drop for FileRestoreGuard {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.path, &self.original);
    }
}

/// Dispatch `xqua bench` or `xqua bench loop`, returning `(json_data, human_text, exit_code)`.
pub fn run(home: &Home, host: &Host<'_>, args: &BenchArgs) -> Result<(Value, String, i32)> {
    match &args.sub {
        Some(BenchSub::Loop(loop_args)) => run_loop(home, host, loop_args),
        None => run_bench(home, host, args),
    }
}

fn validate_baseline_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        return Err(Error::usage(
            "bench.bad_baseline_name",
            format!(
                "baseline name `{name}` must contain only ASCII letters, digits, `.`, `-`, or `_`"
            ),
        ));
    }
    Ok(())
}

/// Parse libtest benchmark output lines:
/// `test <name> ... bench:       1,234 ns/iter (+/- 56)`
pub fn parse_bench_output(stdout: &str) -> Vec<BenchCase> {
    let mut cases = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        let Some(after_test) = line.strip_prefix("test ") else {
            continue;
        };
        let Some((name_part, bench_part)) = after_test.split_once(" ... bench:") else {
            continue;
        };
        let name = name_part.trim();
        if name.is_empty() {
            continue;
        }
        let rest = bench_part.trim();
        let Some((ns_raw, after_ns)) = rest.split_once("ns/iter") else {
            continue;
        };
        let ns_clean: String = ns_raw
            .trim()
            .chars()
            .filter(|c| *c != ',' && *c != '_')
            .collect();
        let Ok(ns_per_iter) = ns_clean.parse::<f64>() else {
            continue;
        };
        if !ns_per_iter.is_finite() || ns_per_iter < 0.0 {
            continue;
        }
        let deviation_ns = after_ns.split_once("(+/-").and_then(|(_, tail)| {
            let num = tail.split(')').next()?.trim();
            let clean: String = num.chars().filter(|c| *c != ',' && *c != '_').collect();
            clean.parse::<f64>().ok().filter(|v| v.is_finite())
        });
        cases.push(BenchCase {
            name: name.to_string(),
            ns_per_iter,
            deviation_ns,
        });
    }
    cases
}

fn collect_entries(results: &[BenchTargetResult]) -> BTreeMap<String, BaselineEntry> {
    let mut entries = BTreeMap::new();
    for target in results {
        if target.exit != 0 {
            continue;
        }
        if target.cases.is_empty() {
            let key = format!("{}::{}", target.package, target.bench);
            entries.insert(
                key,
                BaselineEntry {
                    ns_per_iter: None,
                    wall_ms: target.wall_ms,
                },
            );
        } else {
            for case in &target.cases {
                let key = format!("{}::{}::{}", target.package, target.bench, case.name);
                entries.insert(
                    key,
                    BaselineEntry {
                        ns_per_iter: Some(case.ns_per_iter),
                        wall_ms: target.wall_ms,
                    },
                );
            }
        }
    }
    entries
}

fn compare_entries(
    baseline: &BTreeMap<String, BaselineEntry>,
    current: &BTreeMap<String, BaselineEntry>,
    max_regression: f64,
) -> Vec<ComparisonItem> {
    let mut out = Vec::new();
    for (key, cur) in current {
        let Some(base) = baseline.get(key) else {
            continue;
        };
        let (metric, base_val, cur_val) = match (base.ns_per_iter, cur.ns_per_iter) {
            (Some(b), Some(c)) if b > 0.0 => ("ns_per_iter", b, c),
            _ if base.wall_ms > 0 => ("wall_ms", base.wall_ms as f64, cur.wall_ms as f64),
            _ => continue,
        };
        let delta_pct = ((cur_val - base_val) / base_val) * 100.0;
        let regressed = delta_pct > max_regression;
        out.push(ComparisonItem {
            key: key.clone(),
            metric,
            baseline: base_val,
            current: cur_val,
            delta_pct,
            regressed,
        });
    }
    out
}

fn run_bench(home: &Home, host: &Host<'_>, args: &BenchArgs) -> Result<(Value, String, i32)> {
    if args.base.is_some() && !args.affected {
        return Err(Error::usage(
            "bench.base_requires_affected",
            "--base requires --affected",
        ));
    }
    if !args.max_regression.is_finite() || args.max_regression < 0.0 {
        return Err(Error::usage(
            "bench.bad_max_regression",
            "--max-regression must be a finite non-negative percentage",
        ));
    }
    if let Some(name) = &args.save_baseline {
        validate_baseline_name(name)?;
    }
    if let Some(name) = &args.compare {
        validate_baseline_name(name)?;
    }

    let config = home.config(host)?;
    let cli_sandbox = match &args.sandbox {
        Some(text) => Some(SandboxMode::parse(text).ok_or_else(|| {
            Error::usage("bench.bad_sandbox", "sandbox must be auto, require, or off")
        })?),
        None => None,
    };
    let mut sandbox_mode = cli_sandbox.unwrap_or(config.build_sandbox);
    if let Some(ceiling) = args.ceiling {
        sandbox_mode = ceiling.tighten(sandbox_mode);
    }

    let cli_read_patch = match &args.read_patch {
        Some(text) => Some(ReadPatchMode::parse(text).ok_or_else(|| {
            Error::usage(
                "bench.bad_read_patch",
                "read-patch must be auto, require, or off",
            )
        })?),
        None => None,
    };

    let cwd = std::env::current_dir().map_err(|e| Error::from_io("run.cwd", e))?;
    let (context, canon_mp) = build::resolve_context_for_manifest(
        home,
        host,
        args.in_session.as_deref(),
        &cwd,
        args.manifest_path.as_deref(),
    )?;

    let mut packages = args.packages.clone();
    let mut workspace = args.workspace;
    let excludes = args.exclude.clone();

    if args.affected {
        let request = xqua_intel::ImpactRequest {
            base_ref: args.base.clone(),
            session_base_commit: build::session_base_commit(&context),
            ..xqua_intel::ImpactRequest::default()
        };
        if let Ok(impact) = crate::intel::compute_impact_auto(home, host, &cwd, &request, true) {
            let widened = impact.widened == xqua_intel::WideningScope::Workspace;
            if !widened {
                let mut affected_pkgs: BTreeSet<String> =
                    impact.affected_packages.into_iter().collect();
                affected_pkgs.extend(impact.affected_check_packages);
                for ex in &excludes {
                    affected_pkgs.remove(ex);
                }
                if !packages.is_empty() {
                    let allowed: BTreeSet<String> = packages.iter().cloned().collect();
                    affected_pkgs.retain(|p| allowed.contains(p));
                }
                if affected_pkgs.is_empty() {
                    let data = json!({
                        "exit": 0,
                        "phase": "bench",
                        "affected": true,
                        "skipped": true,
                        "benchmarks": [],
                    });
                    let human = if args.quiet {
                        String::new()
                    } else {
                        "xqua bench: no affected packages to benchmark".to_string()
                    };
                    return Ok((data, human, 0));
                }
                packages = affected_pkgs.into_iter().collect();
                workspace = false;
            }
        }
    }

    let mut engine_args = EngineArgs::for_bench(
        packages,
        excludes,
        workspace,
        args.bench.clone(),
        &args.features,
        args.no_default_features,
        args.all_features,
        args.jobs,
        args.no_run,
    )?;
    engine_args.set_presentation(args.quiet, args.progress.into_mode());
    if let Some(td) = &args.target_dir {
        engine_args.set_target_dir(xqua_bridge::validate_target_dir_raw(&td.to_string_lossy())?);
    }
    if let Some(mp) = canon_mp {
        engine_args.set_manifest_path(mp);
    }
    if let Some(mode) = cli_read_patch {
        engine_args.set_read_patch(mode);
    }
    if let Some(mode) = cli_sandbox {
        engine_args.set_sandbox_override(mode);
    }
    if let Some(ceiling) = args.ceiling {
        engine_args.set_ceiling(ceiling);
    }

    // Phase 1: compile selected benchmark targets under ProfileName::Bench.
    let built = build::run_engine_exec(
        home,
        host,
        &context,
        &engine_args,
        args.json,
        sandbox_mode,
        &cwd,
        crate::remote::RemoteFlags::default(),
    )?;
    if built.done.run.exit != 0 {
        let exit = built.done.run.exit;
        let data = json!({
            "exit": exit,
            "phase": "build",
            "build": built.data,
        });
        return Ok((data, String::new(), exit));
    }

    let bench_bins: Vec<BenchBin> = built.done.run.bench_bins.clone();
    if args.no_run {
        let compiled: Vec<Value> = bench_bins
            .iter()
            .map(|b| {
                json!({
                    "package": b.package,
                    "bench": b.name,
                    "harness": b.harness,
                    "path": b.path.to_string_lossy(),
                })
            })
            .collect();
        let data = json!({
            "exit": 0,
            "phase": "build",
            "no_run": true,
            "compiled": compiled,
            "build": built.data,
        });
        let human = if args.quiet {
            String::new()
        } else {
            format!(
                "xqua bench: compiled {} benchmark target(s) (--no-run)",
                bench_bins.len()
            )
        };
        return Ok((data, human, 0));
    }

    // Phase 2: execute each benchmark binary inside xqua's sandbox posture.
    let mut base_env: BTreeMap<String, String> = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .collect();
    #[cfg(windows)]
    base_env.retain(|k, _| !k.eq_ignore_ascii_case(IN_ACTION_ENV));
    #[cfg(not(windows))]
    base_env.remove(IN_ACTION_ENV);
    crate::lock_wait::pass_on(&mut base_env);

    let store_hold = xqua_engine::hold_shared_store(home, host, None)?;
    let mut results = Vec::with_capacity(bench_bins.len());
    let mut first_failure: Option<i32> = None;

    for bench in &bench_bins {
        let mut run_args = Vec::with_capacity(1 + args.bench_args.len());
        run_args.push("--bench".to_string());
        run_args.extend(args.bench_args.iter().cloned());

        let root_bin = RootBin {
            package: bench.package.clone(),
            name: bench.name.clone(),
            path: bench.path.clone(),
            manifest_dir: bench.manifest_dir.clone(),
        };
        let outcome = run_bin(
            home,
            host,
            &built.done,
            &root_bin,
            BinRun {
                args: &run_args,
                cwd: cwd.clone(),
                env: base_env.clone(),
                sandbox: sandbox_mode,
                network: false,
                stdio: EphemeralStdio::PipedNullStdin,
                sink: Box::new(NullSink),
                kill_leftovers: false,
                grants: None,
                jobs: args.jobs,
            },
        )?;
        let exit = outcome.outcome.exit_code();
        let stdout = String::from_utf8_lossy(&outcome.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&outcome.stderr).into_owned();
        if !args.json && !args.quiet {
            if !stdout.is_empty() {
                print!("{stdout}");
            }
            if !stderr.is_empty() {
                eprint!("{stderr}");
            }
        }
        if exit != 0 && first_failure.is_none() {
            first_failure = Some(exit);
        }
        let cases = parse_bench_output(&stdout);
        results.push(BenchTargetResult {
            package: bench.package.clone(),
            bench: bench.name.clone(),
            harness: bench.harness,
            exit,
            wall_ms: outcome.duration_ms,
            cases,
            stdout,
            stderr,
        });
    }
    drop(store_hold);

    let entries = collect_entries(&results);
    let baselines_dir = built.done.run.engine_dir.join("bench-baselines");

    // Save baseline when requested and all benchmarks succeeded.
    let mut saved_baseline_path: Option<PathBuf> = None;
    if let Some(name) = &args.save_baseline
        && first_failure.is_none()
    {
        let baseline = BenchBaseline {
            v: 1,
            name: name.clone(),
            saved_at_ms: host.clock.wall_ms(),
            entries: entries.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&baseline)
            .map_err(|e| Error::operational("bench.baseline_encode", e.to_string()))?;
        let dst = baselines_dir.join(format!("{name}.json"));
        xqua_os::atomic_write(host.fs, &baselines_dir, &dst, &bytes, FileMode::Private)
            .map_err(|e| Error::from_io("bench.baseline_write", e))?;
        saved_baseline_path = Some(dst);
    }

    // Compare against saved baseline when requested.
    let mut comparison_json = Value::Null;
    let mut regressions: Vec<ComparisonItem> = Vec::new();
    if let Some(name) = &args.compare {
        let src = baselines_dir.join(format!("{name}.json"));
        let raw = host.fs.read(&src).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::operational(
                    "bench.baseline_not_found",
                    format!("benchmark baseline `{name}` not found at {}", src.display()),
                )
            } else {
                Error::from_io("bench.baseline_read", e)
            }
        })?;
        let saved: BenchBaseline = serde_json::from_slice(&raw).map_err(|e| {
            Error::operational(
                "bench.baseline_corrupt",
                format!("invalid benchmark baseline `{name}`: {e}"),
            )
        })?;
        let items = compare_entries(&saved.entries, &entries, args.max_regression);
        regressions = items.iter().filter(|i| i.regressed).cloned().collect();
        comparison_json = json!({
            "baseline": name,
            "max_regression_pct": args.max_regression,
            "items": items,
            "regressions": regressions,
        });
    }

    if !regressions.is_empty() {
        let summary: Vec<String> = regressions
            .iter()
            .map(|r| {
                format!(
                    "{}: {:.2} -> {:.2} {} (+{:.2}% > {:.2}%)",
                    r.key, r.baseline, r.current, r.metric, r.delta_pct, args.max_regression
                )
            })
            .collect();
        let mut err = Error::operational(
            "bench.regression",
            format!(
                "{} benchmark(s) regressed past {:.2}%: {}",
                regressions.len(),
                args.max_regression,
                summary.join("; ")
            ),
        );
        err.detail.insert("regressions".to_string(), summary);
        return Err(err);
    }

    let exit = first_failure.unwrap_or(0);
    let mut data = json!({
        "exit": exit,
        "phase": "bench",
        "benchmarks": results,
        "build": built.data,
    });
    if let Some(path) = &saved_baseline_path {
        data["saved_baseline"] = json!({
            "name": args.save_baseline,
            "path": path.to_string_lossy(),
        });
    }
    if !comparison_json.is_null() {
        data["comparison"] = comparison_json;
    }

    let human = if args.quiet {
        String::new()
    } else {
        let mut lines = Vec::new();
        for r in &results {
            if r.cases.is_empty() {
                lines.push(format!(
                    "bench {}::{}  wall={}ms  exit={}",
                    r.package, r.bench, r.wall_ms, r.exit
                ));
            } else {
                lines.push(format!(
                    "bench {}::{}  cases={}  wall={}ms  exit={}",
                    r.package,
                    r.bench,
                    r.cases.len(),
                    r.wall_ms,
                    r.exit
                ));
            }
        }
        if let Some(name) = &args.save_baseline
            && saved_baseline_path.is_some()
        {
            lines.push(format!("saved baseline `{name}`"));
        }
        if let Some(name) = &args.compare {
            lines.push(format!(
                "compared against baseline `{name}` (max regression {:.2}%): ok",
                args.max_regression
            ));
        }
        lines.join("\n")
    };

    Ok((data, human, exit))
}

#[derive(Clone, Debug, Serialize)]
struct LoopCheckSample {
    run: u32,
    wall_ms: u64,
    noop_ms: u64,
    coordinator_ms: u64,
    io_fsyncs: u64,
    executed: usize,
    fresh: usize,
}

#[derive(Clone, Debug, Serialize)]
struct LoopTestSample {
    run: u32,
    wall_ms: u64,
    io_fsyncs: u64,
    executed: usize,
    fresh: usize,
    suites: usize,
    suites_executed: usize,
    suites_replayed: usize,
    passed: usize,
}

#[derive(Clone, Debug, Serialize)]
struct TimingStats {
    min_ms: u64,
    median_ms: u64,
    max_ms: u64,
}

fn summarize_ms(values: &[u64]) -> TimingStats {
    if values.is_empty() {
        return TimingStats {
            min_ms: 0,
            median_ms: 0,
            max_ms: 0,
        };
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let min_ms = sorted[0];
    let max_ms = sorted[sorted.len() - 1];
    let median_ms = sorted[sorted.len() / 2];
    TimingStats {
        min_ms,
        median_ms,
        max_ms,
    }
}

fn auto_select_leaf_rs(
    host: &Host<'_>,
    start_dir: &Path,
    package: Option<&str>,
) -> Result<PathBuf> {
    let (_ws_root, root_manifest) = discover_root(host, Some(start_dir))?;
    let ws = load_workspace(host, &root_manifest)?;
    let mut manifests = Vec::new();
    for member in &ws.members {
        if let Ok(m) = parse_build_manifest(host, &member.manifest_path, Some(&ws)) {
            manifests.push(m);
        }
    }
    if manifests.is_empty() {
        return Err(Error::operational(
            "bench.no_edit_file",
            "could not find a Rust package in workspace; pass --edit-file <path>",
        ));
    }

    let pick_source = |m: &xqua_eco_rust::build_manifest::BuildManifest| -> Option<PathBuf> {
        if let Some(bin) = m.bins.first() {
            let p = m.dir.join(&bin.path);
            if p.is_file() {
                return Some(p);
            }
        }
        if let Some(lib) = &m.lib {
            let p = m.dir.join(&lib.path);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    };

    if let Some(pkg_name) = package {
        let Some(m) = manifests.iter().find(|m| m.name == pkg_name) else {
            return Err(Error::operational(
                "bench.package_not_found",
                format!("package `{pkg_name}` not found in workspace"),
            ));
        };
        return pick_source(m).ok_or_else(|| {
            Error::operational(
                "bench.no_edit_file",
                format!("package `{pkg_name}` has no lib or bin .rs source file"),
            )
        });
    }

    // Prefer a leaf workspace member (one not depended on by any other member).
    let mut depended_on: BTreeSet<String> = BTreeSet::new();
    for m in &manifests {
        for dep in &m.deps {
            if dep.kind != BuildDepKind::Dev {
                depended_on.insert(dep.package.clone());
            }
        }
    }
    for m in &manifests {
        if !depended_on.contains(&m.name)
            && let Some(p) = pick_source(m)
        {
            return Ok(p);
        }
    }
    for m in &manifests {
        if let Some(p) = pick_source(m) {
            return Ok(p);
        }
    }
    Err(Error::operational(
        "bench.no_edit_file",
        "could not auto-select a leaf .rs file; pass --edit-file <path>",
    ))
}

fn build_loop_engine_args(
    subcmd: &str,
    package: Option<&str>,
    manifest_path: Option<&Path>,
) -> Result<EngineArgs> {
    let mut argv = vec!["xqua".to_string(), subcmd.to_string()];
    if let Some(pkg) = package {
        argv.push("-p".to_string());
        argv.push(pkg.to_string());
    }
    let mut parsed = parse_engine_argv(&argv)?.ok_or_else(|| {
        Error::invariant(
            "bench.loop_argv",
            format!("failed to construct engine args for `{subcmd}`"),
        )
    })?;
    parsed.set_presentation(true, xqua_engine::ProgressMode::Off);
    if let Some(mp) = manifest_path {
        parsed.set_manifest_path(mp.to_path_buf());
    }
    Ok(parsed)
}

fn run_loop(home: &Home, host: &Host<'_>, args: &BenchLoopArgs) -> Result<(Value, String, i32)> {
    if args.runs == 0 {
        return Err(Error::usage("bench.bad_runs", "--runs must be at least 1"));
    }
    let config = home.config(host)?;
    let sandbox_mode = config.build_sandbox;
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("run.cwd", e))?;
    let (context, canon_mp) = build::resolve_context_for_manifest(
        home,
        host,
        args.in_session.as_deref(),
        &cwd,
        args.manifest_path.as_deref(),
    )?;

    let check_args = build_loop_engine_args("check", args.package.as_deref(), canon_mp.as_deref())?;

    // (a) Warm baseline check.
    let base_start = host.clock.mono_ns();
    let baseline = build::run_engine_exec(
        home,
        host,
        &context,
        &check_args,
        true,
        sandbox_mode,
        &cwd,
        crate::remote::RemoteFlags::default(),
    )?;
    let baseline_wall_ms = host.clock.mono_ns().saturating_sub(base_start) / 1_000_000;
    if baseline.done.run.exit != 0 {
        return Err(Error::operational(
            "bench.loop_baseline_failed",
            format!(
                "warm baseline `xqua check` failed with exit code {}",
                baseline.done.run.exit
            ),
        ));
    }

    // (b) Warm no-op check runs.
    let mut noop_runs = Vec::with_capacity(args.runs as usize);
    for i in 1..=args.runs {
        let start = host.clock.mono_ns();
        let res = build::run_engine_exec(
            home,
            host,
            &context,
            &check_args,
            true,
            sandbox_mode,
            &cwd,
            crate::remote::RemoteFlags::default(),
        )?;
        let wall_ms = host.clock.mono_ns().saturating_sub(start) / 1_000_000;
        if res.done.run.exit != 0 {
            return Err(Error::operational(
                "bench.loop_noop_failed",
                format!(
                    "warm no-op run {i} failed with exit code {}",
                    res.done.run.exit
                ),
            ));
        }
        let receipt = &res.done.run.receipt;
        noop_runs.push(LoopCheckSample {
            run: i,
            wall_ms,
            noop_ms: receipt.get("noop_ms").and_then(Value::as_u64).unwrap_or(0),
            coordinator_ms: receipt
                .get("coordinator_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            io_fsyncs: receipt
                .pointer("/io/fsyncs")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            executed: res.done.run.executed,
            fresh: res.done.run.fresh,
        });
    }

    // (c) Reversible single-file comment edit + check runs.
    let edit_path = match &args.edit_file {
        Some(path) => {
            let resolved = if path.is_absolute() {
                path.clone()
            } else {
                cwd.join(path)
            };
            if !resolved.is_file() {
                return Err(Error::usage(
                    "bench.bad_edit_file",
                    format!("--edit-file `{}` does not exist", resolved.display()),
                ));
            }
            resolved
        }
        None => {
            let start = canon_mp.as_deref().and_then(Path::parent).unwrap_or(&cwd);
            auto_select_leaf_rs(host, start, args.package.as_deref())?
        }
    };

    let guard = FileRestoreGuard::new(edit_path.clone())?;
    let mut edit_runs = Vec::with_capacity(args.runs as usize);
    for i in 1..=args.runs {
        guard.write_probe(i)?;
        let start = host.clock.mono_ns();
        let res = build::run_engine_exec(
            home,
            host,
            &context,
            &check_args,
            true,
            sandbox_mode,
            &cwd,
            crate::remote::RemoteFlags::default(),
        )?;
        let wall_ms = host.clock.mono_ns().saturating_sub(start) / 1_000_000;
        if res.done.run.exit != 0 {
            return Err(Error::operational(
                "bench.loop_edit_failed",
                format!("edit run {i} failed with exit code {}", res.done.run.exit),
            ));
        }
        let receipt = &res.done.run.receipt;
        edit_runs.push(LoopCheckSample {
            run: i,
            wall_ms,
            noop_ms: receipt.get("noop_ms").and_then(Value::as_u64).unwrap_or(0),
            coordinator_ms: receipt
                .get("coordinator_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            io_fsyncs: receipt
                .pointer("/io/fsyncs")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            executed: res.done.run.executed,
            fresh: res.done.run.fresh,
        });
    }
    guard.restore_now()?;
    drop(guard);

    // (d) Optional cached test replay timings.
    let mut test_runs: Option<Vec<LoopTestSample>> = None;
    if args.test {
        let test_args =
            build_loop_engine_args("test", args.package.as_deref(), canon_mp.as_deref())?;
        let warmup = build::run_engine_exec(
            home,
            host,
            &context,
            &test_args,
            true,
            sandbox_mode,
            &cwd,
            crate::remote::RemoteFlags::default(),
        )?;
        if warmup.done.run.exit != 0 {
            return Err(Error::operational(
                "bench.loop_test_failed",
                format!(
                    "baseline `xqua test` failed with exit code {}",
                    warmup.done.run.exit
                ),
            ));
        }
        let mut samples = Vec::with_capacity(args.runs as usize);
        for i in 1..=args.runs {
            let start = host.clock.mono_ns();
            let res = build::run_engine_exec(
                home,
                host,
                &context,
                &test_args,
                true,
                sandbox_mode,
                &cwd,
                crate::remote::RemoteFlags::default(),
            )?;
            let wall_ms = host.clock.mono_ns().saturating_sub(start) / 1_000_000;
            if res.done.run.exit != 0 {
                return Err(Error::operational(
                    "bench.loop_test_failed",
                    format!(
                        "cached test replay run {i} failed with exit code {}",
                        res.done.run.exit
                    ),
                ));
            }
            let io_fsyncs = res
                .done
                .run
                .receipt
                .pointer("/io/fsyncs")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ts = res.done.run.tests.as_ref();
            samples.push(LoopTestSample {
                run: i,
                wall_ms,
                io_fsyncs,
                executed: res.done.run.executed,
                fresh: res.done.run.fresh,
                suites: ts.map_or(0, |t| t.suites),
                suites_executed: ts.map_or(0, |t| t.suites_executed),
                suites_replayed: ts.map_or(0, |t| t.suites_replayed),
                passed: ts.map_or(0, |t| t.passed),
            });
        }
        test_runs = Some(samples);
    }

    let noop_wall: Vec<u64> = noop_runs.iter().map(|s| s.wall_ms).collect();
    let edit_wall: Vec<u64> = edit_runs.iter().map(|s| s.wall_ms).collect();
    let noop_stats = summarize_ms(&noop_wall);
    let edit_stats = summarize_ms(&edit_wall);
    let test_stats = test_runs.as_ref().map(|runs| {
        let walls: Vec<u64> = runs.iter().map(|s| s.wall_ms).collect();
        summarize_ms(&walls)
    });

    let mut data = json!({
        "runs": args.runs,
        "package": args.package,
        "edit_file": edit_path.to_string_lossy(),
        "baseline": {
            "wall_ms": baseline_wall_ms,
            "executed": baseline.done.run.executed,
            "fresh": baseline.done.run.fresh,
        },
        "noop": {
            "summary": noop_stats,
            "samples": noop_runs,
        },
        "edit": {
            "summary": edit_stats,
            "samples": edit_runs,
        },
    });
    if let (Some(runs), Some(stats)) = (&test_runs, &test_stats) {
        data["test_replay"] = json!({
            "summary": stats,
            "samples": runs,
        });
    }

    let mut lines = vec![
        format!("xqua bench loop ({} runs)", args.runs),
        format!(
            "  warm baseline check: wall={}ms (executed={}, fresh={})",
            baseline_wall_ms, baseline.done.run.executed, baseline.done.run.fresh
        ),
        format!(
            "  warm no-op check:    median={}ms (min={}ms, max={}ms, fsyncs={})",
            noop_stats.median_ms,
            noop_stats.min_ms,
            noop_stats.max_ms,
            noop_runs.last().map_or(0, |s| s.io_fsyncs)
        ),
        format!(
            "  single-file edit:    median={}ms (min={}ms, max={}ms, file={})",
            edit_stats.median_ms,
            edit_stats.min_ms,
            edit_stats.max_ms,
            edit_path.display()
        ),
    ];
    if let Some(stats) = &test_stats {
        lines.push(format!(
            "  cached test replay:  median={}ms (min={}ms, max={}ms)",
            stats.median_ms, stats.min_ms, stats.max_ms
        ));
    }

    Ok((data, lines.join("\n"), 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_libtest_bench_lines() {
        let out = "\
running 2 tests
test bench_fast ... bench:         42 ns/iter (+/- 3)
test bench_commas ... bench:  1,234,567.5 ns/iter (+/- 1,002.5)
test bench_plain ... bench: 99 ns/iter
test not_a_bench ... ok
";
        let cases = parse_bench_output(out);
        assert_eq!(cases.len(), 3);
        assert_eq!(cases[0].name, "bench_fast");
        assert_eq!(cases[0].ns_per_iter, 42.0);
        assert_eq!(cases[0].deviation_ns, Some(3.0));
        assert_eq!(cases[1].name, "bench_commas");
        assert_eq!(cases[1].ns_per_iter, 1_234_567.5);
        assert_eq!(cases[1].deviation_ns, Some(1002.5));
        assert_eq!(cases[2].name, "bench_plain");
        assert_eq!(cases[2].ns_per_iter, 99.0);
        assert_eq!(cases[2].deviation_ns, None);
    }

    #[test]
    fn baseline_name_validation_rejects_paths() {
        assert!(validate_baseline_name("main-v1.0_ok").is_ok());
        for bad in ["", ".", "..", "../escape", "a/b", "a\\b", "bad name"] {
            assert!(validate_baseline_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn regression_detection_uses_threshold() {
        let base = BTreeMap::from([(
            "p::b::fast".to_string(),
            BaselineEntry {
                ns_per_iter: Some(100.0),
                wall_ms: 10,
            },
        )]);
        let ok = BTreeMap::from([(
            "p::b::fast".to_string(),
            BaselineEntry {
                ns_per_iter: Some(104.0),
                wall_ms: 10,
            },
        )]);
        let slow = BTreeMap::from([(
            "p::b::fast".to_string(),
            BaselineEntry {
                ns_per_iter: Some(115.0),
                wall_ms: 10,
            },
        )]);
        let ok_cmp = compare_entries(&base, &ok, 5.0);
        assert_eq!(ok_cmp.len(), 1);
        assert!(!ok_cmp[0].regressed);
        let slow_cmp = compare_entries(&base, &slow, 5.0);
        assert_eq!(slow_cmp.len(), 1);
        assert!(slow_cmp[0].regressed);
    }
}
