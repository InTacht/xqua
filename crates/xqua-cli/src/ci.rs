//! `xqua ci`: compound local and CI verification pipeline (`lock --check`,
//! `fmt --all --check`, `clippy`, `test`, and `laws check`).

use std::path::Path;

use clap::Args;
use serde::Serialize;
use serde_json::{Value, json};
use xqua_home::Home;
use xqua_os::{Error, Host, ReadPatchMode, Result, SandboxMode};
use xqua_workspace::Workspaces;

use crate::{
    build::{BridgeCli, run_bridge},
    fmt::{FmtArgs, run_in as run_fmt_in},
    laws::{LawsArgs, LawsCmd, run_in as run_laws_in},
    lock::{LockArgs, LockResult, run as run_lock},
};

/// `xqua ci` arguments.
#[derive(Args, Debug)]
pub struct CiArgs {
    /// Skip `xqua lock --check`.
    #[arg(long)]
    pub no_lock: bool,
    /// Skip `xqua fmt --all --check`.
    #[arg(long)]
    pub no_fmt: bool,
    /// Skip `xqua clippy`.
    #[arg(long)]
    pub no_clippy: bool,
    /// Skip `xqua test`.
    #[arg(long)]
    pub no_test: bool,
    /// Skip `xqua laws check`.
    #[arg(long, conflicts_with = "laws")]
    pub no_laws: bool,
    /// Force-enable `xqua laws check` even when no `.xqua` directory or `[laws]` policy is present.
    #[arg(long, conflicts_with = "no_laws")]
    pub laws: bool,
    /// Pass `--locked` to `clippy` and `test`.
    #[arg(long)]
    pub locked: bool,
    /// Pass `--workspace` to `clippy` and `test`.
    #[arg(long)]
    pub workspace: bool,
    /// Run `clippy` and `test` only on targets affected by changes.
    #[arg(long)]
    pub affected: bool,
    /// Diff base git ref for `--affected` and `laws check`.
    #[arg(long, value_name = "REF")]
    pub base: Option<String>,
    /// Rustup toolchain override for `fmt` (for example `nightly` or `+nightly`).
    #[arg(long, value_name = "SPEC", allow_hyphen_values = true)]
    pub toolchain: Option<String>,
    /// Input verification mode for `clippy` and `test`: auto, require, or off.
    #[arg(long = "read-patch", value_name = "MODE")]
    pub read_patch: Option<String>,
    /// Sandbox mode: auto, require, or off.
    #[arg(long, value_name = "MODE")]
    pub sandbox: Option<String>,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
    /// The bound of a native run.
    #[arg(skip)]
    pub ceiling: Option<xqua_engine::NativeCeiling>,
}

/// Result of one step in `xqua ci`.
#[derive(Clone, Debug, Serialize)]
pub struct CiStepReport {
    pub name: &'static str,
    pub status: &'static str,
    pub ok: bool,
    pub exit: i32,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl CiStepReport {
    fn skipped(name: &'static str) -> Self {
        Self {
            name,
            status: "skipped",
            ok: true,
            exit: 0,
            duration_ms: 0,
            error: None,
        }
    }

    fn finished(name: &'static str, exit: i32, duration_ms: u64, error: Option<String>) -> Self {
        let ok = exit == 0;
        Self {
            name,
            status: if ok { "passed" } else { "failed" },
            ok,
            exit,
            duration_ms,
            error,
        }
    }
}

/// Outcome of `xqua ci`.
pub(crate) struct CiResult {
    pub data: Value,
    pub human: String,
    pub exit: i32,
}

fn parse_read_patch(raw: Option<&str>) -> Result<Option<ReadPatchMode>> {
    match raw {
        None => Ok(None),
        Some(text) => ReadPatchMode::parse(text).map(Some).ok_or_else(|| {
            Error::usage(
                "ci.bad_read_patch",
                "read-patch must be auto, require, or off",
            )
        }),
    }
}

fn parse_sandbox(raw: Option<&str>) -> Result<Option<SandboxMode>> {
    match raw {
        None => Ok(None),
        Some(text) => SandboxMode::parse(text)
            .map(Some)
            .ok_or_else(|| Error::usage("ci.bad_sandbox", "sandbox must be auto, require, or off")),
    }
}

fn laws_applicable(home: &Home, host: &Host<'_>, cwd: &Path) -> bool {
    if host.fs.metadata(&cwd.join(".xqua")).is_ok_and(|m| m.is_dir) {
        return true;
    }
    match Workspaces::new(home, host).find_nearest(cwd) {
        Ok(Some(ws)) => {
            !ws.laws.is_empty()
                || host
                    .fs
                    .metadata(&ws.root.join(".xqua"))
                    .is_ok_and(|m| m.is_dir)
        }
        _ => false,
    }
}

fn build_bridge_cli(
    sub: &str,
    args: &CiArgs,
    cwd: &Path,
    read_patch: Option<ReadPatchMode>,
    sandbox: Option<SandboxMode>,
) -> BridgeCli {
    let mut argv = vec!["xqua".to_string(), sub.to_string()];
    if args.workspace {
        argv.push("--workspace".to_string());
    }
    if args.locked {
        argv.push("--locked".to_string());
    }
    BridgeCli {
        argv,
        input: None,
        json: args.json,
        lock_timeout: None,
        affected: args.affected,
        base: if args.affected {
            args.base.clone()
        } else {
            None
        },
        parse_error: None,
        read_patch,
        incremental: None,
        no_remote: false,
        remote_require: false,
        cwd: Some(cwd.to_path_buf()),
        eco: xqua_eco_js::EcosystemFilter::Auto,
        sandbox: sandbox.map(Into::into),
        allow_daemon_auto_start: true,
        no_failure_context: false,
        context_budget_bytes: None,
        ceiling: args.ceiling,
        granularity: None,
        dev_codegen: None,
        link_splice: None,
        capability_profile: None,
    }
}

fn elapsed_ms(host: &Host<'_>, started_ns: u64) -> u64 {
    host.clock.mono_ns().saturating_sub(started_ns) / 1_000_000
}

fn record_step<F>(host: &Host<'_>, name: &'static str, f: F) -> CiStepReport
where
    F: FnOnce() -> Result<i32>,
{
    let started_ns = host.clock.mono_ns();
    match f() {
        Ok(exit) => CiStepReport::finished(name, exit, elapsed_ms(host, started_ns), None),
        Err(err) => {
            let exit = if err.exit == 0 { 2 } else { err.exit };
            CiStepReport::finished(
                name,
                exit,
                elapsed_ms(host, started_ns),
                Some(format!("{}: {}", err.code, err.message)),
            )
        }
    }
}

/// Run `xqua ci` in the current working directory.
pub fn run(home: &Home, host: &Host<'_>, args: &CiArgs) -> Result<CiResult> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("ci.cwd", e))?;
    run_in(home, host, args, &cwd)
}

/// Run `xqua ci` in an explicit working directory.
pub(crate) fn run_in(home: &Home, host: &Host<'_>, args: &CiArgs, cwd: &Path) -> Result<CiResult> {
    let read_patch = parse_read_patch(args.read_patch.as_deref())?;
    let sandbox = parse_sandbox(args.sandbox.as_deref())?;

    let total_start = host.clock.mono_ns();
    let mut steps = Vec::with_capacity(5);

    // 1. lock --check
    if args.no_lock {
        steps.push(CiStepReport::skipped("lock"));
    } else {
        let lock_args = LockArgs {
            check: true,
            manifest_path: None,
            update: false,
            generate: false,
            package: Vec::new(),
            precise: None,
            workspace: false,
            offline: false,
            refresh: false,
            registry: None,
            via: None,
            sandbox: None,
            json: args.json,
        };
        steps.push(record_step(host, "lock", || {
            match run_lock(home, host, &lock_args)? {
                LockResult::Output(_) => Ok(0),
                LockResult::Exit { exit, .. } => Ok(exit),
            }
        }));
    }

    // 2. fmt --all --check
    if args.no_fmt {
        steps.push(CiStepReport::skipped("fmt"));
    } else {
        let fmt_args = FmtArgs {
            in_session: None,
            toolchain: args.toolchain.clone(),
            check: true,
            all: true,
            sandbox: args.sandbox.clone(),
            eco: None,
            json: args.json,
            rustfmt_args: Vec::new(),
            ceiling: args.ceiling,
        };
        steps.push(record_step(host, "fmt", || {
            let (_, exit) = run_fmt_in(home, host, &fmt_args, cwd)?;
            Ok(exit)
        }));
    }

    // 3. clippy
    if args.no_clippy {
        steps.push(CiStepReport::skipped("clippy"));
    } else {
        let cli = build_bridge_cli("clippy", args, cwd, read_patch, sandbox);
        steps.push(record_step(host, "clippy", || {
            let (_, exit) = run_bridge(home, host, &cli)?;
            Ok(exit)
        }));
    }

    // 4. test
    if args.no_test {
        steps.push(CiStepReport::skipped("test"));
    } else {
        let cli = build_bridge_cli("test", args, cwd, read_patch, sandbox);
        steps.push(record_step(host, "test", || {
            let (_, exit) = run_bridge(home, host, &cli)?;
            Ok(exit)
        }));
    }

    // 5. laws check
    if args.no_laws || (!args.laws && !laws_applicable(home, host, cwd)) {
        steps.push(CiStepReport::skipped("laws"));
    } else {
        let laws_args = LawsArgs {
            cmd: LawsCmd::Check {
                input: None,
                base: args.base.clone(),
                all: false,
                json: args.json,
            },
        };
        steps.push(record_step(host, "laws", || {
            let out = run_laws_in(home, host, &laws_args, cwd)?;
            Ok(out.exit)
        }));
    }

    let total_ms = elapsed_ms(host, total_start);
    let passed = steps.iter().filter(|s| s.status == "passed").count();
    let failed = steps.iter().filter(|s| s.status == "failed").count();
    let skipped = steps.iter().filter(|s| s.status == "skipped").count();
    let exit = steps.iter().find(|s| !s.ok).map_or(0, |s| s.exit);

    let mut lines = Vec::with_capacity(steps.len() + 1);
    for step in &steps {
        let mut line = format!(
            "ci: [{}] {} ({}ms)",
            step.status, step.name, step.duration_ms
        );
        if let Some(err) = &step.error {
            line.push_str(&format!(" {err}"));
        }
        lines.push(line);
    }
    lines.push(format!(
        "ci: passed={passed} failed={failed} skipped={skipped} total_ms={total_ms}"
    ));

    let data = json!({
        "steps": steps,
        "total_ms": total_ms,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "exit": exit,
    });

    Ok(CiResult {
        data,
        human: lines.join("\n"),
        exit,
    })
}
