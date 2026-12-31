//! `xqua laws {check, eval, history}`: read-only law verification, check-mutation
//! & taint sentinels, and metric-gated autoresearch loops.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use xqua_build::{
    Budget, CancelToken, EphemeralRequest, EphemeralStdio, IN_ACTION_ENV, ProcessOutcome,
    Scheduler, default_env,
};
use xqua_home::Home;
use xqua_intel::{CheckMutationKind, CheckMutationReport, TaintReport};
use xqua_os::{Error, FileMode, Host, Result, SandboxMode, atomic_write};
use xqua_record::{CommandSpec, EvidenceBody, EvidenceLog, VerificationSummary};
use xqua_session::{SessionFiles, SessionId, SessionKind, Sessions};
use xqua_workspace::{AutoresearchDirection, LawEnforcement, MetricDecimal, Workspace, Workspaces};

use crate::{
    fmt::TempDirGuard,
    run::{
        CliSink, Context, action_sandbox, actor_for, resolve_action_tool, resolve_context,
        subject_for,
    },
    task::SignalBridge,
};

/// `xqua laws` arguments.
#[derive(Args, Debug)]
pub struct LawsArgs {
    #[command(subcommand)]
    pub cmd: LawsCmd,
}

#[derive(Subcommand, Debug)]
pub enum LawsCmd {
    /// Verify read-only `[laws]` paths, check-mutation sentinel, and `unsafe`/FFI taint.
    Check {
        /// Session to inspect; defaults to the session containing cwd or cwd itself.
        #[arg(long = "in")]
        input: Option<String>,
        /// Diff base git ref for check-mutation analysis.
        #[arg(long)]
        base: Option<String>,
        /// Scan all supported source files even if `[laws].governed` is empty.
        #[arg(long)]
        all: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Run `[laws.autoresearch].metric_cmd` in a sandbox and keep or discard by metric delta.
    Eval {
        /// Session to evaluate; defaults to the session containing cwd or cwd itself.
        #[arg(long = "in")]
        input: Option<String>,
        /// Diff base git ref for check-mutation analysis.
        #[arg(long)]
        base: Option<String>,
        /// Explicit baseline override (decimal string).
        #[arg(long)]
        baseline: Option<String>,
        /// Compare against the best prior `keep` entry in this session's autoresearch ledger.
        #[arg(long)]
        compare_best: bool,
        /// Capture a session snapshot automatically when verdict is `keep`.
        #[arg(long)]
        snapshot_on_keep: bool,
        /// Optional human label attached to the ledger entry and snapshot.
        #[arg(long)]
        label: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Show recorded `[laws.autoresearch]` evaluations for a session.
    History {
        /// Session to inspect; defaults to the session containing cwd.
        #[arg(long = "in")]
        input: Option<String>,
        /// Maximum number of recent entries to show.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl LawsArgs {
    /// Whether `--json` was requested.
    pub fn json(&self) -> bool {
        match &self.cmd {
            LawsCmd::Check { json, .. }
            | LawsCmd::Eval { json, .. }
            | LawsCmd::History { json, .. } => *json,
        }
    }

    /// Envelope command string.
    pub fn command(&self) -> &'static str {
        match &self.cmd {
            LawsCmd::Check { .. } => "laws.check",
            LawsCmd::Eval { .. } => "laws.eval",
            LawsCmd::History { .. } => "laws.history",
        }
    }
}

/// Output payload of `xqua laws check`.
#[derive(Clone, Debug, Serialize)]
pub struct LawsCheckReport {
    pub verdict: String,
    pub law_globs: Vec<String>,
    pub law_hits: Vec<String>,
    pub effective_taint: String,
    pub effective_check_mutation: String,
    pub check_mutated: CheckMutationReport,
    pub taint: TaintReport,
    #[serde(skip)]
    pub failure: Option<(String, String, Vec<String>)>,
}

/// One persisted autoresearch evaluation record in `<session>/autoresearch.jsonl`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutoresearchEntry {
    pub timestamp_ms: u64,
    pub metric_key: String,
    pub direction: String,
    pub metric: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gain: Option<String>,
    pub min_delta: String,
    pub verdict: String,
    pub kept: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
}

/// Outcome of `xqua laws eval` (and `run_gate_laws`).
pub(crate) struct LawsResult {
    pub data: Value,
    pub human: String,
    pub exit: i32,
}

/// Outcome of an in-process `xqua laws ...` gate execution.
pub(crate) struct LawsGateOutcome {
    pub action_evidence_id: String,
    pub exit: i32,
}

fn glob_set(globs: &[String]) -> BTreeSet<&str> {
    globs.iter().map(String::as_str).collect()
}

fn resolve_workspace_for_laws(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    cwd: &Path,
) -> Result<Option<Workspace>> {
    if let Some(ws) = context.session_workspace(home, host)? {
        return Ok(Some(ws));
    }
    Workspaces::new(home, host).find_nearest(cwd)
}

fn session_base_commit(context: &Context) -> Option<String> {
    context.session.as_ref().and_then(|rec| {
        rec.repos
            .iter()
            .find(|r| r.repo_id == context.repo_id)
            .map(|r| r.base_commit.clone())
    })
}

/// Evaluate `[laws]`, check-mutation, and taint for a context.
pub(crate) fn evaluate_laws(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    cwd: &Path,
    base_ref: Option<&str>,
    scan_all: bool,
) -> Result<(Option<Workspace>, LawsCheckReport)> {
    let workspace = resolve_workspace_for_laws(home, host, context, cwd)?;
    let (law_globs, governed_globs, eff_taint, eff_cm) = match &workspace {
        Some(ws) => (
            ws.laws.paths.clone(),
            ws.laws.governed.clone(),
            ws.laws.effective_taint(),
            ws.laws.effective_check_mutation(),
        ),
        None => (
            Vec::new(),
            Vec::new(),
            LawEnforcement::Off,
            LawEnforcement::Off,
        ),
    };

    let effective_law_globs = if let Some(rec) = &context.session {
        if rec.kind == SessionKind::Work {
            if let Some(ws) = &workspace
                && glob_set(&rec.law_globs) != glob_set(&ws.laws.paths)
            {
                return Err(Error::usage(
                    "land.scope_changed",
                    "the workspace scope changed after the session was created",
                ));
            }
            rec.law_globs.clone()
        } else {
            law_globs
        }
    } else {
        law_globs
    };

    let session_base = if base_ref.is_none() {
        session_base_commit(context)
    } else {
        None
    };

    let check_mutated = xqua_intel::compute_check_mutation(
        home,
        host,
        cwd,
        base_ref,
        session_base.as_deref(),
        &effective_law_globs,
    )?;
    let law_hits: Vec<String> = check_mutated
        .findings
        .iter()
        .filter(|f| f.kind == CheckMutationKind::LawFileModified)
        .map(|f| f.file.clone())
        .collect();

    let taint = if eff_taint == LawEnforcement::Off && !scan_all {
        TaintReport::default()
    } else {
        xqua_intel::compute_taint(
            home,
            host,
            cwd,
            &governed_globs,
            &effective_law_globs,
            scan_all,
        )?
    };

    let mut failure = None;
    if !law_hits.is_empty() {
        failure = Some((
            "laws.law_modified".to_string(),
            format!("read-only law paths were modified: {}", law_hits.join(", ")),
            law_hits.clone(),
        ));
    } else if check_mutated.triggered && eff_cm == LawEnforcement::Deny {
        let paths: Vec<String> = check_mutated
            .findings
            .iter()
            .map(|f| f.file.clone())
            .collect();
        failure = Some((
            "laws.check_mutated".to_string(),
            format!(
                "check-mutation sentinel denied {} finding(s)",
                check_mutated.findings.len()
            ),
            paths,
        ));
    } else if !taint.findings.is_empty() && eff_taint == LawEnforcement::Deny {
        let paths: Vec<String> = taint
            .findings
            .iter()
            .map(|f| format!("{}:{}", f.file, f.line))
            .collect();
        failure = Some((
            "laws.taint_denied".to_string(),
            format!(
                "taint sentinel denied {} finding(s) in governed modules",
                taint.findings.len()
            ),
            paths,
        ));
    }

    let verdict = if failure.is_some() {
        "fail"
    } else if check_mutated.triggered || !taint.findings.is_empty() {
        "warn"
    } else {
        "pass"
    }
    .to_string();

    Ok((
        workspace,
        LawsCheckReport {
            verdict,
            law_globs: effective_law_globs,
            law_hits,
            effective_taint: eff_taint.as_str().to_string(),
            effective_check_mutation: eff_cm.as_str().to_string(),
            check_mutated,
            taint,
            failure,
        },
    ))
}

/// Fail closed if `report` has an active policy violation.
pub(crate) fn enforce_laws_report(report: &LawsCheckReport) -> Result<()> {
    if let Some((code, msg, paths)) = &report.failure {
        let leaked: &'static str = match code.as_str() {
            "laws.law_modified" => "laws.law_modified",
            "laws.check_mutated" => "laws.check_mutated",
            _ => "laws.taint_denied",
        };
        return Err(Error::invariant(leaked, msg.clone()).with_detail_list("paths", paths.clone()));
    }
    Ok(())
}

/// Run `xqua laws ...` with the caller's cwd.
pub fn run(home: &Home, host: &Host<'_>, args: &LawsArgs) -> Result<LawsResult> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("laws.cwd", e))?;
    run_in(home, host, args, &cwd)
}

/// Run `xqua laws ...` in `cwd`.
pub(crate) fn run_in(
    home: &Home,
    host: &Host<'_>,
    args: &LawsArgs,
    cwd: &Path,
) -> Result<LawsResult> {
    match &args.cmd {
        LawsCmd::Check {
            input,
            base,
            all,
            json: _,
        } => {
            let context = resolve_context(home, host, input.as_deref(), cwd)?;
            let target_dir = if input.is_some() {
                &context.worktree
            } else {
                cwd
            };
            let (_, report) =
                evaluate_laws(home, host, &context, target_dir, base.as_deref(), *all)?;
            enforce_laws_report(&report)?;
            let human = format!(
                "laws: verdict={} check_mutated={} taint_findings={}",
                report.verdict,
                report.check_mutated.findings.len(),
                report.taint.findings.len(),
            );
            Ok(LawsResult {
                data: json!(report),
                human,
                exit: 0,
            })
        }
        LawsCmd::Eval {
            input,
            base,
            baseline,
            compare_best,
            snapshot_on_keep,
            label,
            json: json_mode,
        } => {
            let context = resolve_context(home, host, input.as_deref(), cwd)?;
            let target_dir = if input.is_some() {
                &context.worktree
            } else {
                cwd
            };
            run_eval(
                home,
                host,
                &context,
                target_dir,
                base.as_deref(),
                baseline.as_deref(),
                *compare_best,
                *snapshot_on_keep,
                label.as_deref(),
                *json_mode,
            )
        }
        LawsCmd::History {
            input,
            limit,
            json: _,
        } => {
            let context = resolve_context(home, host, input.as_deref(), cwd)?;
            let Some(rec) = &context.session else {
                return Err(Error::usage(
                    "laws.session_required",
                    "xqua laws history requires an active session (or --in <session>)",
                ));
            };
            let sid = SessionId::parse(rec.id.clone())?;
            let entries = read_autoresearch_history(home, host, &sid)?;
            let total = entries.len();
            let start = total.saturating_sub(*limit);
            let shown: Vec<AutoresearchEntry> = entries[start..].to_vec();
            let human = format!(
                "autoresearch history: {total} entries (showing {})",
                shown.len()
            );
            Ok(LawsResult {
                data: json!({
                    "session": rec.id,
                    "total": total,
                    "entries": shown,
                }),
                human,
                exit: 0,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_eval(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    target_dir: &Path,
    base_ref: Option<&str>,
    baseline_override: Option<&str>,
    compare_best: bool,
    snapshot_on_keep: bool,
    label: Option<&str>,
    json_mode: bool,
) -> Result<LawsResult> {
    let (workspace_opt, laws_report) =
        evaluate_laws(home, host, context, target_dir, base_ref, false)?;
    let workspace = workspace_opt.ok_or_else(|| {
        Error::usage(
            "workspace.no_workspace",
            "no active session workspace or xqua.toml found",
        )
    })?;
    let ar = workspace.laws.autoresearch.as_ref().ok_or_else(|| {
        Error::usage(
            "laws.no_autoresearch",
            "[laws.autoresearch] is not configured in xqua.toml",
        )
    })?;
    if ar.require_laws_intact {
        enforce_laws_report(&laws_report)?;
    }

    let explicit_baseline = match baseline_override {
        Some(raw) => Some(MetricDecimal::parse(raw)?),
        None => None,
    };
    let session_best = if explicit_baseline.is_none() && compare_best {
        if let Some(rec) = &context.session {
            let sid = SessionId::parse(rec.id.clone())?;
            best_prior_keep(home, host, &sid, ar.direction)?
        } else {
            None
        }
    } else {
        None
    };
    let baseline = explicit_baseline.or(session_best).or(ar.baseline);

    let mut env = default_env(&BTreeMap::new());
    let tool = resolve_action_tool(
        &ar.metric_cmd[0],
        &context.worktree,
        &mut env,
        &BTreeMap::new(),
    )?;
    let scratch = TempDirGuard::new(home, host)?;
    let tmp = scratch.path().to_string_lossy().into_owned();
    if cfg!(windows) {
        xqua_os::env_upsert(&mut env, "TEMP", tmp.clone());
        xqua_os::env_upsert(&mut env, "TMP", tmp.clone());
    }
    xqua_os::env_upsert(&mut env, "TMPDIR", tmp);
    xqua_os::env_upsert(&mut env, IN_ACTION_ENV, "1".to_string());

    let mut sandbox = action_sandbox(&context.worktree, &tool.tool_path, ar.sandbox, ar.network);
    if let Some(policy) = &mut sandbox {
        policy.rw_paths.push(scratch.path().to_path_buf());
    }
    let mut scheduler = Scheduler::new(home, host, Budget::from_config(&home.config(host)?))
        .with_leftovers_killed();
    if let Ok(exe) = std::env::current_exe() {
        scheduler = scheduler.with_supervisor(exe);
    }
    xqua_os::install_termination_flag();
    let cancel = CancelToken::new();
    let _signals = SignalBridge::new(cancel.clone());
    let done_flag = Arc::new(AtomicBool::new(false));
    let timeout_cancel = cancel.clone();
    let timeout_done = done_flag.clone();
    let timeout_secs = ar.timeout_secs;
    let timer_handle = std::thread::spawn(move || {
        let mut elapsed = 0u64;
        while elapsed < timeout_secs * 10 {
            if timeout_done.load(Ordering::Acquire) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
            elapsed += 1;
        }
        if !timeout_done.load(Ordering::Acquire) {
            timeout_cancel.cancel();
        }
    });

    let ran = scheduler.run_ephemeral(EphemeralRequest {
        program: tool.tool_path,
        argv: ar.metric_cmd.clone(),
        workdir: context.worktree.clone(),
        env,
        cancel: Some(cancel),
        sandbox,
        stdio: EphemeralStdio::PipedNullStdin,
        sink: if json_mode {
            Box::new(crate::build::EnvelopeSink)
        } else {
            Box::new(CliSink)
        },
    });
    done_flag.store(true, Ordering::Release);
    let _ = timer_handle.join();
    let ran = ran?;

    if !matches!(ran.outcome, ProcessOutcome::Exited { exit: 0 }) {
        let stderr = String::from_utf8_lossy(&ran.stderr).trim().to_string();
        return Err(Error::operational(
            "laws.metric_cmd_failed",
            format!(
                "metric_cmd exited with {} ({})",
                ran.outcome.exit_code(),
                if stderr.is_empty() {
                    "no stderr".to_string()
                } else {
                    stderr
                }
            ),
        ));
    }

    let stdout_str = std::str::from_utf8(&ran.stdout).map_err(|_| {
        Error::operational(
            "laws.invalid_metric_output",
            "metric_cmd stdout is not valid UTF-8",
        )
    })?;
    let metric = extract_metric_from_stdout(stdout_str, &ar.metric_key)?;

    let (delta, gain, kept) = match baseline {
        None => (None, None, true),
        Some(base_val) => {
            let delta = metric.checked_sub(base_val).ok_or_else(|| {
                Error::operational("laws.metric_overflow", "metric delta overflowed i128")
            })?;
            let gain = match ar.direction {
                AutoresearchDirection::Higher => metric.checked_sub(base_val),
                AutoresearchDirection::Lower => base_val.checked_sub(metric),
            }
            .ok_or_else(|| {
                Error::operational("laws.metric_overflow", "metric gain overflowed i128")
            })?;
            let kept = if ar.min_delta == MetricDecimal::default() {
                gain > MetricDecimal::default()
            } else {
                gain >= ar.min_delta
            };
            (Some(delta), Some(gain), kept)
        }
    };
    let verdict = if kept { "keep" } else { "discard" }.to_string();

    let mut snapshot_id = None;
    let commit = context.session.as_ref().and_then(|rec| {
        rec.repos
            .iter()
            .find(|r| r.repo_id == context.repo_id)
            .map(|r| r.commit.clone())
    });

    if let Some(rec) = &context.session {
        if kept && snapshot_on_keep && rec.kind == SessionKind::Work {
            let snap = Sessions::new(home, host).snapshot(&rec.id, None, label)?;
            snapshot_id = Some(snap.id);
        }
        let sid = SessionId::parse(rec.id.clone())?;
        let entry = AutoresearchEntry {
            timestamp_ms: host.clock.wall_ms(),
            metric_key: ar.metric_key.clone(),
            direction: ar.direction.as_str().to_string(),
            metric: metric.to_string(),
            baseline: baseline.map(|b| b.to_string()),
            delta: delta.map(|d| d.to_string()),
            gain: gain.map(|g| g.to_string()),
            min_delta: ar.min_delta.to_string(),
            verdict: verdict.clone(),
            kept,
            snapshot_id: snapshot_id.clone(),
            label: label.map(str::to_string),
            commit,
        };
        append_autoresearch_entry(home, host, &sid, &entry)?;
    }

    let human = format!(
        "autoresearch: verdict={verdict} metric={} baseline={} delta={} min_delta={}",
        metric,
        baseline.map_or_else(|| "none".to_string(), |b| b.to_string()),
        delta.map_or_else(|| "none".to_string(), |d| d.to_string()),
        ar.min_delta,
    );
    let data = json!({
        "verdict": verdict,
        "kept": kept,
        "metric_key": ar.metric_key,
        "direction": ar.direction.as_str(),
        "metric": metric.to_string(),
        "baseline": baseline.map(|b| b.to_string()),
        "delta": delta.map(|d| d.to_string()),
        "gain": gain.map(|g| g.to_string()),
        "min_delta": ar.min_delta.to_string(),
        "snapshot_id": snapshot_id,
        "sandbox": ran.sandbox,
        "duration_ms": ran.duration_ms,
    });
    Ok(LawsResult {
        data,
        human,
        exit: if kept { 0 } else { 1 },
    })
}

/// Extract `metric_key` (`"$stdout"` or dot-separated JSON path) from command stdout.
pub(crate) fn extract_metric_from_stdout(stdout: &str, metric_key: &str) -> Result<MetricDecimal> {
    if metric_key == "$stdout" {
        let last = stdout
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .ok_or_else(|| {
                Error::operational(
                    "laws.invalid_metric_output",
                    "metric_cmd produced empty stdout",
                )
            })?;
        return MetricDecimal::parse_rounded_half_even(last.trim()).map_err(|err| {
            Error::operational(
                "laws.invalid_metric_output",
                format!("failed to parse $stdout metric: {}", err.message),
            )
        });
    }
    let trimmed = stdout.trim();
    let doc: Value = serde_json::from_str(trimmed)
        .or_else(|_| {
            stdout
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .ok_or_else(|| serde_json::Error::io(std::io::Error::other("empty")))
                .and_then(|line| serde_json::from_str(line.trim()))
        })
        .map_err(|_| {
            Error::operational(
                "laws.invalid_metric_output",
                "metric_cmd stdout did not contain valid JSON",
            )
        })?;
    let mut cur = &doc;
    for seg in metric_key.split('.') {
        cur = cur.get(seg).ok_or_else(|| {
            Error::operational(
                "laws.missing_metric_key",
                format!("metric_key `{metric_key}` not found in JSON output"),
            )
        })?;
    }
    match cur {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(MetricDecimal::from_i64(i))
            } else {
                MetricDecimal::parse_rounded_half_even(&n.to_string()).map_err(|err| {
                    Error::operational(
                        "laws.invalid_metric_output",
                        format!("invalid numeric metric `{metric_key}`: {}", err.message),
                    )
                })
            }
        }
        Value::String(s) => MetricDecimal::parse_rounded_half_even(s).map_err(|err| {
            Error::operational(
                "laws.invalid_metric_output",
                format!("invalid string metric `{metric_key}`: {}", err.message),
            )
        }),
        _ => Err(Error::operational(
            "laws.invalid_metric_output",
            format!("metric_key `{metric_key}` must resolve to a number or decimal string"),
        )),
    }
}

fn ledger_path(home: &Home, host: &Host<'_>, id: &SessionId) -> PathBuf {
    SessionFiles::new(home, host)
        .dir(id)
        .join("autoresearch.jsonl")
}

fn read_autoresearch_history(
    home: &Home,
    host: &Host<'_>,
    id: &SessionId,
) -> Result<Vec<AutoresearchEntry>> {
    let path = ledger_path(home, host, id);
    let bytes = match host.fs.read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::from_io("laws.history_read", e)),
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Error::invariant("laws.history_corrupt", "autoresearch.jsonl is not UTF-8"))?;
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: AutoresearchEntry = serde_json::from_str(trimmed).map_err(|e| {
            Error::invariant(
                "laws.history_corrupt",
                format!("corrupt autoresearch entry: {e}"),
            )
        })?;
        out.push(entry);
    }
    Ok(out)
}

fn best_prior_keep(
    home: &Home,
    host: &Host<'_>,
    id: &SessionId,
    direction: AutoresearchDirection,
) -> Result<Option<MetricDecimal>> {
    let entries = read_autoresearch_history(home, host, id)?;
    let mut best: Option<MetricDecimal> = None;
    for entry in entries {
        if !entry.kept || entry.direction != direction.as_str() {
            continue;
        }
        let Ok(val) = MetricDecimal::parse_rounded_half_even(&entry.metric) else {
            continue;
        };
        best = Some(match best {
            None => val,
            Some(cur) => match direction {
                AutoresearchDirection::Higher => {
                    if val > cur {
                        val
                    } else {
                        cur
                    }
                }
                AutoresearchDirection::Lower => {
                    if val < cur {
                        val
                    } else {
                        cur
                    }
                }
            },
        });
    }
    Ok(best)
}

fn append_autoresearch_entry(
    home: &Home,
    host: &Host<'_>,
    id: &SessionId,
    entry: &AutoresearchEntry,
) -> Result<()> {
    let files = SessionFiles::new(home, host);
    let _lock = files.lock(id)?;
    let path = files.dir(id).join("autoresearch.jsonl");
    let mut existing = match host.fs.read(&path) {
        Ok(b) => String::from_utf8(b).map_err(|_| {
            Error::invariant("laws.history_corrupt", "autoresearch.jsonl is not UTF-8")
        })?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(Error::from_io("laws.history_read", e)),
    };
    let line = serde_json::to_string(entry)
        .map_err(|e| Error::operational("laws.history_serialize", e.to_string()))?;
    if !existing.is_empty() && !existing.ends_with('\n') {
        existing.push('\n');
    }
    existing.push_str(&line);
    existing.push('\n');
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &path,
        existing.as_bytes(),
        FileMode::Private,
    )
    .map_err(|e| Error::from_io("laws.history_write", e))
}

/// Run an in-process `xqua laws ...` declared gate and seal action evidence.
pub(crate) fn run_gate_laws(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    argv: &[String],
    _sandbox: SandboxMode,
    _network: bool,
) -> Result<LawsGateOutcome> {
    let started_at = host.clock.wall_ms();
    let res = match argv.get(2).map(String::as_str) {
        Some("check") => run_in(
            home,
            host,
            &LawsArgs {
                cmd: LawsCmd::Check {
                    input: context.session.as_ref().map(|s| s.id.clone()),
                    base: None,
                    all: argv.iter().any(|a| a == "--all"),
                    json: true,
                },
            },
            &context.worktree,
        ),
        Some("eval") => run_in(
            home,
            host,
            &LawsArgs {
                cmd: LawsCmd::Eval {
                    input: context.session.as_ref().map(|s| s.id.clone()),
                    base: None,
                    baseline: None,
                    compare_best: argv.iter().any(|a| a == "--compare-best"),
                    snapshot_on_keep: false,
                    label: None,
                    json: true,
                },
            },
            &context.worktree,
        ),
        _ => Err(Error::usage(
            "gate.unsupported_laws_argv",
            format!("unsupported laws gate argv: {argv:?}"),
        )),
    };
    let ended_at = host.clock.wall_ms();
    let out = res?;
    let (exit, body_val) = (out.exit, out.data);
    let evidence_body = EvidenceBody {
        v: 1,
        kind: "action".to_string(),
        actor: actor_for(context),
        subject: subject_for(context),
        command: CommandSpec {
            tool: "xqua".to_string(),
            argv: argv.to_vec(),
            cwd: ".".to_string(),
        },
        inputs: json!({}),
        outputs: json!([]),
        exit,
        started_at,
        ended_at,
        body: body_val,
        proof: Some(VerificationSummary {
            executed: vec!["laws".to_string()],
            replayed_verified: Vec::new(),
            assumptions: vec![
                "laws:in_process".to_string(),
                "readpatch:untraced".to_string(),
            ],
            unverified: Vec::new(),
            witnesses: BTreeMap::new(),
            proven: Vec::new(),
            assumed: Vec::new(),
            witness_digest: None,
            toolchain: None,
        }),
    };
    let rec = EvidenceLog::new(home, host).append(evidence_body)?;
    Ok(LawsGateOutcome {
        action_evidence_id: rec.id,
        exit,
    })
}
