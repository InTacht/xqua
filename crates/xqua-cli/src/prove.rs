//! `xqua prove`: fuzzing, deterministic simulation, pinned Lean 4 / Rust formal
//! verification, crash promotion, and CAS corpus management.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use clap::{ArgAction, Args, Subcommand};
use serde_json::{Value, json};
use xqua_bridge::Purpose;
use xqua_eco_rust::xqua_lock::XquaLock;
use xqua_engine::{EngineRun, Mode, parse_engine_argv};
use xqua_git::Git;
use xqua_home::Home;
use xqua_intel::{ChangedFile, ImpactReport, ImpactRequest, WideningScope};
use xqua_os::{Error, Host, ReadPatchMode, Result, SandboxMode};
use xqua_prove::{
    BuiltinSimOutcome, BuiltinSimQuery, ProveCommand, ProveEnv, ProveLane, ProveProofSummary,
    ProveReport, ProveRequest, ProveRoots, ProveSummary, corpus, formal_is_configured,
    fuzz_target_key, model_target_key, parse_prove_argv, promote, run_prove, sim_target_key,
};
use xqua_record::{
    Actor, CommandSpec, EventLog, EvidenceBody, EvidenceLog, Subject, VerificationSummary,
};
use xqua_workspace::{
    ProveFuzzSpec, ProveModelKind, ProveModelSpec, ProveSimKind, ProveSimSpec, ProveSpec,
    ProveTargetKind, REPO_MAY, RustFormalBackend, ScopePolicy, Workspace, glob_match,
    merge_sandbox, parse_toml,
};

use crate::{build, run};

/// `xqua prove` CLI arguments.
#[derive(Args, Debug)]
pub struct ProveArgs {
    /// Subcommand (`fuzz`, `sim`, `formal`, `model`, `promote`, `corpus`).
    #[command(subcommand)]
    pub cmd: Option<ProveSubcmd>,
    /// Run inside a named session (`sessions/<id>`).
    #[arg(long = "in", value_name = "SESSION", global = true)]
    pub in_session: Option<String>,
    /// Select only prove targets affected by git changes.
    #[arg(long, global = true)]
    pub affected: bool,
    /// Git ref for `--affected` comparison (requires `--affected`).
    #[arg(long, value_name = "REF", global = true)]
    pub base: Option<String>,
    /// Fail closed (`prove.unverified_required`) if any obligation stays unverified.
    #[arg(long, global = true)]
    pub require: bool,
    /// Sandbox mode (`auto`, `require`, `off`).
    #[arg(long, value_name = "MODE", global = true)]
    pub sandbox: Option<String>,
    /// ReadPatch tracing mode (`auto`, `require`, `off`).
    #[arg(long, value_name = "MODE", global = true)]
    pub read_patch: Option<String>,
    /// Bypass formal certificate cache.
    #[arg(long, global = true)]
    pub no_cache: bool,
    /// Print the JSON envelope.
    #[arg(long, global = true)]
    pub json: bool,
    /// Run fuzz lane (umbrella `xqua prove` only).
    #[arg(long)]
    pub fuzz: bool,
    /// Run DST sim lane (umbrella `xqua prove` only).
    #[arg(long)]
    pub sim: bool,
    /// Run formal lane (umbrella `xqua prove` only).
    #[arg(long)]
    pub lean: bool,
    /// Run formal lane (alias for `--lean` on umbrella `xqua prove`).
    #[arg(long)]
    pub formal: bool,
    /// Run bounded model checking lane (umbrella `xqua prove` only).
    #[arg(long)]
    pub model: bool,
    /// Restrict execution to a single named target (umbrella `xqua prove`).
    #[arg(long, value_name = "NAME")]
    pub target: Option<String>,
    /// Explicit 64-bit seed (`u64` or `0x`-hex, umbrella `xqua prove`).
    #[arg(long, value_name = "U64")]
    pub seed: Option<String>,
}

/// `xqua prove` subcommands.
#[derive(Subcommand, Debug)]
pub enum ProveSubcmd {
    /// Run fuzz targets from `[[prove.fuzz]]`.
    Fuzz {
        /// Restrict to one named fuzz target.
        #[arg(long, value_name = "NAME")]
        target: Option<String>,
        /// Override max fuzz runs (`1..=10_000_000`).
        #[arg(long, value_name = "N")]
        runs: Option<u64>,
        /// Override 64-bit RNG seed.
        #[arg(long, value_name = "U64")]
        seed: Option<String>,
        /// Override per-target timeout in milliseconds (`100..=3_600_000`).
        #[arg(long, value_name = "MS")]
        timeout_ms: Option<u64>,
    },
    /// Run deterministic simulation targets (`[[prove.sim]]` or built-in).
    Sim {
        /// Restrict to one named sim target.
        #[arg(long, value_name = "NAME")]
        target: Option<String>,
        /// Built-in `xqua-sim` suite (`qa`, `integration`, `security`, `all`).
        #[arg(long, value_name = "SUITE")]
        suite: Option<String>,
        /// Execute built-in `xqua-sim` campaign.
        #[arg(long)]
        builtin: bool,
        /// Override root 64-bit RNG seed.
        #[arg(long, value_name = "U64")]
        seed: Option<String>,
        /// Override seeds per campaign.
        #[arg(long, value_name = "N")]
        seeds: Option<usize>,
        /// Override ticks per seed.
        #[arg(long, value_name = "N")]
        ticks: Option<u64>,
        /// Override simulated nodes.
        #[arg(long, value_name = "N")]
        nodes: Option<usize>,
        /// Enforce double-run determinism check.
        #[arg(
            long = "check-determinism",
            action = ArgAction::SetTrue,
            overrides_with = "no_check_determinism"
        )]
        check_determinism: bool,
        /// Skip double-run determinism check.
        #[arg(
            long = "no-check-determinism",
            action = ArgAction::SetTrue,
            overrides_with = "check_determinism"
        )]
        no_check_determinism: bool,
    },
    /// Run pinned Lean 4 and optional Rust formal verification.
    Formal {
        /// Override `[prove.formal].lake_dir`.
        #[arg(long, value_name = "DIR")]
        lake_dir: Option<String>,
        /// Override `[prove.formal].rust_backend` (`none`, `kani`, `anneal`, `smt`).
        #[arg(long, value_name = "BACKEND")]
        backend: Option<String>,
        /// Allow unpinned host Lean toolchain (forbidden in gates).
        #[arg(long)]
        allow_unpinned: bool,
        /// Allow missing Lean toolchain without failing explicit formal checks (forbidden in gates).
        #[arg(long)]
        allow_missing: bool,
        /// Materialize verified `.olean` tree into `<lake_dir>/.lake` (must be gitignored in gates).
        #[arg(long)]
        materialize_olean: bool,
    },
    /// Run bounded finite-state model checks from `[[prove.model]]`.
    Model {
        /// Restrict to one named model target.
        #[arg(long, value_name = "NAME")]
        target: Option<String>,
        /// Override max states (`1..=1_000_000`).
        #[arg(long, value_name = "N")]
        max_states: Option<usize>,
        /// Override max BFS/DFS depth (`1..=4_096`).
        #[arg(long, value_name = "N")]
        max_depth: Option<usize>,
        /// Override search strategy (`bfs` or `dfs`).
        #[arg(long, value_name = "SEARCH")]
        search: Option<String>,
        /// Disable deadlock checking (`check_deadlock = false`).
        #[arg(long = "no-check-deadlock")]
        no_check_deadlock: bool,
    },
    /// Promote a CAS fuzz crash artifact into a deterministic `#[test]` file.
    Promote {
        /// Crash ID prefix or 64-hex minimized blob hash.
        crash_id: String,
        /// Disambiguate crash ID by target name.
        #[arg(long, value_name = "NAME")]
        target: Option<String>,
        /// Override destination path (still verified against `[scope].protected`).
        #[arg(long, value_name = "PATH")]
        out: Option<String>,
        /// Overwrite existing regression test file.
        #[arg(long)]
        force: bool,
    },
    /// Inspect or clean cached fuzz corpus seeds and crash artifacts in CAS.
    Corpus {
        /// Corpus action.
        #[command(subcommand)]
        action: CorpusSubcmdCli,
    },
}

/// `xqua prove corpus` subcommands.
#[derive(Subcommand, Debug)]
pub enum CorpusSubcmdCli {
    /// List fuzz corpus seed and crash counts.
    Ls {
        /// Restrict listing to one target.
        #[arg(long, value_name = "NAME")]
        target: Option<String>,
    },
    /// Remove stale corpus entries not declared in `xqua.toml` (or clear one target).
    Clean {
        /// Restrict cleanup to one target.
        #[arg(long, value_name = "NAME")]
        target: Option<String>,
    },
}

/// Output of one `xqua prove` CLI or MCP invocation.
#[derive(Clone, Debug)]
pub struct ProveOutput {
    /// JSON payload (`data` inside `--json` envelope).
    pub data: Value,
    /// Human-readable output line(s).
    pub human: String,
    /// Process exit code (`0` pass, `101` crash/failure).
    pub exit: i32,
}

/// Output of a `run_prove_gate` execution for gate evidence sealing.
#[derive(Clone, Debug)]
pub(crate) struct ProveGateDone {
    /// Process exit code (`0` or `101`).
    pub exit: i32,
    /// Action evidence ID sealed by `prove`.
    pub action_evidence_id: String,
    /// Anneal-style summary from `ProveReport`.
    pub proof: ProveProofSummary,
    /// CAS witness roots embedded in `EvidenceBody.body.prove_roots`.
    pub roots: ProveRoots,
    /// The remote cache that no build used, because it is not approved.
    pub remote_unapproved: Option<crate::remote::UnapprovedRemote>,
}

impl ProveArgs {
    fn to_argv(&self) -> Result<Vec<String>> {
        if self.cmd.is_some()
            && (self.fuzz
                || self.sim
                || self.lean
                || self.formal
                || self.model
                || self.target.is_some()
                || self.seed.is_some())
        {
            return Err(Error::usage(
                "prove.invalid_arg",
                "umbrella flags (`--fuzz`, `--sim`, `--lean`, `--formal`, `--model`, root `--target`/`--seed`) cannot be combined with a subcommand",
            ));
        }

        let mut argv = vec!["xqua".to_string(), "prove".to_string()];
        match &self.cmd {
            None => {
                if self.fuzz {
                    argv.push("--fuzz".to_string());
                }
                if self.sim {
                    argv.push("--sim".to_string());
                }
                if self.lean {
                    argv.push("--lean".to_string());
                }
                if self.formal {
                    argv.push("--formal".to_string());
                }
                if self.model {
                    argv.push("--model".to_string());
                }
                if let Some(target) = &self.target {
                    argv.push("--target".to_string());
                    argv.push(target.clone());
                }
                if let Some(seed) = &self.seed {
                    argv.push("--seed".to_string());
                    argv.push(seed.clone());
                }
            }
            Some(ProveSubcmd::Fuzz {
                target,
                runs,
                seed,
                timeout_ms,
            }) => {
                argv.push("fuzz".to_string());
                if let Some(target) = target {
                    argv.push("--target".to_string());
                    argv.push(target.clone());
                }
                if let Some(runs) = runs {
                    argv.push("--runs".to_string());
                    argv.push(runs.to_string());
                }
                if let Some(seed) = seed {
                    argv.push("--seed".to_string());
                    argv.push(seed.clone());
                }
                if let Some(ms) = timeout_ms {
                    argv.push("--timeout-ms".to_string());
                    argv.push(ms.to_string());
                }
            }
            Some(ProveSubcmd::Sim {
                target,
                suite,
                builtin,
                seed,
                seeds,
                ticks,
                nodes,
                check_determinism,
                no_check_determinism,
            }) => {
                argv.push("sim".to_string());
                if let Some(target) = target {
                    argv.push("--target".to_string());
                    argv.push(target.clone());
                }
                if let Some(suite) = suite {
                    argv.push("--suite".to_string());
                    argv.push(suite.clone());
                }
                if *builtin {
                    argv.push("--builtin".to_string());
                }
                if let Some(seed) = seed {
                    argv.push("--seed".to_string());
                    argv.push(seed.clone());
                }
                if let Some(seeds) = seeds {
                    argv.push("--seeds".to_string());
                    argv.push(seeds.to_string());
                }
                if let Some(ticks) = ticks {
                    argv.push("--ticks".to_string());
                    argv.push(ticks.to_string());
                }
                if let Some(nodes) = nodes {
                    argv.push("--nodes".to_string());
                    argv.push(nodes.to_string());
                }
                if *check_determinism {
                    argv.push("--check-determinism".to_string());
                }
                if *no_check_determinism {
                    argv.push("--no-check-determinism".to_string());
                }
            }
            Some(ProveSubcmd::Formal {
                lake_dir,
                backend,
                allow_unpinned,
                allow_missing,
                materialize_olean,
            }) => {
                argv.push("formal".to_string());
                if let Some(dir) = lake_dir {
                    argv.push("--lake-dir".to_string());
                    argv.push(dir.clone());
                }
                if let Some(backend) = backend {
                    argv.push("--backend".to_string());
                    argv.push(backend.clone());
                }
                if *allow_unpinned {
                    argv.push("--allow-unpinned".to_string());
                }
                if *allow_missing {
                    argv.push("--allow-missing".to_string());
                }
                if *materialize_olean {
                    argv.push("--materialize-olean".to_string());
                }
            }
            Some(ProveSubcmd::Model {
                target,
                max_states,
                max_depth,
                search,
                no_check_deadlock,
            }) => {
                argv.push("model".to_string());
                if let Some(target) = target {
                    argv.push("--target".to_string());
                    argv.push(target.clone());
                }
                if let Some(n) = max_states {
                    argv.push("--max-states".to_string());
                    argv.push(n.to_string());
                }
                if let Some(n) = max_depth {
                    argv.push("--max-depth".to_string());
                    argv.push(n.to_string());
                }
                if let Some(s) = search {
                    argv.push("--search".to_string());
                    argv.push(s.clone());
                }
                if *no_check_deadlock {
                    argv.push("--no-check-deadlock".to_string());
                }
            }
            Some(ProveSubcmd::Promote {
                crash_id,
                target,
                out,
                force,
            }) => {
                argv.push("promote".to_string());
                argv.push(crash_id.clone());
                if let Some(target) = target {
                    argv.push("--target".to_string());
                    argv.push(target.clone());
                }
                if let Some(out) = out {
                    argv.push("--out".to_string());
                    argv.push(out.clone());
                }
                if *force {
                    argv.push("--force".to_string());
                }
            }
            Some(ProveSubcmd::Corpus { action }) => {
                argv.push("corpus".to_string());
                match action {
                    CorpusSubcmdCli::Ls { target } => {
                        argv.push("ls".to_string());
                        if let Some(target) = target {
                            argv.push("--target".to_string());
                            argv.push(target.clone());
                        }
                    }
                    CorpusSubcmdCli::Clean { target } => {
                        argv.push("clean".to_string());
                        if let Some(target) = target {
                            argv.push("--target".to_string());
                            argv.push(target.clone());
                        }
                    }
                }
            }
        }

        if let Some(session) = &self.in_session {
            argv.push("--in".to_string());
            argv.push(session.clone());
        }
        if self.affected {
            argv.push("--affected".to_string());
        }
        if let Some(base) = &self.base {
            argv.push("--base".to_string());
            argv.push(base.clone());
        }
        if self.require {
            argv.push("--require".to_string());
        }
        if let Some(sandbox) = &self.sandbox {
            argv.push("--sandbox".to_string());
            argv.push(sandbox.clone());
        }
        if let Some(read_patch) = &self.read_patch {
            argv.push("--read-patch".to_string());
            argv.push(read_patch.clone());
        }
        if self.no_cache {
            argv.push("--no-cache".to_string());
        }
        if self.json {
            argv.push("--json".to_string());
        }
        Ok(argv)
    }
}

fn fs_is_file(host: &Host<'_>, path: &Path) -> bool {
    host.fs.metadata(path).is_ok_and(|m| !m.is_dir)
}

fn fs_exists(host: &Host<'_>, path: &Path) -> bool {
    host.fs.metadata(path).is_ok()
}

/// Run `xqua prove` from parsed CLI arguments.
pub fn run(home: &Home, host: &Host<'_>, args: &ProveArgs) -> Result<ProveOutput> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("prove.cwd", e))?;
    let argv = args.to_argv()?;
    run_argv(home, host, &cwd, &argv, false)
}

/// Parse and run an `xqua prove ...` argv slice in `cwd`.
pub fn run_argv(
    home: &Home,
    host: &Host<'_>,
    cwd: &Path,
    argv: &[String],
    in_gate: bool,
) -> Result<ProveOutput> {
    run_argv_with_daemon(home, host, cwd, argv, in_gate, true)
}

/// Parse and run `xqua prove`, optionally refusing to auto-start `xquad`.
pub(crate) fn run_argv_with_daemon(
    home: &Home,
    host: &Host<'_>,
    cwd: &Path,
    argv: &[String],
    in_gate: bool,
    allow_auto_start: bool,
) -> Result<ProveOutput> {
    let request = parse_prove_argv(argv, in_gate)?;
    execute_in_dir_with(home, host, cwd, &request, argv, allow_auto_start)
}

fn execute_in_dir_with(
    home: &Home,
    host: &Host<'_>,
    cwd: &Path,
    request: &ProveRequest,
    argv: &[String],
    allow_auto_start: bool,
) -> Result<ProveOutput> {
    let purpose = if request.in_gate || run::is_gate_command() {
        Purpose::Gate
    } else {
        Purpose::Dev
    };
    let resolved = resolve_prove_context(home, host, cwd, request.session.as_deref(), purpose)?;
    let (out, _) = execute_resolved(
        home,
        host,
        &resolved,
        resolved.context.as_ref(),
        request,
        argv,
        None,
        false,
        allow_auto_start,
    )?;
    Ok(out)
}

/// Return `true` when the gate `xqua prove` command needs Cargo Phase-1 builds.
pub(crate) fn gate_needs_rust_build(
    home: &Home,
    host: &Host<'_>,
    context: &run::Context,
    argv: &[String],
) -> Result<bool> {
    let request = parse_prove_argv(argv, true)?;
    let ws_root = build::canon_simplified(host, &context.worktree);
    let (prove_spec, _) = load_prove_and_scope(home, host, Some(context), &ws_root)?;
    Ok(!collect_compile_targets(&request.command, &prove_spec).is_empty())
}

/// Return `<lake_dir>/.lake` (normalized) when `--materialize-olean` is in the gate argv.
pub(crate) fn gate_materialize_lake_dir(
    home: &Home,
    host: &Host<'_>,
    context: &run::Context,
    argv: &[String],
) -> Result<Option<String>> {
    let request = parse_prove_argv(argv, true)?;
    let ProveCommand::Formal {
        lake_dir,
        materialize_olean: true,
        ..
    } = request.command
    else {
        return Ok(None);
    };
    let ws_root = build::canon_simplified(host, &context.worktree);
    let (prove_spec, _) = load_prove_and_scope(home, host, Some(context), &ws_root)?;
    let effective = lake_dir.or(prove_spec.formal.lake_dir);
    let norm = effective
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != ".")
        .map(|s| s.trim_end_matches('/'));
    let rel = match norm {
        Some(dir) => format!("{dir}/.lake"),
        None => ".lake".to_string(),
    };
    Ok(Some(rel))
}

/// Execute `xqua prove` for a declared gate in `run.rs`.
pub(crate) fn run_gate_prove(
    home: &Home,
    host: &Host<'_>,
    context: &run::Context,
    argv: &[String],
    gate_sandbox: SandboxMode,
    network: bool,
) -> Result<ProveGateDone> {
    let request = parse_prove_argv(argv, true)?;
    let ws_root = build::canon_simplified(host, &context.worktree);
    let (prove_spec, scope) = load_prove_and_scope(home, host, Some(context), &ws_root)?;
    let reg_ws = build::resolve_workspace_for_policy(home, host, Some(context), &ws_root)?;
    let resolved = ResolvedProveContext {
        ws_root,
        reg_ws,
        context: None,
        prove_spec,
        scope,
    };
    let (out, gate_done) = execute_resolved(
        home,
        host,
        &resolved,
        Some(context),
        &request,
        argv,
        Some(gate_sandbox),
        network,
        true,
    )?;
    gate_done.ok_or_else(|| {
        Error::usage(
            "gate.override_forbidden",
            format!(
                "gate `prove` must execute verification lanes cleanly (got exit {})",
                out.exit
            ),
        )
    })
}

struct ResolvedProveContext {
    ws_root: PathBuf,
    reg_ws: Option<Workspace>,
    context: Option<run::Context>,
    prove_spec: ProveSpec,
    scope: ScopePolicy,
}

fn read_xqua_toml_spec(
    host: &Host<'_>,
    root: &Path,
) -> Result<Option<xqua_workspace::WorkspaceConfig>> {
    let path = root.join("xqua.toml");
    if host.fs.is_symlink(&path).unwrap_or(false) {
        return Err(Error::invariant(
            "workspace.invalid_schema",
            format!("{} must not be a symlink", path.display()),
        ));
    }
    match host.fs.metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::from_io("workspace.read", e)),
    }
    let bytes = host
        .fs
        .read(&path)
        .map_err(|e| Error::from_io("workspace.read", e))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Error::operational("workspace.invalid_schema", "xqua.toml is not UTF-8"))?;
    let cfg = parse_toml(text)?;
    Ok(Some(cfg))
}

pub(crate) fn load_prove_and_scope(
    home: &Home,
    host: &Host<'_>,
    context: Option<&run::Context>,
    ws_root: &Path,
) -> Result<(ProveSpec, ScopePolicy)> {
    // In a gate, only the commit can replace the registered table: git may ignore
    // the file in the worktree, and then neither digest nor reviewer sees it.
    let in_gate = context.is_some_and(|ctx| ctx.gate_workspace.is_some()) || run::is_gate_command();
    let git = Git::new(home, host);
    let wt_cfg = if in_gate
        && fs_exists(host, &ws_root.join("xqua.toml"))
        && git
            .tree_file(ws_root, &git.head(ws_root)?.0, "xqua.toml")?
            .is_none()
    {
        None
    } else {
        read_xqua_toml_spec(host, ws_root)?
    };
    let reg_ws = build::resolve_workspace_for_policy(home, host, context, ws_root)?;
    // Without an own `xqua.toml`, the registered one governs.
    let (prove_spec, declared_scope) = match (wt_cfg, reg_ws) {
        (Some(cfg), _) => {
            let mut scope = cfg.scope;
            scope.protected.extend(cfg.laws.paths);
            (cfg.prove, scope)
        }
        (None, Some(ws)) => {
            let mut scope = ws.scope;
            scope.protected.extend(ws.laws.paths);
            (ws.prove, scope)
        }
        (None, None) => Default::default(),
    };
    let scope = if let Some(ctx) = context
        && let Some(rec) = &ctx.session
    {
        // Freeze session scope policy inside work sessions so unapproved worktree
        // edits cannot weaken protected or high-risk rules.
        let mut protected = rec.protected_globs.clone();
        protected.extend(rec.law_globs.iter().cloned());
        ScopePolicy {
            protected,
            high_risk: rec.high_risk_globs.clone(),
        }
    } else {
        declared_scope
    };
    Ok((prove_spec, scope))
}

fn discover_non_cargo_root(host: &Host<'_>, cwd: &Path) -> PathBuf {
    let start = build::canon_simplified(host, cwd);
    for dir in start.ancestors() {
        if fs_is_file(host, &dir.join("xqua.toml")) || fs_is_file(host, &dir.join("xqua.lock")) {
            return dir.to_path_buf();
        }
    }
    for dir in start.ancestors() {
        if fs_is_file(host, &dir.join("lean-toolchain"))
            || fs_is_file(host, &dir.join("lakefile.toml"))
            || fs_is_file(host, &dir.join("lakefile.lean"))
        {
            return dir.to_path_buf();
        }
    }
    for dir in start.ancestors() {
        if fs_exists(host, &dir.join(".git")) {
            return dir.to_path_buf();
        }
    }
    start
}

fn is_missing_cargo_manifest(err: &Error) -> bool {
    err.code == "manifest.not_found"
        || err.code == "not_found"
        || (err.code == "manifest.parse" && err.message.starts_with("no Cargo.toml found"))
}

fn resolve_prove_context(
    home: &Home,
    host: &Host<'_>,
    cwd: &Path,
    session: Option<&str>,
    purpose: Purpose,
) -> Result<ResolvedProveContext> {
    let context = match build::resolve_context_for_manifest(home, host, session, cwd, None) {
        Ok((ctx, _)) => Some(ctx),
        Err(e) if session.is_none() && is_missing_cargo_manifest(&e) => None,
        Err(e) => return Err(e),
    };
    let ws_root = match (&context, purpose) {
        (Some(ctx), Purpose::Gate) => build::canon_simplified(host, &ctx.worktree),
        (Some(ctx), Purpose::Dev) => match build::root_and_checkout(home, host, ctx, cwd) {
            Ok((root, _)) => root,
            Err(e) if is_missing_cargo_manifest(&e) => discover_non_cargo_root(host, cwd),
            Err(e) => return Err(e),
        },
        (None, _) => discover_non_cargo_root(host, cwd),
    };
    let reg_ws = build::resolve_workspace_for_policy(home, host, context.as_ref(), &ws_root)?;
    let (prove_spec, scope) = load_prove_and_scope(home, host, context.as_ref(), &ws_root)?;
    Ok(ResolvedProveContext {
        ws_root,
        reg_ws,
        context,
        prove_spec,
        scope,
    })
}

fn prove_actor(context: Option<&run::Context>) -> Actor {
    let mut actor = match context {
        Some(ctx) => run::actor_for(ctx),
        None => Actor {
            user: std::env::var("USER").unwrap_or_else(|_| "unknown".to_string()),
            session: "cli".to_string(),
            role: "prove".to_string(),
            tool: "xqua".to_string(),
        },
    };
    actor.role = "prove".to_string();
    actor
}

fn prove_subject(context: Option<&run::Context>) -> Subject {
    match context {
        Some(ctx) => run::subject_for(ctx),
        None => Subject {
            session: "cli".to_string(),
            repos: Vec::new(),
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CompileTarget {
    key: String,
    package: String,
    target_kind: ProveTargetKind,
    target: String,
}

fn collect_compile_targets(command: &ProveCommand, spec: &ProveSpec) -> Vec<CompileTarget> {
    let mut out = Vec::new();
    match command {
        ProveCommand::Fuzz { target, .. } => {
            for f in &spec.fuzz {
                if target.as_ref().is_none_or(|t| t == &f.name) {
                    out.push(CompileTarget {
                        key: fuzz_target_key(&f.name),
                        package: f.package.clone(),
                        target_kind: f.target_kind,
                        target: f.target.clone(),
                    });
                }
            }
        }
        ProveCommand::Sim {
            target,
            suite,
            builtin,
            ..
        } => {
            if let Some(name) = target {
                if let Some(s) = spec
                    .sim
                    .iter()
                    .find(|s| &s.name == name && s.kind == ProveSimKind::Workspace)
                    && let (Some(pkg), Some(tgt)) = (&s.package, &s.target)
                {
                    out.push(CompileTarget {
                        key: sim_target_key(&s.name),
                        package: pkg.clone(),
                        target_kind: s.target_kind,
                        target: tgt.clone(),
                    });
                }
            } else if !*builtin && suite.is_none() {
                for s in &spec.sim {
                    if s.kind == ProveSimKind::Workspace
                        && let (Some(pkg), Some(tgt)) = (&s.package, &s.target)
                    {
                        out.push(CompileTarget {
                            key: sim_target_key(&s.name),
                            package: pkg.clone(),
                            target_kind: s.target_kind,
                            target: tgt.clone(),
                        });
                    }
                }
            }
        }
        ProveCommand::Model { target, .. } => {
            for m in &spec.model {
                if m.kind == ProveModelKind::Harness
                    && target.as_ref().is_none_or(|t| t == &m.name)
                    && let (Some(pkg), Some(tgt)) = (&m.package, &m.target)
                {
                    out.push(CompileTarget {
                        key: model_target_key(&m.name),
                        package: pkg.clone(),
                        target_kind: m.target_kind,
                        target: tgt.clone(),
                    });
                }
            }
        }
        ProveCommand::Run { lanes, target, .. } => {
            let fuzz_active = lanes.is_empty() || lanes.contains(&ProveLane::Fuzz);
            let sim_active = lanes.is_empty() || lanes.contains(&ProveLane::Sim);
            let model_active = lanes.is_empty() || lanes.contains(&ProveLane::Model);
            if fuzz_active {
                for f in &spec.fuzz {
                    if target.as_ref().is_none_or(|t| t == &f.name) {
                        out.push(CompileTarget {
                            key: fuzz_target_key(&f.name),
                            package: f.package.clone(),
                            target_kind: f.target_kind,
                            target: f.target.clone(),
                        });
                    }
                }
            }
            if sim_active {
                for s in &spec.sim {
                    if s.kind == ProveSimKind::Workspace
                        && target.as_ref().is_none_or(|t| t == &s.name)
                        && let (Some(pkg), Some(tgt)) = (&s.package, &s.target)
                    {
                        out.push(CompileTarget {
                            key: sim_target_key(&s.name),
                            package: pkg.clone(),
                            target_kind: s.target_kind,
                            target: tgt.clone(),
                        });
                    }
                }
            }
            if model_active {
                for m in &spec.model {
                    if m.kind == ProveModelKind::Harness
                        && target.as_ref().is_none_or(|t| t == &m.name)
                        && let (Some(pkg), Some(tgt)) = (&m.package, &m.target)
                    {
                        out.push(CompileTarget {
                            key: model_target_key(&m.name),
                            package: pkg.clone(),
                            target_kind: m.target_kind,
                            target: tgt.clone(),
                        });
                    }
                }
            }
        }
        ProveCommand::Formal { .. }
        | ProveCommand::Promote { .. }
        | ProveCommand::Corpus { .. } => {}
    }
    out
}

fn validate_requested_target(command: &ProveCommand, spec: &ProveSpec) -> Result<()> {
    match command {
        ProveCommand::Fuzz {
            target: Some(name), ..
        } => {
            if !spec.fuzz.iter().any(|s| &s.name == name) {
                return Err(Error::usage(
                    "prove.unknown_target",
                    format!("unknown fuzz target {name:?}"),
                ));
            }
        }
        ProveCommand::Sim {
            target: Some(name), ..
        } => {
            if !spec.sim.iter().any(|s| &s.name == name) {
                return Err(Error::usage(
                    "prove.unknown_target",
                    format!("unknown sim target {name:?}"),
                ));
            }
        }
        ProveCommand::Model {
            target: Some(name), ..
        } => {
            if !spec.model.iter().any(|s| &s.name == name) {
                return Err(Error::usage(
                    "prove.unknown_target",
                    format!("unknown model target {name:?}"),
                ));
            }
        }
        ProveCommand::Run {
            target: Some(name), ..
        } => {
            let in_fuzz = spec.fuzz.iter().any(|s| &s.name == name);
            let in_sim = spec.sim.iter().any(|s| &s.name == name);
            let in_model = spec.model.iter().any(|s| &s.name == name);
            if !in_fuzz && !in_sim && !in_model {
                return Err(Error::usage(
                    "prove.unknown_target",
                    format!("unknown prove target {name:?}"),
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

fn is_builtin_sim_trigger(path: &str) -> bool {
    path == "xqua.toml"
        || path.starts_with("crates/xqua-prove/")
        || path.starts_with("crates/xqua-cli/src/prove")
        || path.starts_with("crates/xqua-sim/")
        || path.starts_with("crates/xqua-cas/")
        || path.starts_with("crates/xqua-record/")
        || path.starts_with("crates/xqua-os/")
}

fn is_lean_file_or_manifest(path: &str) -> bool {
    if path.ends_with(".lean") {
        return true;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    name == "lakefile.toml"
        || name == "lakefile.lean"
        || name == "lake-manifest.json"
        || name == "lean-toolchain"
}

fn is_global_widen_file(path: &str) -> bool {
    matches!(
        path,
        "xqua.toml" | "Cargo.lock" | "xqua.lock" | "rust-toolchain.toml"
    ) || path.starts_with("../")
}

fn compute_prove_impact(
    home: &Home,
    host: &Host<'_>,
    ws_root: &Path,
    context: Option<&run::Context>,
    base_ref: Option<&str>,
    allow_auto_start: bool,
) -> Result<ImpactReport> {
    let session_base = context.and_then(build::session_base_commit);
    let impact_req = ImpactRequest {
        base_ref: base_ref.map(str::to_string),
        session_base_commit: session_base.clone(),
        files: None,
    };
    match crate::intel::compute_impact_auto(home, host, ws_root, &impact_req, allow_auto_start) {
        Ok(report) => Ok(report),
        Err(err) if err.code == "intel.not_workspace" || err.code.starts_with("manifest.") => {
            let git = Git::new(home, host);
            let base_oid = if let Some(spec) = base_ref {
                let resolved = git
                    .rev_parse_commit(ws_root, spec)
                    .map_err(|e| Error::usage("intel.bad_base_ref", e.message))?;
                match resolved {
                    Some((oid, _)) => Some(oid),
                    None => {
                        return Err(Error::usage(
                            "intel.bad_base_ref",
                            format!("unknown git base revision {spec:?}"),
                        ));
                    }
                }
            } else if let Some(base) = session_base {
                Some(base)
            } else {
                git.head(ws_root).ok().map(|(oid, _)| oid)
            };

            if let Some(oid) = base_oid
                && let Ok(diff) = git.worktree_diff_status(ws_root, &oid)
            {
                let changed_files = diff
                    .into_iter()
                    .map(|entry| ChangedFile {
                        path: entry.path,
                        status: entry.status.as_str().to_string(),
                        cfg_test_only: false,
                    })
                    .collect();
                return Ok(ImpactReport {
                    workspace_root: ws_root.to_string_lossy().into_owned(),
                    base_commit: Some(oid),
                    base_source: if base_ref.is_some() {
                        xqua_intel::BaseSource::Flag
                    } else {
                        xqua_intel::BaseSource::Head
                    },
                    widened: WideningScope::None,
                    fallback_reasons: Vec::new(),
                    changed_files,
                    changed_symbols: Vec::new(),
                    affected_packages: Vec::new(),
                    affected_targets: Vec::new(),
                    disabled_targets: Vec::new(),
                    affected_check_packages: Vec::new(),
                    affected_check_targets: Vec::new(),
                });
            }

            Ok(ImpactReport {
                workspace_root: ws_root.to_string_lossy().into_owned(),
                base_commit: None,
                base_source: xqua_intel::BaseSource::Head,
                widened: WideningScope::Workspace,
                fallback_reasons: vec!["non_cargo_no_base".to_string()],
                changed_files: Vec::new(),
                changed_symbols: Vec::new(),
                affected_packages: Vec::new(),
                affected_targets: Vec::new(),
                disabled_targets: Vec::new(),
                affected_check_packages: Vec::new(),
                affected_check_targets: Vec::new(),
            })
        }
        Err(err) => Err(err),
    }
}

struct AffectedFilterOutcome {
    spec: ProveSpec,
    builtin_sim_triggered: bool,
    selected_count: usize,
    force_skip_all: bool,
    impact: ImpactReport,
}

fn filter_prove_spec_by_impact(
    raw: &ProveSpec,
    command: &ProveCommand,
    impact: ImpactReport,
) -> AffectedFilterOutcome {
    let changed: Vec<&str> = impact
        .changed_files
        .iter()
        .map(|f| f.path.as_str())
        .collect();
    let affected_pkgs: BTreeSet<&str> = impact
        .affected_packages
        .iter()
        .map(String::as_str)
        .collect();
    let global_widened = impact.widened == WideningScope::Workspace
        || changed.iter().any(|p| is_global_widen_file(p));

    let fuzz_selected = |f: &ProveFuzzSpec| -> bool {
        global_widened
            || affected_pkgs.contains(f.package.as_str())
            || f.inputs
                .iter()
                .any(|glob| changed.iter().any(|p| glob_match(glob, p)))
    };

    let sim_selected = |s: &ProveSimSpec| -> bool {
        if global_widened {
            return true;
        }
        match s.kind {
            ProveSimKind::Workspace => s
                .package
                .as_deref()
                .is_some_and(|pkg| affected_pkgs.contains(pkg)),
            ProveSimKind::Builtin => changed.iter().any(|p| is_builtin_sim_trigger(p)),
        }
    };

    let model_selected = |m: &ProveModelSpec| -> bool {
        if global_widened {
            return true;
        }
        let input_hit = m
            .inputs
            .iter()
            .any(|glob| changed.iter().any(|p| glob_match(glob, p)));
        match m.kind {
            ProveModelKind::Harness => {
                input_hit
                    || m.package
                        .as_deref()
                        .is_some_and(|pkg| affected_pkgs.contains(pkg))
            }
            ProveModelKind::Spec => {
                input_hit
                    || m.spec
                        .as_deref()
                        .is_some_and(|spec_path| changed.contains(&spec_path))
            }
        }
    };

    let mut filtered = raw.clone();
    filtered.fuzz = raw
        .fuzz
        .iter()
        .filter(|f| fuzz_selected(f))
        .cloned()
        .collect();
    filtered.sim = raw
        .sim
        .iter()
        .filter(|s| sim_selected(s))
        .cloned()
        .collect();
    filtered.model = raw
        .model
        .iter()
        .filter(|m| model_selected(m))
        .cloned()
        .collect();

    let lean_selected = if xqua_prove::lean_is_configured(&raw.formal) {
        if global_widened {
            true
        } else {
            let norm_lake = raw
                .formal
                .lake_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != ".")
                .map(|s| s.trim_end_matches('/'));
            match norm_lake {
                None => changed.iter().any(|p| is_lean_file_or_manifest(p)),
                Some(dir) => {
                    let prefix = format!("{dir}/");
                    changed.iter().any(|p| {
                        p.starts_with(&prefix)
                            || *p == "lean-toolchain"
                            || *p == "xqua.toml"
                            || *p == "xqua.lock"
                    })
                }
            }
        }
    } else {
        false
    };

    let rust_formal_selected = if raw.formal.rust_backend != RustFormalBackend::None {
        global_widened
            || (raw.formal.rust_packages.is_empty() && !affected_pkgs.is_empty())
            || raw
                .formal
                .rust_packages
                .iter()
                .any(|pkg| affected_pkgs.contains(pkg.as_str()))
    } else {
        false
    };

    if !lean_selected {
        filtered.formal.lake_dir = None;
        filtered.formal.lean_targets.clear();
        filtered.formal.lean_toolchain = None;
    }
    if !rust_formal_selected {
        filtered.formal.rust_backend = RustFormalBackend::None;
        filtered.formal.rust_packages.clear();
    }

    let builtin_sim_triggered = global_widened || changed.iter().any(|p| is_builtin_sim_trigger(p));

    let (selected_count, force_skip_all) = match command {
        ProveCommand::Fuzz { target, .. } => {
            let count = filtered
                .fuzz
                .iter()
                .filter(|f| target.as_ref().is_none_or(|t| t == &f.name))
                .count();
            (count, count == 0)
        }
        ProveCommand::Sim {
            target,
            suite,
            builtin,
            ..
        } => {
            if let Some(name) = target {
                let count = filtered.sim.iter().filter(|s| &s.name == name).count();
                (count, count == 0)
            } else if *builtin || suite.is_some() {
                let count = usize::from(builtin_sim_triggered);
                (count, count == 0)
            } else {
                let count = filtered.sim.len();
                (count, count == 0)
            }
        }
        ProveCommand::Formal {
            lake_dir, backend, ..
        } => {
            let explicit_lake = lake_dir.as_deref().is_some_and(|dir| {
                if global_widened {
                    return true;
                }
                let trim = dir.trim().trim_end_matches('/');
                if trim.is_empty() || trim == "." {
                    changed.iter().any(|p| is_lean_file_or_manifest(p))
                } else {
                    let prefix = format!("{trim}/");
                    changed.iter().any(|p| {
                        p.starts_with(&prefix) || *p == "lean-toolchain" || *p == "xqua.toml"
                    })
                }
            });
            let explicit_backend = backend.is_some_and(|b| {
                b != RustFormalBackend::None
                    && (global_widened
                        || !affected_pkgs.is_empty()
                        || raw
                            .formal
                            .rust_packages
                            .iter()
                            .any(|pkg| affected_pkgs.contains(pkg.as_str())))
            });
            let active = lean_selected || rust_formal_selected || explicit_lake || explicit_backend;
            (usize::from(active), !active)
        }
        ProveCommand::Model { target, .. } => {
            let count = filtered
                .model
                .iter()
                .filter(|m| target.as_ref().is_none_or(|t| t == &m.name))
                .count();
            (count, count == 0)
        }
        ProveCommand::Run { lanes, target, .. } => {
            let fuzz_active = lanes.is_empty() || lanes.contains(&ProveLane::Fuzz);
            let sim_active = lanes.is_empty() || lanes.contains(&ProveLane::Sim);
            let formal_active =
                target.is_none() && (lanes.is_empty() || lanes.contains(&ProveLane::Formal));
            let model_active = lanes.is_empty() || lanes.contains(&ProveLane::Model);
            let fuzz_count = if fuzz_active {
                filtered
                    .fuzz
                    .iter()
                    .filter(|f| target.as_ref().is_none_or(|t| t == &f.name))
                    .count()
            } else {
                0
            };
            let sim_count = if sim_active {
                filtered
                    .sim
                    .iter()
                    .filter(|s| target.as_ref().is_none_or(|t| t == &s.name))
                    .count()
            } else {
                0
            };
            let formal_count = usize::from(formal_active && formal_is_configured(&filtered.formal));
            let model_count = if model_active {
                filtered
                    .model
                    .iter()
                    .filter(|m| target.as_ref().is_none_or(|t| t == &m.name))
                    .count()
            } else {
                0
            };
            let count = fuzz_count + sim_count + formal_count + model_count;
            (count, count == 0)
        }
        ProveCommand::Promote { .. } | ProveCommand::Corpus { .. } => (0, false),
    };

    AffectedFilterOutcome {
        spec: filtered,
        builtin_sim_triggered,
        selected_count,
        force_skip_all,
        impact,
    }
}

fn affected_meta_json(impact: &ImpactReport, selected_count: usize, skipped_all: bool) -> Value {
    json!({
        "base_commit": impact.base_commit,
        "widened": impact.widened.as_str(),
        "fallback_reasons": impact.fallback_reasons,
        "changed_files": impact.changed_files.iter().map(|f| &f.path).collect::<Vec<_>>(),
        "affected_packages": impact.affected_packages,
        "selected_count": selected_count,
        "skipped_all": skipped_all,
    })
}

/// The binaries of the declared Rust targets.
#[derive(Default)]
struct CompiledTargets {
    binaries: BTreeMap<String, PathBuf>,
    rustc_version: Option<String>,
    /// Set when a proof may read only its own binary in the target directory.
    withheld: Option<xqua_bridge::WithheldTargetDir>,
    /// The remote cache that no build used, because it is not approved.
    remote_unapproved: Option<crate::remote::UnapprovedRemote>,
}

#[allow(clippy::too_many_arguments)]
fn compile_phase_1(
    home: &Home,
    host: &Host<'_>,
    context: Option<&run::Context>,
    ws_root: &Path,
    targets: &[CompileTarget],
    sandbox: SandboxMode,
    unit_sandbox: Option<SandboxMode>,
    read_patch: Option<ReadPatchMode>,
    json: bool,
    purpose: Purpose,
    network: bool,
) -> Result<CompiledTargets> {
    if targets.is_empty() {
        return Ok(CompiledTargets::default());
    }
    let manifest_path = ws_root.join("Cargo.toml");
    if !fs_is_file(host, &manifest_path) {
        return Err(Error::operational(
            "prove.missing_manifest",
            format!(
                "Cargo.toml not found at {} for declared Rust prove targets",
                manifest_path.display()
            ),
        ));
    }

    let owned_ctx;
    let exec_ctx = match context {
        Some(ctx) => ctx,
        None => {
            owned_ctx = build::resolve_context_for_manifest(
                home,
                host,
                None,
                ws_root,
                Some(&manifest_path),
            )?
            .0;
            &owned_ctx
        }
    };

    let mut compiled = CompiledTargets::default();
    let mut built_cache: BTreeMap<(String, &'static str, String), PathBuf> = BTreeMap::new();

    for t in targets {
        let dedup_key = (t.package.clone(), t.target_kind.as_str(), t.target.clone());
        if let Some(cached_bin) = built_cache.get(&dedup_key) {
            compiled.binaries.insert(t.key.clone(), cached_bin.clone());
            continue;
        }
        let argv = compile_argv_for_target(&manifest_path, t);
        let mut engine_args = parse_engine_argv(&argv)?.ok_or_else(|| {
            Error::operational(
                "prove.invalid_compile_args",
                format!("failed to parse engine compile args for {}", t.target),
            )
        })?;
        if let Some(mode) = unit_sandbox {
            engine_args.set_sandbox_override(mode);
        }
        engine_args.set_incremental_off(xqua_engine::OffWhy::Prove);
        engine_args.set_dev_codegen_prove();
        engine_args.set_link_splice_prove();
        // Ensure we compile in the requested mode (`Mode::Build` for bins, `Mode::Test --no-run`
        // for tests/lib) and release all engine locks before returning.
        debug_assert!(matches!(engine_args.mode(), Mode::Build | Mode::Test));
        let done = build::execute_engine_with_opts(
            home,
            host,
            exec_ctx,
            &engine_args,
            purpose,
            None,
            json,
            sandbox,
            network,
            ws_root,
            read_patch,
            crate::remote::RemoteFlags::default(),
            false,
        )?;
        if done.run.exit != 0 {
            let detail = done
                .run
                .fallback_stderr
                .as_deref()
                .unwrap_or("compiler exited nonzero");
            return Err(Error::operational(
                "prove.build_failed",
                format!(
                    "compilation failed for prove target `{}` (package `{}`, exit {}): {}",
                    t.target, t.package, done.run.exit, detail
                ),
            ));
        }
        if compiled.rustc_version.is_none() {
            compiled.rustc_version = extract_rust_version(&done.run);
        }
        let bin = resolve_compiled_binary(host, &done.run, t)?;
        compiled.withheld = done.withheld_target_dir;
        compiled.remote_unapproved = done.remote_unapproved;
        built_cache.insert(dedup_key, bin.clone());
        compiled.binaries.insert(t.key.clone(), bin);
    }

    Ok(compiled)
}

fn compile_argv_for_target(manifest_path: &Path, t: &CompileTarget) -> Vec<String> {
    let mp = manifest_path.to_string_lossy().into_owned();
    match t.target_kind {
        ProveTargetKind::Bin => vec![
            "xqua".to_string(),
            "build".to_string(),
            "--manifest-path".to_string(),
            mp,
            "-p".to_string(),
            t.package.clone(),
            "--bin".to_string(),
            t.target.clone(),
        ],
        ProveTargetKind::Test => vec![
            "xqua".to_string(),
            "test".to_string(),
            "--no-run".to_string(),
            "--manifest-path".to_string(),
            mp,
            "-p".to_string(),
            t.package.clone(),
            "--test".to_string(),
            t.target.clone(),
        ],
        ProveTargetKind::Lib => vec![
            "xqua".to_string(),
            "test".to_string(),
            "--no-run".to_string(),
            "--manifest-path".to_string(),
            mp,
            "-p".to_string(),
            t.package.clone(),
            "--lib".to_string(),
        ],
    }
}

fn extract_rust_version(run: &EngineRun) -> Option<String> {
    let vv = run.receipt.get("rustc_vv").and_then(Value::as_str)?;
    let ver = vv
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("rustc "))
        .and_then(|rest| rest.split_whitespace().next())?;
    Some(format!("rust:{ver}"))
}

fn is_companion_or_lib_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    name.ends_with(".d")
        || name.ends_with(".rlib")
        || name.ends_with(".rmeta")
        || name.ends_with(".pdb")
        || name.ends_with(".dwp")
        || name.ends_with(".so")
        || name.ends_with(".dylib")
        || name.ends_with(".a")
        || name.ends_with(".exp")
        || name.ends_with(".lib")
        || name.ends_with(".json")
        || name.ends_with(".diag")
        || name.ends_with(".directives")
        || name.ends_with(".dSYM")
}

fn resolve_compiled_binary(
    host: &Host<'_>,
    run: &EngineRun,
    target: &CompileTarget,
) -> Result<PathBuf> {
    match target.target_kind {
        ProveTargetKind::Bin => {
            if let Some(artifacts) = &run.uplifted_artifacts
                && let Some(found) = artifacts.iter().find(|a| {
                    a.kind == "bin" && a.package == target.package && a.name == target.target
                })
                && fs_is_file(host, &found.path)
            {
                return Ok(found.path.clone());
            }
            if let Some(found) = run
                .uplifted_bins
                .iter()
                .find(|b| b.package == target.package && b.name == target.target)
                && fs_is_file(host, &found.path)
            {
                return Ok(found.path.clone());
            }
            let profile = run
                .receipt
                .get("profile")
                .and_then(Value::as_str)
                .unwrap_or("debug");
            let fallback = run.target_dir.join(profile).join(format!(
                "{}{}",
                target.target,
                std::env::consts::EXE_SUFFIX
            ));
            if fs_is_file(host, &fallback) {
                return Ok(fallback);
            }
            Err(Error::operational(
                "prove.missing_binary",
                format!(
                    "compiled binary `{}` for package `{}` not found after build",
                    target.target, target.package
                ),
            ))
        }
        ProveTargetKind::Test | ProveTargetKind::Lib => {
            let profile = run
                .receipt
                .get("profile")
                .and_then(Value::as_str)
                .unwrap_or("debug");
            let target_label = match target.target_kind {
                ProveTargetKind::Test => format!("test:{}", target.target),
                ProveTargetKind::Lib => "lib-test".to_string(),
                ProveTargetKind::Bin => unreachable!(),
            };
            if let Some(from_gen) = find_test_bin_in_generations(
                host,
                &run.target_dir,
                profile,
                &target.package,
                &target_label,
            ) {
                return Ok(from_gen);
            }
            if let Some(from_deps) = find_test_bin_in_deps(host, &run.target_dir, profile, target) {
                return Ok(from_deps);
            }
            Err(Error::operational(
                "prove.missing_binary",
                format!(
                    "compiled test binary `{}` for package `{}` not found under {}",
                    target.target,
                    target.package,
                    run.target_dir.display()
                ),
            ))
        }
    }
}

fn find_test_bin_in_generations(
    host: &Host<'_>,
    engine_dir: &Path,
    profile: &str,
    package: &str,
    target_label: &str,
) -> Option<PathBuf> {
    let bytes = host.fs.read(&engine_dir.join("generations.json")).ok()?;
    let doc: Value = serde_json::from_slice(&bytes).ok()?;
    let slots = doc.get("slots")?.as_object()?;
    for (slot_key, gens) in slots {
        let parts: Vec<&str> = slot_key.split('|').collect();
        if parts.len() != 6
            || parts[0] != profile
            || parts[1] != "target"
            || parts[2] != package
            || parts[4] != target_label
            || parts[5] != "test"
        {
            continue;
        }
        let arr = gens.as_array()?;
        let latest = arr
            .iter()
            .max_by_key(|g| g.get("last_used_ms").and_then(Value::as_u64).unwrap_or(0))?;
        let paths = latest.get("paths")?.as_array()?;
        for rel_val in paths {
            let Some(rel) = rel_val.as_str() else {
                continue;
            };
            if !rel.contains("/deps/") {
                continue;
            }
            let full = engine_dir.join(rel);
            if is_companion_or_lib_file(&full) || !fs_is_file(host, &full) {
                continue;
            }
            return Some(full);
        }
    }
    None
}

fn find_test_bin_in_deps(
    host: &Host<'_>,
    engine_dir: &Path,
    profile: &str,
    target: &CompileTarget,
) -> Option<PathBuf> {
    let deps_dir = engine_dir.join(profile).join("deps");
    let entries = host.fs.read_dir(&deps_dir).ok()?;
    let stems: Vec<String> = match target.target_kind {
        ProveTargetKind::Test => vec![format!("{}-", target.target.replace('-', "_"))],
        ProveTargetKind::Lib => vec![
            format!("{}-", target.target.replace('-', "_")),
            format!("{}-", target.package.replace('-', "_")),
        ],
        ProveTargetKind::Bin => Vec::new(),
    };
    let mut best: Option<(u64, PathBuf)> = None;
    for entry in entries {
        if entry.is_dir {
            continue;
        }
        let path = deps_dir.join(&entry.name);
        if is_companion_or_lib_file(&path) || !fs_is_file(host, &path) {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !stems.iter().any(|stem| name.starts_with(stem)) {
            continue;
        }
        let modified = host
            .fs
            .metadata(&path)
            .ok()
            .and_then(|m| m.modified_ms)
            .unwrap_or(0);
        if best.as_ref().is_none_or(|(t, _)| modified >= *t) {
            best = Some((modified, path));
        }
    }
    best.map(|(_, p)| p)
}

fn resolve_rust_toolchain_tag(lock: Option<&XquaLock>) -> Option<String> {
    lock.and_then(|l| l.pin_for(xqua_eco_rust::HOST_TRIPLE))
        .map(|p| format!("rust:{}", p.release))
}

#[cfg(feature = "sim")]
fn invoke_builtin_sim(ws_root: &Path, query: &BuiltinSimQuery) -> Result<BuiltinSimOutcome> {
    let req = xqua_sim::BuiltinSimRequest {
        suite: query.suite.clone(),
        seed: query.seed.clone(),
        seeds: query.seeds,
        ticks: query.ticks,
        nodes: query.nodes,
        check_determinism: query.check_determinism,
    };
    let outcome = xqua_sim::execute_builtin_in_dir(ws_root, req).map_err(|msg| {
        if msg.starts_with("invalid sim ") {
            Error::usage("prove.invalid_arg", msg)
        } else {
            Error::operational("conformance.invalid_sim", msg)
        }
    })?;
    let mut rng_trace_digests = BTreeMap::new();
    let mut suites_passed = Vec::new();
    let mut suites_failed = Vec::new();
    for s in &outcome.suites {
        if s.passed {
            suites_passed.push(s.suite.clone());
        } else {
            suites_failed.push(s.suite.clone());
        }
        for (seed_hex, digest) in &s.rng_trace_digests {
            rng_trace_digests.insert(format!("{}:{seed_hex}", s.suite), digest.clone());
        }
    }
    let repro_banner = if outcome.exit != 0 {
        let suite_part = query
            .suite
            .as_deref()
            .map(|s| format!(" --suite {s}"))
            .unwrap_or_default();
        Some(format!(
            "xqua sim --seed {}{suite_part}",
            outcome.root_seed_hex
        ))
    } else {
        None
    };
    Ok(BuiltinSimOutcome {
        exit: outcome.exit,
        check_determinism: outcome.check_determinism,
        backend: outcome.backend,
        seeds: outcome.seeds,
        ticks: outcome.ticks,
        nodes: outcome.nodes,
        root_seed_hex: outcome.root_seed_hex,
        suites_passed,
        suites_failed,
        rng_trace_digests,
        repro_banner,
    })
}

pub(crate) fn prove_proof_to_verification(proof: &ProveProofSummary) -> VerificationSummary {
    VerificationSummary {
        executed: proof.executed.clone(),
        replayed_verified: proof.replayed_verified.clone(),
        assumptions: proof.assumptions.clone(),
        unverified: proof.unverified.clone(),
        witnesses: proof.witnesses.clone(),
        proven: proof.proven.clone(),
        assumed: proof.assumed.clone(),
        witness_digest: proof.witness_digest.clone(),
        toolchain: proof.toolchain.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_prove_action_evidence(
    home: &Home,
    host: &Host<'_>,
    actor: &Actor,
    subject: &Subject,
    argv: &[String],
    cwd: &Path,
    request: &ProveRequest,
    report: &ProveReport,
    affected_meta: Option<&Value>,
    started_at: u64,
    ended_at: u64,
) -> Result<String> {
    let lanes: Vec<String> = report
        .summary
        .lanes_executed
        .iter()
        .map(|l| l.as_str().to_string())
        .collect();
    let mut body = json!({
        "schema": report.schema,
        "ws_key": report.ws_key,
        "summary": report.summary,
        "prove_roots": report.roots,
        "skipped_all": report.skipped_all,
        "failure_code": report.failure_code,
        "failure_message": report.failure_message,
    });
    if let Some(meta) = affected_meta
        && let Some(map) = body.as_object_mut()
    {
        map.insert("affected".to_string(), meta.clone());
    }
    let evidence_body = EvidenceBody {
        v: 1,
        kind: "action".to_string(),
        actor: actor.clone(),
        subject: subject.clone(),
        command: CommandSpec {
            tool: "xqua".to_string(),
            argv: argv.to_vec(),
            cwd: cwd.to_string_lossy().into_owned(),
        },
        inputs: json!({
            "ws_key": report.ws_key,
            "lanes": lanes,
            "no_cache": request.no_cache,
            "affected": request.affected,
            "require": request.require,
        }),
        outputs: json!({
            "passed": report.summary.passed,
            "skipped_all": report.skipped_all,
            "fuzz_crashes": report.summary.fuzz_crashes,
            "sim_failures": report.summary.sim_failures,
            "formal_theorems_verified": report.summary.formal_theorems_verified,
            "formal_replayed": report.summary.formal_replayed,
            "model_targets": report.summary.model_targets,
            "model_counterexamples": report.summary.model_counterexamples,
            "unverified_count": report.summary.unverified_count,
        }),
        exit: report.exit_code,
        started_at,
        ended_at,
        body,
        proof: Some(prove_proof_to_verification(&report.proof)),
    };
    Ok(EvidenceLog::new(home, host).append(evidence_body)?.id)
}

fn format_prove_human(report: &ProveReport, evidence_id: &str) -> String {
    if report.skipped_all {
        return format!("affected: 0 prove targets (skipped_all=true evidence={evidence_id})");
    }
    let lanes: Vec<&str> = report
        .summary
        .lanes_executed
        .iter()
        .map(|l| l.as_str())
        .collect();
    if report.exit_code == 0 {
        format!(
            "prove: PASS lanes=[{}] fuzz={} sim={} theorems={} replayed={} model={} unverified={} evidence={}",
            lanes.join(","),
            report.summary.fuzz_targets,
            report.summary.sim_targets,
            report.summary.formal_theorems_verified,
            report.summary.formal_replayed,
            report.summary.model_targets,
            report.summary.unverified_count,
            evidence_id
        )
    } else {
        format!(
            "prove: FAIL ({}) {} [lanes={}, evidence={}]",
            report.failure_code.as_deref().unwrap_or("prove.failed"),
            report
                .failure_message
                .as_deref()
                .unwrap_or("verification failed"),
            lanes.join(","),
            evidence_id
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_resolved(
    home: &Home,
    host: &Host<'_>,
    resolved: &ResolvedProveContext,
    context: Option<&run::Context>,
    request: &ProveRequest,
    argv: &[String],
    gate_sandbox: Option<SandboxMode>,
    network: bool,
    allow_auto_start: bool,
) -> Result<(ProveOutput, Option<ProveGateDone>)> {
    if request.base.is_some() && !request.affected {
        return Err(Error::usage(
            "intel.base_requires_affected",
            "--base requires --affected",
        ));
    }

    let actor = prove_actor(context);
    let subject = prove_subject(context);
    let events = EventLog::new(home, host);
    let key_root = resolved
        .reg_ws
        .as_ref()
        .map(|w| w.root.as_path())
        .unwrap_or(&resolved.ws_root);
    let ws_key = corpus::workspace_key(host.fs, key_root)?;
    let started_at = host.clock.wall_ms();

    let run_result = (|| -> Result<(ProveOutput, Option<ProveGateDone>)> {
        match &request.command {
            ProveCommand::Promote {
                crash_id,
                target,
                out,
                force,
            } => {
                let _ = events.append(
                    "prove.requested",
                    actor.clone(),
                    subject.clone(),
                    json!({ "op": "promote", "ws_key": ws_key, "crash_id": crash_id }),
                );
                let report = promote::promote_crash(
                    home,
                    host,
                    &resolved.ws_root,
                    &ws_key,
                    &resolved.prove_spec,
                    &resolved.scope,
                    crash_id,
                    target.as_deref(),
                    out.as_deref(),
                    *force,
                )?;
                let _ = events.append(
                    "prove.completed",
                    actor.clone(),
                    subject.clone(),
                    json!({ "op": "promote", "target": report.target, "path": report.test_path }),
                );
                let data = serde_json::to_value(&report)
                    .map_err(|e| Error::operational("prove.encode", e.to_string()))?;
                let human = format!(
                    "promoted crash {} (target `{}`) -> {}",
                    report.crash_id, report.target, report.test_path
                );
                return Ok((
                    ProveOutput {
                        data,
                        human,
                        exit: 0,
                    },
                    None,
                ));
            }
            ProveCommand::Corpus { action, target } => {
                let declared: Vec<String> = resolved
                    .prove_spec
                    .fuzz
                    .iter()
                    .map(|f| f.name.clone())
                    .collect();
                let report = corpus::run_corpus_command(
                    home,
                    host,
                    &ws_key,
                    *action,
                    target.as_deref(),
                    &declared,
                )?;
                let data = serde_json::to_value(&report)
                    .map_err(|e| Error::operational("prove.encode", e.to_string()))?;
                let human = format!(
                    "corpus {}: targets={} cleaned_targets={}",
                    report.action,
                    report.targets.len(),
                    report.cleaned_targets.len()
                );
                return Ok((
                    ProveOutput {
                        data,
                        human,
                        exit: 0,
                    },
                    None,
                ));
            }
            _ => {}
        }

        // Validate explicit `--target` against unfiltered `prove_spec` before `--affected` filtering.
        validate_requested_target(&request.command, &resolved.prove_spec)?;

        let mut effective_spec = resolved.prove_spec.clone();
        let mut affected_meta: Option<Value> = None;
        let mut affected_assumption: Option<String> = None;
        let mut force_skip_all = false;
        if request.affected {
            let impact = compute_prove_impact(
                home,
                host,
                &resolved.ws_root,
                context,
                request.base.as_deref(),
                allow_auto_start,
            )?;
            let outcome =
                filter_prove_spec_by_impact(&resolved.prove_spec, &request.command, impact);
            effective_spec = outcome.spec;
            force_skip_all = outcome.force_skip_all;
            let _ = outcome.builtin_sim_triggered;
            affected_meta = Some(affected_meta_json(
                &outcome.impact,
                outcome.selected_count,
                force_skip_all,
            ));
            affected_assumption = Some(format!(
                "affected:scope={};selected={}",
                outcome.impact.widened.as_str(),
                outcome.selected_count
            ));
        }

        let home_cfg = home.config(host)?;
        let sandbox = if let Some(gs) = gate_sandbox {
            gs
        } else {
            let repo = resolved.prove_spec.sandbox;
            let configured = if run::is_gate_command() {
                // The command of a gate keeps the rule its evidence was made with.
                repo.unwrap_or(home_cfg.prove.sandbox)
            } else {
                merge_sandbox(home_cfg.prove.sandbox, repo, REPO_MAY)
            };
            if let (None, Some(asked)) = (request.sandbox, repo)
                && asked != configured
            {
                eprintln!(
                    "note: xqua.toml asks for [prove] sandbox = \"{}\"; a repository can only \
                     tighten this setting. Using {}.",
                    asked.as_str(),
                    configured.as_str()
                );
            }
            request.sandbox.unwrap_or(configured)
        };
        // Stored compile results do not record their sandbox, so a `[prove]`
        // setting that differs from `[build] sandbox` counts as an explicit
        // mode and gets its own unit keys. Equal settings share the build's.
        let unit_sandbox = match gate_sandbox {
            Some(_) => None,
            None => request
                .sandbox
                .or((sandbox != home_cfg.build_sandbox).then_some(sandbox)),
        };
        let read_patch = request
            .read_patch
            .or(resolved.prove_spec.read_patch)
            .unwrap_or(home_cfg.prove.read_patch);
        let xqua_lock = XquaLock::load(host, &resolved.ws_root.join("xqua.lock"))?;
        let mut rust_toolchain = resolve_rust_toolchain_tag(xqua_lock.as_ref());

        let _ = events.append(
            "prove.requested",
            actor.clone(),
            subject.clone(),
            json!({
                "ws_key": ws_key,
                "in_gate": request.in_gate,
                "affected": request.affected,
            }),
        );

        let mut remote_unapproved = None;
        let report = if force_skip_all {
            let mut proof = ProveProofSummary {
                toolchain: rust_toolchain.clone(),
                ..ProveProofSummary::default()
            };
            if let Some(a) = &affected_assumption {
                proof.assumptions.push(a.clone());
                proof.assumed.push(a.clone());
            }
            let duration_ms = host.clock.wall_ms().saturating_sub(started_at);
            ProveReport {
                schema: "xqua.prove_report.v1".to_string(),
                ws_key: ws_key.clone(),
                summary: ProveSummary {
                    passed: true,
                    duration_ms,
                    ..ProveSummary::default()
                },
                fuzz: Vec::new(),
                sim: Vec::new(),
                formal: None,
                model: Vec::new(),
                roots: ProveRoots::default(),
                proof,
                skipped_all: true,
                exit_code: 0,
                failure_code: None,
                failure_message: None,
            }
        } else {
            let compile_targets = collect_compile_targets(&request.command, &effective_spec);
            let purpose = if request.in_gate {
                Purpose::Gate
            } else {
                Purpose::Dev
            };
            let compiled = compile_phase_1(
                home,
                host,
                context,
                &resolved.ws_root,
                &compile_targets,
                sandbox,
                unit_sandbox,
                request.read_patch,
                request.json,
                purpose,
                network,
            )?;
            if compiled.rustc_version.is_some() {
                rust_toolchain = compiled.rustc_version;
            }
            remote_unapproved = compiled.remote_unapproved;

            let env = ProveEnv {
                ws_root: resolved.ws_root.clone(),
                ws_key: ws_key.clone(),
                prove_spec: effective_spec,
                prove_config: home_cfg.prove.clone(),
                scope: resolved.scope.clone(),
                budget: xqua_build::Budget::from_config(&home_cfg),
                supervisor: std::env::current_exe().ok(),
                sandbox,
                read_patch,
                host_triple: xqua_eco_rust::HOST_TRIPLE.to_string(),
                xqua_lock,
                rust_toolchain,
                affected_assumption,
                extra_env: BTreeMap::new(),
                withheld_target_dir: compiled.withheld.as_ref().map(|target| target.dir.clone()),
            };

            #[cfg(feature = "sim")]
            let report = {
                let ws_root_ref = resolved.ws_root.clone();
                let mut cb = |q: &BuiltinSimQuery| invoke_builtin_sim(&ws_root_ref, q);
                run_prove(home, host, &env, request, &compiled.binaries, Some(&mut cb))
            };
            #[cfg(not(feature = "sim"))]
            let report = {
                let cb: Option<fn(&BuiltinSimQuery) -> Result<BuiltinSimOutcome>> = None;
                run_prove(home, host, &env, request, &compiled.binaries, cb)
            };
            if let Some(target) = &compiled.withheld
                && report.as_ref().map_or(true, |report| report.exit_code != 0)
                && build::sandbox_enforced(sandbox, false)
            {
                eprintln!("note: {target}");
            }
            report?
        };

        let ended_at = host.clock.wall_ms();
        // Seal EvidenceBody BEFORE returning non-zero exit_code so crashes and
        // verification failures remain auditable in the run journal.
        let evidence_id = seal_prove_action_evidence(
            home,
            host,
            &actor,
            &subject,
            argv,
            &resolved.ws_root,
            request,
            &report,
            affected_meta.as_ref(),
            started_at,
            ended_at,
        )?;

        if report.exit_code != 0 {
            let _ = events.append(
                "prove.failed",
                actor.clone(),
                subject.clone(),
                json!({
                    "code": report.failure_code,
                    "message": report.failure_message,
                    "evidence": evidence_id,
                }),
            );
        } else {
            let _ = events.append(
                "prove.completed",
                actor.clone(),
                subject.clone(),
                json!({
                    "ws_key": ws_key,
                    "evidence": evidence_id,
                    "skipped_all": report.skipped_all,
                }),
            );
        }

        let mut data = serde_json::to_value(&report)
            .map_err(|e| Error::operational("prove.encode", e.to_string()))?;
        if let Some(map) = data.as_object_mut() {
            map.insert("evidence".to_string(), json!(evidence_id));
            if let Some(meta) = affected_meta {
                map.insert("affected".to_string(), meta);
            }
        }
        crate::remote::insert_unapproved(&mut data, remote_unapproved.as_ref());
        let human = format_prove_human(&report, &evidence_id);
        let gate_done = ProveGateDone {
            exit: report.exit_code,
            action_evidence_id: evidence_id,
            proof: report.proof,
            roots: report.roots,
            remote_unapproved,
        };
        Ok((
            ProveOutput {
                data,
                human,
                exit: report.exit_code,
            },
            Some(gate_done),
        ))
    })();

    if let Err(ref error) = run_result {
        let _ = events.append(
            "prove.failed",
            actor,
            subject,
            json!({
                "code": error.code,
                "message": error.message,
            }),
        );
    }

    run_result
}
