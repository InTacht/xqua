//! `xqua fix`: transactional application of compiler/clippy `MachineApplicable`
//! suggestions with `[scope].protected` enforcement and atomic rollback.

use std::{
    io::IsTerminal,
    path::{Path, PathBuf},
};

use clap::Args;
use serde_json::{Value, json};
use xqua_bridge::Purpose;
use xqua_build::DiagnosticsReport;
use xqua_cas::Cas;
use xqua_eco_js::{DetectedWorkspace, EcosystemFilter, discover_workspace};
use xqua_engine::{
    EngineArgs, FixOptions, FixPassOutcome, FixReport, FixScope, GoMode, GoRunOptions, JsMode,
    JsRunOptions, ProgressMode, PyMode, PyRunOptions, WorkspaceFixTransaction,
};
use xqua_home::Home;
use xqua_os::{Error, Host, Result, SandboxMode};
use xqua_record::EventLog;

use crate::{
    build::{
        SelectedAffectedTargets, affected_metadata_json, build_context_for_manifest,
        canon_simplified, engine_check_target_to_intel, js_lint_tool, manifest_selects_go,
        manifest_selects_js, manifest_selects_py, manifest_selects_rust,
        relevant_engine_check_targets, resolve_context_for_manifest, resolve_workspace_for_policy,
        root_and_checkout, run_engine_exec, session_base_commit, to_engine_affected_check_filter,
        workspace_has_go, workspace_has_python,
    },
    run::{Context, actor_for, subject_for},
};

/// `xqua fix` arguments.
#[derive(Args, Debug)]
pub struct FixArgs {
    /// Session to run in; defaults to the session whose worktree contains the
    /// working directory.
    #[arg(long = "in")]
    pub input: Option<String>,
    /// Path to Cargo.toml.
    #[arg(long = "manifest-path", value_name = "PATH")]
    pub manifest_path: Option<PathBuf>,
    /// Apply only `MachineApplicable` suggestions (the sole supported mode).
    #[arg(long = "machine-applicable")]
    pub machine_applicable: bool,
    /// Run `clippy-driver` instead of `rustc` check passes.
    #[arg(long)]
    pub lint: bool,
    /// Backward-compatible alias for `--lint`.
    #[arg(long)]
    pub clippy: bool,
    /// Scope fix passes to targets affected by workspace changes.
    #[arg(long)]
    pub affected: bool,
    /// Base git ref for `--affected` (requires `--affected`).
    #[arg(long, value_name = "REF")]
    pub base: Option<String>,
    /// Compute and report planned fixes without modifying workspace files.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Package(s) to check and fix.
    #[arg(short = 'p', long = "package", value_name = "SPEC")]
    pub packages: Vec<String>,
    /// Exclude workspace member(s) when `--workspace` is set.
    #[arg(long = "exclude", value_name = "SPEC")]
    pub excludes: Vec<String>,
    /// Check and fix all workspace members.
    #[arg(long)]
    pub workspace: bool,
    /// Check and fix all targets (lib, bins, tests).
    #[arg(long = "all-targets")]
    pub all_targets: bool,
    /// Check and fix only the library target.
    #[arg(long)]
    pub lib: bool,
    /// Check and fix only binary targets.
    #[arg(long)]
    pub bins: bool,
    /// Check and fix only test targets.
    #[arg(long)]
    pub tests: bool,
    /// Ecosystem(s) to fix: auto, rust, js, python, go, or all.
    #[arg(long, value_name = "ECO")]
    pub eco: Option<String>,
    /// OS sandbox mode for fix passes: auto, require, or off.
    #[arg(long, value_name = "MODE")]
    pub sandbox: Option<String>,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
}

/// Ecosystem a fix phase runs over; declaration order is phase order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FixEco {
    Rust,
    Js,
    Python,
    Go,
}

impl FixEco {
    fn as_str(self) -> &'static str {
        match self {
            FixEco::Rust => "rust",
            FixEco::Js => "js",
            FixEco::Python => "python",
            FixEco::Go => "go",
        }
    }
}

/// Run `xqua fix` using the process working directory.
pub fn run(home: &Home, host: &Host<'_>, args: &FixArgs) -> Result<(Value, i32)> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("run.cwd", e))?;
    run_in(home, host, args, &cwd)
}

/// Run `xqua fix` with an explicit caller working directory.
pub fn run_in(home: &Home, host: &Host<'_>, args: &FixArgs, cwd: &Path) -> Result<(Value, i32)> {
    run_in_with_daemon(home, host, args, cwd, true)
}

/// Run `xqua fix`, optionally refusing to auto-start `xquad` for `--affected`.
pub(crate) fn run_in_with_daemon(
    home: &Home,
    host: &Host<'_>,
    args: &FixArgs,
    cwd: &Path,
    allow_auto_start: bool,
) -> Result<(Value, i32)> {
    if args.base.is_some() && !args.affected {
        return Err(Error::usage(
            "intel.base_requires_affected",
            "--base requires --affected",
        ));
    }
    if let Some(base) = &args.base
        && (base.is_empty() || base.starts_with('-'))
    {
        return Err(Error::usage(
            "intel.bad_base_ref",
            "--base requires a non-empty git ref",
        ));
    }
    for pkg in &args.packages {
        if pkg.is_empty() || pkg.starts_with('-') {
            return Err(Error::usage(
                "fix.bad_arg",
                "package name must not be empty or start with '-'",
            ));
        }
    }
    let eco_filter = match args.eco.as_deref() {
        None => EcosystemFilter::Auto,
        Some(raw) => EcosystemFilter::parse(raw).ok_or_else(|| {
            Error::usage(
                "eco.unsupported_flag",
                format!("unsupported --eco `{raw}` (expected auto, rust, js, python, go, or all)"),
            )
        })?,
    };
    let sandbox_override = args
        .sandbox
        .as_deref()
        .map(|raw| {
            SandboxMode::parse(raw).ok_or_else(|| {
                Error::usage(
                    "fmt.bad_sandbox",
                    format!("unsupported --sandbox `{raw}` (expected auto, require, or off)"),
                )
            })
        })
        .transpose()?;
    let rust_selectors = !args.packages.is_empty()
        || !args.excludes.is_empty()
        || args.workspace
        || args.all_targets
        || args.lib
        || args.bins
        || args.tests;
    if rust_selectors
        && matches!(
            eco_filter,
            EcosystemFilter::Js | EcosystemFilter::Python | EcosystemFilter::Go
        )
    {
        return Err(Error::usage(
            "eco.unsupported_flag",
            "-p, --exclude, --workspace, --all-targets, --lib, --bins, and --tests select Rust \
             targets and are not supported with --eco js, python, or go",
        ));
    }
    let use_lint = args.lint || args.clippy;

    let (context, canon_mp) = resolve_context_for_manifest(
        home,
        host,
        args.input.as_deref(),
        cwd,
        args.manifest_path.as_deref(),
    )?;
    let manifest_dir = canon_mp.as_deref().and_then(|p| p.parent());
    let policy_dir = manifest_dir.unwrap_or(cwd);
    let ceiling = if context.session.is_some() {
        Some(canon_simplified(host, &context.worktree))
    } else {
        None
    };
    let (mut ecos, detected) = fix_ecosystems(
        host,
        policy_dir,
        ceiling.as_deref(),
        canon_mp.as_deref(),
        eco_filter,
    )?;
    if args.affected {
        if eco_filter == EcosystemFilter::Auto && ecos.contains(&FixEco::Rust) {
            ecos = vec![FixEco::Rust];
        } else if ecos != [FixEco::Rust] {
            return Err(Error::usage(
                "eco.unsupported_flag",
                "--affected only scopes Rust fix passes; drop --eco or pass --eco rust",
            ));
        }
    }
    let rust_only = ecos == [FixEco::Rust];
    let root = match (
        root_and_checkout(home, host, &context, policy_dir),
        &detected,
    ) {
        (Ok((root, _)), _) => root,
        (Err(err), Some(found)) if !rust_only && err.code == "manifest.parse" => {
            canon_simplified(host, &found.root)
        }
        (Err(err), _) => return Err(err),
    };
    let rust_ws_root = if ecos.contains(&FixEco::Rust) {
        let rust_start = match &detected {
            Some(found) if !rust_only => found
                .cargo_manifest
                .as_deref()
                .and_then(Path::parent)
                .unwrap_or(policy_dir),
            _ => policy_dir,
        };
        let (discovered, _) = xqua_eco_rust::manifest::discover_root_bounded(
            host,
            Some(rust_start),
            ceiling.as_deref(),
        )?;
        Some(canon_simplified(host, &discovered))
    } else {
        None
    };
    let scope_start = if rust_only {
        rust_ws_root.clone()
    } else {
        detected
            .as_ref()
            .map(|found| canon_simplified(host, &found.root))
    }
    .unwrap_or_else(|| canon_simplified(host, policy_dir));
    let (scope_root, protected_globs) = fix_scope(host, &context, &root, scope_start)?;
    let protected_checker = |rel_posix: &str| -> bool {
        protected_globs
            .iter()
            .any(|pat| xqua_workspace::glob_match(pat, rel_posix))
    };

    let mut impact_opt = None;
    let mut rust_phase = None;
    if let Some(ws_root) = rust_ws_root {
        let affected_filter = if args.affected {
            let session_base = if args.base.is_none() {
                session_base_commit(&context)
            } else {
                None
            };
            let mut impact = crate::intel::compute_impact_auto(
                home,
                host,
                policy_dir,
                &xqua_intel::ImpactRequest {
                    base_ref: args.base.clone(),
                    session_base_commit: session_base,
                    files: None,
                },
                allow_auto_start,
            )?;
            let widen_reason = crate::affected_guard::lockfile_delta_widen_reason(
                host,
                home,
                Path::new(&impact.workspace_root),
                use_lint,
                &[],
                &impact.fallback_reasons,
            );
            let filter = if let Some(reason) = widen_reason {
                if !impact.fallback_reasons.iter().any(|r| r == reason) {
                    impact.fallback_reasons.push(reason.to_string());
                }
                impact.widened = xqua_intel::WideningScope::Workspace;
                None
            } else {
                Some(to_engine_affected_check_filter(
                    &impact.affected_check_targets,
                ))
            };
            impact_opt = Some(impact);
            filter
        } else {
            None
        };
        let mut engine_args = EngineArgs::for_fix(
            use_lint,
            args.packages.clone(),
            args.excludes.clone(),
            args.workspace,
            args.all_targets,
            args.lib,
            args.bins,
            args.tests,
            affected_filter,
            args.json,
            ProgressMode::Auto,
        )?;
        if let Some(mode) = sandbox_override {
            engine_args.set_sandbox_override(mode);
        }
        if xqua_daemon::is_ci() {
            engine_args.set_incremental_off(xqua_engine::OffWhy::Ci);
        }
        let rust_manifest = if rust_only {
            canon_mp.clone()
        } else {
            detected
                .as_ref()
                .and_then(|found| found.cargo_manifest.as_deref())
                .map(|mp| canon_simplified(host, mp))
        };
        if let Some(mp) = rust_manifest {
            engine_args.set_manifest_path(mp);
        }

        if let Some(impact) = &impact_opt
            && engine_args.affected_filter.is_some()
            && relevant_engine_check_targets(engine_args.argv(), &impact.affected_check_targets)
                .is_empty()
        {
            let (ctx, _) = build_context_for_manifest(
                home,
                host,
                &context,
                Purpose::Dev,
                cwd,
                engine_args.manifest_path(),
            )?;
            let cas = Cas::new(home, host);
            let config = home.config(host)?;
            let plan =
                xqua_engine::plan_with_cwd(host, home, &cas, &ctx, &engine_args, &config, cwd)?;
            let progress = xqua_engine::resolve_progress_level(
                engine_args.progress(),
                engine_args.quiet(),
                args.json,
                std::io::stderr().is_terminal(),
            );
            let prepared = xqua_engine::prepare(host, home, &cas, plan, progress)?;
            drop(prepared);

            let mut data = encode_report(&empty_report(args.dry_run, use_lint))?;
            if let Some(map) = data.as_object_mut() {
                map.insert(
                    "affected".to_string(),
                    affected_metadata_json(
                        impact,
                        "target",
                        SelectedAffectedTargets::Check(&[]),
                        true,
                    ),
                );
                map.insert("ecosystem".to_string(), json!(FixEco::Rust.as_str()));
            }
            return Ok((data, 0));
        }
        rust_phase = Some((ws_root, engine_args));
    }

    let actor = actor_for(&context);
    let subject = subject_for(&context);
    EventLog::new(home, host)
        .append(
            "fix.requested",
            actor.clone(),
            subject.clone(),
            json!({
                "lint": use_lint,
                "clippy": use_lint,
                "dry_run": args.dry_run,
                "affected": args.affected,
                "packages": args.packages,
                "excludes": args.excludes,
                "workspace": args.workspace,
                "ecosystems": ecos.iter().map(|eco| eco.as_str()).collect::<Vec<_>>(),
            }),
        )
        .map_err(|error| {
            Error::operational(
                "event.append_failed",
                format!("fix aborted, requested event failed: {}", error.message),
            )
        })?;

    let sandbox_mode = match sandbox_override {
        Some(mode) => mode,
        None => home.config(host)?.build_sandbox,
    };
    let opts = FixOptions {
        machine_applicable: true,
        clippy: use_lint,
        dry_run: args.dry_run,
        json_output: args.json,
        sandbox_mode,
    };
    let policy = if rust_only {
        None
    } else {
        resolve_workspace_for_policy(home, host, Some(&context), policy_dir)?
    };
    let mut tx = WorkspaceFixTransaction::new();
    let mut phases: Vec<(FixEco, FixReport)> = Vec::new();
    let mut selected_check_targets = Vec::new();
    let mut remote_unapproved = None;
    let mut run_res = Ok(());
    for &eco in &ecos {
        let phase = match (eco, &rust_phase, &detected) {
            (FixEco::Rust, Some((ws_root, engine_args)), _) => {
                xqua_engine::run_fix_with_transaction(
                    host,
                    ws_root,
                    &scope_root,
                    &opts,
                    &mut tx,
                    &protected_checker,
                    &mut || {
                        let pass_home = home.renew_lock_deadline(host.clock.mono_ns());
                        let built = run_engine_exec(
                            &pass_home,
                            host,
                            &context,
                            engine_args,
                            args.json,
                            sandbox_mode,
                            cwd,
                            crate::remote::RemoteFlags::default(),
                        )?;
                        selected_check_targets = built.done.selected_check_targets;
                        remote_unapproved = built.done.remote_unapproved;
                        Ok(built.done.run.into())
                    },
                )
            }
            (FixEco::Js | FixEco::Python | FixEco::Go, _, Some(found)) => {
                let manifest = canon_mp
                    .clone()
                    .filter(|mp| manifest_selects(eco, mp))
                    .or_else(|| eco_manifest(eco, found).map(Path::to_path_buf));
                let eco_root = canon_simplified(
                    host,
                    manifest
                        .as_deref()
                        .and_then(Path::parent)
                        .unwrap_or(&found.root),
                );
                run_eco_phase(
                    EcoPhase {
                        home,
                        host,
                        eco,
                        eco_root: &eco_root,
                        scope_root: &scope_root,
                        ceiling: ceiling.as_deref(),
                        manifest,
                        policy: policy.as_ref(),
                        opts: &opts,
                        protected: &protected_checker,
                    },
                    &mut tx,
                )
            }
            _ => Err(Error::invariant(
                "fix.phase_unresolved",
                format!("no workspace root resolved for {} fix phase", eco.as_str()),
            )),
        };
        match phase {
            Ok(report) => {
                let rolled_back = report.rolled_back;
                phases.push((eco, report));
                if rolled_back {
                    break;
                }
            }
            Err(error) => {
                run_res = Err(error);
                break;
            }
        }
    }
    if let Err(error) = &mut run_res
        && let Err(rollback) = tx.rollback_all(host)
    {
        *error = rollback;
    }

    let renewed = home.renew_lock_deadline(host.clock.mono_ns());
    let events = EventLog::new(&renewed, host);
    if let Err(error) = run_res {
        let _ = events.append("fix.failed", actor, subject, json!({"code": error.code}));
        return Err(error);
    }
    if phases.iter().any(|(_, report)| report.rolled_back) {
        for (_, report) in &mut phases {
            report.files_modified.clear();
        }
    }
    let report = match phases.as_slice() {
        [(_, single)] if ecos.len() == 1 => single.clone(),
        _ => merge_reports(&phases, args.dry_run, use_lint),
    };

    if report.rolled_back {
        events
            .append(
                "fix.rolled_back",
                actor,
                subject,
                json!({
                    "exit": report.exit,
                    "iterations": report.iterations,
                    "pre_errors": report.pre_errors,
                    "post_errors": report.post_errors,
                    "reason": report.rollback_reason,
                    "error_code": report.error_code,
                }),
            )
            .map_err(|error| {
                Error::operational(
                    "event.append_failed",
                    format!("fix rollback recorded, event failed: {}", error.message),
                )
            })?;
    } else {
        let append_res = events.append(
            "fix.completed",
            actor,
            subject,
            json!({
                "exit": report.exit,
                "dry_run": report.dry_run,
                "iterations": report.iterations,
                "fixes_applied": report.fixes_applied,
                "planned_fixes": report.planned_fixes,
                "files_modified": report.files_modified,
                "pre_errors": report.pre_errors,
                "post_errors": report.post_errors,
            }),
        );
        if !report.files_modified.is_empty() {
            append_res.map_err(crate::output::event_after_change)?;
        } else {
            append_res.map_err(|error| {
                Error::operational(
                    "event.append_failed",
                    format!("fix event failed: {}", error.message),
                )
            })?;
        }
    }

    let exit = report.exit;
    let mut data = encode_report(&report)?;
    if let Some(map) = data.as_object_mut() {
        if let [eco] = ecos.as_slice() {
            map.insert("ecosystem".to_string(), json!(eco.as_str()));
        } else {
            map.insert("ecosystem".to_string(), json!("polyglot"));
            for (eco, phase) in &phases {
                let mut sub = encode_report(phase)?;
                if let Some(sub_map) = sub.as_object_mut() {
                    sub_map.insert("ecosystem".to_string(), json!(eco.as_str()));
                }
                map.insert(eco.as_str().to_string(), sub);
            }
        }
        if let Some(impact) = &impact_opt {
            let intel_targets: Vec<xqua_intel::AffectedCheckTarget> = selected_check_targets
                .iter()
                .map(engine_check_target_to_intel)
                .collect();
            let skipped_all = intel_targets.is_empty();
            map.insert(
                "affected".to_string(),
                affected_metadata_json(
                    impact,
                    "target",
                    SelectedAffectedTargets::Check(&intel_targets),
                    skipped_all,
                ),
            );
        }
    }
    crate::remote::insert_unapproved(&mut data, remote_unapproved.as_ref());
    Ok((data, exit))
}

/// Select fix phases (in phase order) and the detected workspace they run in.
/// `None` means a Rust-only tree that ecosystem discovery does not recognize.
fn fix_ecosystems(
    host: &Host<'_>,
    start: &Path,
    ceiling: Option<&Path>,
    manifest: Option<&Path>,
    filter: EcosystemFilter,
) -> Result<(Vec<FixEco>, Option<DetectedWorkspace>)> {
    let detected = match discover_workspace(host, start, ceiling, manifest) {
        Ok(found) => found,
        Err(err)
            if err.code == "eco.not_workspace"
                && matches!(filter, EcosystemFilter::Auto | EcosystemFilter::Rust) =>
        {
            return Ok((vec![FixEco::Rust], None));
        }
        Err(err) => return Err(err),
    };
    let present: Vec<FixEco> = [
        (FixEco::Rust, detected.cargo_manifest.is_some()),
        (
            FixEco::Js,
            detected.js_manifest.is_some()
                || detected.js_lock.is_some()
                || !detected.tsconfigs.is_empty(),
        ),
        (FixEco::Python, workspace_has_python(&detected)),
        (FixEco::Go, workspace_has_go(&detected)),
    ]
    .into_iter()
    .filter_map(|(eco, has)| has.then_some(eco))
    .collect();
    let wanted = match filter {
        EcosystemFilter::Rust => Some(FixEco::Rust),
        EcosystemFilter::Js => Some(FixEco::Js),
        EcosystemFilter::Python => Some(FixEco::Python),
        EcosystemFilter::Go => Some(FixEco::Go),
        EcosystemFilter::Auto if manifest.is_some() => Some(
            [FixEco::Go, FixEco::Python, FixEco::Js]
                .into_iter()
                .find(|eco| manifest.is_some_and(|mp| manifest_selects(*eco, mp)))
                .unwrap_or(FixEco::Rust),
        ),
        EcosystemFilter::Auto | EcosystemFilter::All => None,
    };
    let ecos = match wanted {
        Some(eco) if present.contains(&eco) => vec![eco],
        Some(eco) => {
            return Err(Error::operational(
                "eco.not_workspace",
                format!("workspace has no {} project to fix", eco.as_str()),
            ));
        }
        None => present
            .into_iter()
            .filter(|eco| match eco {
                FixEco::Python => detected.auto_py,
                FixEco::Go => detected.auto_go,
                FixEco::Rust | FixEco::Js => true,
            })
            .collect(),
    };
    if ecos.is_empty() {
        return Err(Error::operational(
            "eco.not_workspace",
            "workspace has no Rust, JavaScript/TypeScript, Python, or Go project to fix",
        ));
    }
    Ok((ecos, Some(detected)))
}

fn manifest_selects(eco: FixEco, manifest: &Path) -> bool {
    match eco {
        FixEco::Rust => manifest_selects_rust(Some(manifest)),
        FixEco::Js => manifest_selects_js(Some(manifest)),
        FixEco::Python => manifest_selects_py(Some(manifest)),
        FixEco::Go => manifest_selects_go(Some(manifest)),
    }
}

fn eco_manifest(eco: FixEco, detected: &DetectedWorkspace) -> Option<&Path> {
    match eco {
        FixEco::Rust => detected.cargo_manifest.as_deref(),
        FixEco::Js => detected.js_manifest.as_deref(),
        FixEco::Python => detected.py_manifest.as_deref(),
        FixEco::Go => detected.go_work.as_deref().or(detected.go_mod.as_deref()),
    }
}

/// Resolve the shared `scope_root` and its `[scope].protected` globs: the
/// session worktree, else the nearest `xqua.toml` from `start` up to `root`.
fn fix_scope(
    host: &Host<'_>,
    context: &Context,
    root: &Path,
    start: PathBuf,
) -> Result<(PathBuf, Vec<String>)> {
    if let Some(rec) = &context.session {
        let mut globs = rec.protected_globs.clone();
        globs.extend(rec.law_globs.iter().cloned());
        return Ok((canon_simplified(host, &context.worktree), globs));
    }
    let mut cur = Some(start);
    while let Some(dir) = cur {
        let xqua_toml_path = dir.join("xqua.toml");
        if host.fs.is_symlink(&xqua_toml_path).unwrap_or(false) {
            return Err(Error::operational(
                "workspace.invalid_schema",
                "xqua.toml must not be a symlink",
            ));
        }
        if host.fs.is_regular_file(&xqua_toml_path).unwrap_or(false) {
            let bytes = host
                .fs
                .read(&xqua_toml_path)
                .map_err(|e| Error::from_io("fix.scope_config", e))?;
            let text = std::str::from_utf8(&bytes).map_err(|_| {
                Error::operational("workspace.invalid_schema", "xqua.toml is not valid UTF-8")
            })?;
            let cfg = xqua_workspace::parse_toml(text)?;
            let mut globs = cfg.scope.protected;
            globs.extend(cfg.laws.paths);
            return Ok((dir, globs));
        }
        if dir == root || !dir.starts_with(root) {
            break;
        }
        cur = dir.parent().map(Path::to_path_buf);
    }
    Ok((root.to_path_buf(), Vec::new()))
}

/// Inputs of one JS, Python, or Go fix phase.
struct EcoPhase<'a, 'h> {
    home: &'a Home,
    host: &'a Host<'h>,
    eco: FixEco,
    eco_root: &'a Path,
    scope_root: &'a Path,
    ceiling: Option<&'a Path>,
    manifest: Option<PathBuf>,
    policy: Option<&'a xqua_workspace::Workspace>,
    opts: &'a FixOptions,
    protected: &'a dyn Fn(&str) -> bool,
}

fn run_eco_phase(phase: EcoPhase<'_, '_>, tx: &mut WorkspaceFixTransaction) -> Result<FixReport> {
    let EcoPhase {
        home,
        host,
        eco,
        eco_root,
        scope_root,
        ceiling,
        manifest,
        policy,
        opts,
        protected,
    } = phase;
    let supervisor = std::env::current_exe().ok();
    let scope = FixScope::new(host, eco_root, scope_root, protected)?;
    let pass_home = || home.renew_lock_deadline(host.clock.mono_ns());
    let mut run = |pass: &mut dyn FnMut() -> Result<FixPassOutcome>| {
        xqua_engine::run_fix_with_transaction(host, eco_root, scope_root, opts, tx, protected, pass)
    };
    match eco {
        FixEco::Js => {
            let mut options = JsRunOptions::new(JsMode::Lint, eco_root);
            options.ceiling = ceiling.map(Path::to_path_buf);
            options.manifest_path = manifest;
            options.sandbox = opts.sandbox_mode;
            options.lint_tool = js_lint_tool(policy.and_then(|ws| ws.js.linter.as_deref()));
            options.supervisor = supervisor;
            run(&mut || {
                let home = pass_home();
                xqua_engine::fix_pass_js(host, &home, &Cas::new(&home, host), &options, &scope)
            })
        }
        FixEco::Python => {
            let mut options = PyRunOptions::new(PyMode::Lint, eco_root);
            options.manifest_path = manifest;
            options.sandbox = opts.sandbox_mode;
            options.offline = true;
            options.typechecker = policy.and_then(|ws| ws.python.typechecker.clone());
            options.supervisor = supervisor;
            run(&mut || {
                let home = pass_home();
                xqua_engine::fix_pass_py(host, &home, &Cas::new(&home, host), &options)
            })
        }
        FixEco::Go => {
            let mut options = GoRunOptions::new(GoMode::Check, eco_root);
            options.manifest_path = manifest;
            options.sandbox = opts.sandbox_mode;
            options.offline = true;
            options.supervisor = supervisor;
            let mut first = true;
            run(&mut || {
                let home = pass_home();
                let gofmt = std::mem::take(&mut first);
                xqua_engine::fix_pass_go(
                    host,
                    &home,
                    &Cas::new(&home, host),
                    &options,
                    &scope,
                    gofmt,
                )
            })
        }
        FixEco::Rust => Err(Error::invariant(
            "fix.phase_unresolved",
            "Rust fix phases run through the native engine",
        )),
    }
}

/// Polyglot envelope totals: counts and file lists summed across phases; the
/// rolled-back phase (always the last) supplies the rollback fields and exit.
fn merge_reports(phases: &[(FixEco, FixReport)], dry_run: bool, lint: bool) -> FixReport {
    let mut out = empty_report(dry_run, lint);
    for (_, report) in phases {
        out.iterations += report.iterations;
        out.pre_errors += report.pre_errors;
        out.pre_warnings += report.pre_warnings;
        out.post_errors += report.post_errors;
        out.post_warnings += report.post_warnings;
        out.fixes_applied += report.fixes_applied;
        out.planned_fixes += report.planned_fixes;
        out.files_modified
            .extend(report.files_modified.iter().cloned());
        out.planned_files
            .extend(report.planned_files.iter().cloned());
        out.skipped_protected += report.skipped_protected;
        out.skipped_conflicts += report.skipped_conflicts;
        out.skipped_macro += report.skipped_macro;
        out.skipped_invalid += report.skipped_invalid;
        let diags = &mut out.diagnostics;
        diags.total_raw += report.diagnostics.total_raw;
        diags.errors += report.diagnostics.errors;
        diags.warnings += report.diagnostics.warnings;
        diags.deduplicated += report.diagnostics.deduplicated;
        diags.suppressed_cascade += report.diagnostics.suppressed_cascade;
        diags.machine_applicable_fixes += report.diagnostics.machine_applicable_fixes;
        diags.items.extend(report.diagnostics.items.iter().cloned());
        if report.rolled_back {
            out.rolled_back = true;
            out.rollback_reason.clone_from(&report.rollback_reason);
            out.error_code.clone_from(&report.error_code);
            out.exit = report.exit;
        } else if out.exit == 0 {
            out.exit = report.exit;
        }
    }
    out
}

fn empty_report(dry_run: bool, lint: bool) -> FixReport {
    FixReport {
        dry_run,
        lint,
        clippy: lint,
        iterations: 0,
        pre_errors: 0,
        pre_warnings: 0,
        post_errors: 0,
        post_warnings: 0,
        fixes_applied: 0,
        planned_fixes: 0,
        files_modified: Vec::new(),
        planned_files: Vec::new(),
        skipped_protected: 0,
        skipped_conflicts: 0,
        skipped_macro: 0,
        skipped_invalid: 0,
        rolled_back: false,
        rollback_reason: None,
        error_code: None,
        exit: 0,
        diagnostics: DiagnosticsReport::default(),
    }
}

fn encode_report(report: &FixReport) -> Result<Value> {
    serde_json::to_value(report).map_err(|e| Error::invariant("fix.encode", e.to_string()))
}

/// Print a concise human summary for `xqua fix` (without `--json`) to stderr.
pub fn print_human_summary(data: &Value) {
    if data
        .get("affected")
        .and_then(|a| a.get("skipped_all"))
        .and_then(Value::as_bool)
        == Some(true)
        && data["iterations"].as_u64() == Some(0)
    {
        eprintln!("affected: 0 targets (nothing to fix)");
        return;
    }
    let exit = data["exit"].as_i64().unwrap_or(0);
    if data["rolled_back"].as_bool() == Some(true) {
        let reason = data["rollback_reason"].as_str().unwrap_or("unknown");
        eprintln!(
            "fix: rolled back ({reason}) errors={}->{} exit={exit}",
            data["pre_errors"], data["post_errors"]
        );
    } else if data["dry_run"].as_bool() == Some(true) {
        let planned_files = data["planned_files"].as_array().map_or(0, Vec::len);
        eprintln!(
            "fix: dry-run planned={} files={planned_files} errors={} warnings={} exit={exit}",
            data["planned_fixes"], data["post_errors"], data["post_warnings"]
        );
    } else {
        let files_modified = data["files_modified"].as_array().map_or(0, Vec::len);
        eprintln!(
            "fix: applied={} files={files_modified} iterations={} errors={}->{} warnings={}->{} exit={exit}",
            data["fixes_applied"],
            data["iterations"],
            data["pre_errors"],
            data["post_errors"],
            data["pre_warnings"],
            data["post_warnings"]
        );
    }
}
