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
use xqua_engine::{EngineArgs, FixOptions, FixReport, ProgressMode};
use xqua_home::Home;
use xqua_os::{Error, Host, Result};
use xqua_record::EventLog;

use crate::{
    build::{
        SelectedAffectedTargets, affected_metadata_json, build_context_for_manifest,
        canon_simplified, engine_check_target_to_intel, relevant_engine_check_targets,
        resolve_context_for_manifest, root_and_checkout, run_engine_exec, session_base_commit,
        to_engine_affected_check_filter,
    },
    run::{actor_for, subject_for},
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
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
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
    let (root, _) = root_and_checkout(home, host, &context, policy_dir)?;
    let ceiling = if context.session.is_some() {
        Some(canon_simplified(host, &context.worktree))
    } else {
        None
    };
    let (discovered_ws_root, _) =
        xqua_eco_rust::manifest::discover_root_bounded(host, Some(policy_dir), ceiling.as_deref())?;
    let ws_root = canon_simplified(host, &discovered_ws_root);
    let (scope_root, protected_globs) = if let Some(rec) = &context.session {
        (
            canon_simplified(host, &context.worktree),
            rec.protected_globs.clone(),
        )
    } else {
        let mut found_scope = root.clone();
        let mut found_globs = Vec::new();
        let mut cur = Some(ws_root.clone());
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
                found_scope = dir;
                found_globs = xqua_workspace::parse_toml(text)?.scope.protected;
                break;
            }
            if dir == root || !dir.starts_with(&root) {
                break;
            }
            cur = dir.parent().map(Path::to_path_buf);
        }
        (found_scope, found_globs)
    };
    let protected_checker = |rel_posix: &str| -> bool {
        protected_globs
            .iter()
            .any(|pat| xqua_workspace::glob_match(pat, rel_posix))
    };

    let (impact_opt, affected_filter) = if args.affected {
        let session_base = if args.base.is_none() {
            session_base_commit(&context)
        } else {
            None
        };
        let impact = crate::intel::compute_impact_auto(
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
        let filter = to_engine_affected_check_filter(&impact.affected_check_targets);
        (Some(impact), Some(filter))
    } else {
        (None, None)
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
    if let Some(mp) = canon_mp {
        engine_args.set_manifest_path(mp);
    }

    if let Some(impact) = &impact_opt {
        let targets_empty =
            relevant_engine_check_targets(engine_args.argv(), &impact.affected_check_targets)
                .is_empty();
        if targets_empty {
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

            let report = FixReport {
                dry_run: args.dry_run,
                lint: use_lint,
                clippy: use_lint,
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
            };
            let mut data = serde_json::to_value(&report)
                .map_err(|e| Error::invariant("fix.encode", e.to_string()))?;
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
            }
            return Ok((data, 0));
        }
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
            }),
        )
        .map_err(|error| {
            Error::operational(
                "event.append_failed",
                format!("fix aborted, requested event failed: {}", error.message),
            )
        })?;

    let sandbox_mode = home.config(host)?.build_sandbox;
    let opts = FixOptions {
        machine_applicable: true,
        clippy: use_lint,
        dry_run: args.dry_run,
        json_output: args.json,
        sandbox_mode,
    };
    let mut selected_check_targets = Vec::new();
    let run_res = xqua_engine::fix::run_fix(
        host,
        &ws_root,
        &scope_root,
        &opts,
        &protected_checker,
        &mut || {
            let pass_home = home.renew_lock_deadline(host.clock.mono_ns());
            let built = run_engine_exec(
                &pass_home,
                host,
                &context,
                &engine_args,
                args.json,
                sandbox_mode,
                cwd,
            )?;
            selected_check_targets = built.done.selected_check_targets;
            Ok(built.done.run)
        },
    );

    let renewed = home.renew_lock_deadline(host.clock.mono_ns());
    let events = EventLog::new(&renewed, host);
    let report = match run_res {
        Ok(report) => report,
        Err(error) => {
            let _ = events.append("fix.failed", actor, subject, json!({"code": error.code}));
            return Err(error);
        }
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
    let mut data =
        serde_json::to_value(&report).map_err(|e| Error::invariant("fix.encode", e.to_string()))?;
    if let Some(impact) = &impact_opt
        && let Some(map) = data.as_object_mut()
    {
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
    Ok((data, exit))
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
