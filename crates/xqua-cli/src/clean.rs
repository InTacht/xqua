//! `xqua clean`: reclaim workspace build caches or all home build caches.

use std::path::Path;

use clap::Args;
use serde_json::{Value, json};
use xqua_bridge::{purge_trash, remove_tree, tree_bytes};
use xqua_cas::Cas;
use xqua_engine::{CleanAreaReport, CleanOptions, CleanScope};
use xqua_home::Home;
use xqua_os::{Error, Host, LockMode, Result, try_lock_with};
use xqua_record::{Actor, EventLog, Subject};

use crate::{
    build::root_and_checkout,
    output::{Output, event_after_change},
    run::{actor_for, resolve_context, subject_for},
};

/// `xqua clean` arguments.
#[derive(Args, Debug)]
pub struct CleanArgs {
    /// Clean all checkouts and shared home build caches (`engine`, `shared`,
    /// `cargo`, `vendor`, `actions`, `scratch`, and pending trash).
    #[arg(long)]
    pub all: bool,
    /// Keep up to `N` newest generations per target/crate (and in `--all`, up
    /// to `N` newest engine/bridge dirs).
    #[arg(long, value_name = "N")]
    pub keep_latest: Option<usize>,
    /// Session whose worktree to clean; defaults to the current checkout.
    #[arg(long = "in", value_name = "SESSION")]
    pub input: Option<String>,
    /// Report what would be removed without deleting anything.
    #[arg(long)]
    pub dry_run: bool,
    /// Prune transient home state before saving a CI cache while keeping the
    /// shared store, toolchains, vendor crates, and journal intact.
    #[arg(long)]
    pub for_cache: bool,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
}

fn cli_actor() -> Actor {
    Actor {
        user: std::env::var("USER").unwrap_or_else(|_| "unknown".to_string()),
        session: "cli".to_string(),
        role: "user".to_string(),
        tool: "xqua".to_string(),
    }
}

fn cli_subject() -> Subject {
    Subject {
        session: "cli".to_string(),
        repos: Vec::new(),
    }
}

fn clean_actions(home: &Home, host: &Host<'_>, dry_run: bool) -> Result<CleanAreaReport> {
    let mut area = CleanAreaReport::default();
    let root = home.path("build/actions");
    let Ok(entries) = host.fs.read_dir(&root) else {
        return Ok(area);
    };
    for entry in entries {
        if !entry.is_dir {
            continue;
        }
        let action_dir = root.join(&entry.name);
        let running = action_dir.join("running");
        let lock_path = action_dir.join("lock");
        let scratch_dir = home.path("build/scratch").join(&entry.name);
        let size = tree_bytes(&action_dir).saturating_add(tree_bytes(&scratch_dir));
        if dry_run {
            if running.exists() {
                area.skipped_busy += 1;
            } else {
                area.removed += 1;
                area.bytes = area.bytes.saturating_add(size);
            }
            continue;
        }
        let Some(guard) = try_lock_with(host.fs, &lock_path, LockMode::Exclusive)? else {
            area.skipped_busy += 1;
            continue;
        };
        if running.exists() {
            drop(guard);
            area.skipped_busy += 1;
            continue;
        }
        host.barrier()?;
        if scratch_dir.exists() {
            remove_tree(&scratch_dir);
        }
        drop(guard);
        remove_tree(&action_dir);
        area.removed += 1;
        area.bytes = area.bytes.saturating_add(size);
    }
    Ok(area)
}

fn clean_orphan_scratch(
    home: &Home,
    host: &Host<'_>,
    any_engine_busy: bool,
    dry_run: bool,
) -> Result<CleanAreaReport> {
    let mut area = CleanAreaReport::default();
    let root = home.path("build/scratch");
    let Ok(entries) = host.fs.read_dir(&root) else {
        return Ok(area);
    };
    for entry in entries {
        if !entry.is_dir || entry.name == "ephemeral" || entry.name == "staged" {
            continue;
        }
        let path = root.join(&entry.name);
        if home.path("build/actions").join(&entry.name).exists() {
            continue;
        }
        if any_engine_busy {
            area.skipped_busy += 1;
            continue;
        }
        let lock_path = path.join(".xqua-in-use.lock");
        let guard = if lock_path.exists() {
            let Some(guard) = try_lock_with(host.fs, &lock_path, LockMode::Exclusive)? else {
                area.skipped_busy += 1;
                continue;
            };
            Some(guard)
        } else {
            None
        };
        let size = tree_bytes(&path);
        if !dry_run {
            host.barrier()?;
            drop(guard);
            remove_tree(&path);
        } else {
            drop(guard);
        }
        area.removed += 1;
        area.bytes = area.bytes.saturating_add(size);
    }
    Ok(area)
}

fn clean_workspace_target(host: &Host<'_>, root: &Path, dry_run: bool) -> Result<CleanAreaReport> {
    let mut area = CleanAreaReport::default();
    let target = root.join("target");
    if !target.exists() {
        return Ok(area);
    }
    let size = tree_bytes(&target);
    if !dry_run {
        host.barrier()?;
        remove_tree(&target);
    }
    area.removed = 1;
    area.bytes = size;
    Ok(area)
}

fn prune_transient_tree(
    host: &Host<'_>,
    path: &Path,
    dry_run: bool,
    area: &mut CleanAreaReport,
) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let size = tree_bytes(path);
    if !dry_run {
        host.barrier()?;
        remove_tree(path);
    }
    area.removed += 1;
    area.bytes = area.bytes.saturating_add(size);
    Ok(())
}

fn clean_for_cache(
    home: &Home,
    host: &Host<'_>,
    cas: &Cas<'_>,
    dry_run: bool,
) -> Result<(
    xqua_engine::CleanReport,
    CleanAreaReport,
    CleanAreaReport,
    CleanAreaReport,
)> {
    let mut report = xqua_engine::CleanReport::default();
    let actions_area = clean_actions(home, host, dry_run)?;
    let mut scratch_area = clean_orphan_scratch(home, host, false, dry_run)?;
    let mut trash_area = CleanAreaReport::default();

    prune_transient_tree(
        host,
        &home.path("build/engine"),
        dry_run,
        &mut report.engine,
    )?;
    prune_transient_tree(host, &home.path("build/cargo"), dry_run, &mut report.cargo)?;
    prune_transient_tree(
        host,
        &home.path("build/scratch/staged"),
        dry_run,
        &mut report.staged_scratch,
    )?;
    prune_transient_tree(
        host,
        &home.path("build/scratch/ephemeral"),
        dry_run,
        &mut scratch_area,
    )?;
    prune_transient_tree(
        host,
        &home.path("build/receipts"),
        dry_run,
        &mut scratch_area,
    )?;

    for sub in ["tmp", "scratch", "trash"] {
        prune_transient_tree(
            host,
            &home.path(format!("build/shared/{sub}")),
            dry_run,
            &mut report.shared,
        )?;
    }

    let claims_dir = home.path("build/shared/claims");
    if let Ok(entries) = host.fs.read_dir(&claims_dir) {
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            let path = claims_dir.join(&entry.name);
            let bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let Some(guard) = try_lock_with(host.fs, &path, LockMode::Exclusive)? else {
                report.shared.skipped_busy += 1;
                continue;
            };
            drop(guard);
            if !dry_run {
                let _ = std::fs::remove_file(&path);
            }
            report.shared.removed += 1;
            report.shared.bytes = report.shared.bytes.saturating_add(bytes);
        }
    }

    let run_dir = home.path("run");
    if run_dir.exists() {
        let daemon_lock = run_dir.join("daemon.lock");
        let busy = if daemon_lock.exists() {
            let guard = try_lock_with(host.fs, &daemon_lock, LockMode::Exclusive)?;
            guard.is_none()
        } else {
            false
        };
        if busy {
            scratch_area.skipped_busy += 1;
        } else {
            prune_transient_tree(host, &run_dir, dry_run, &mut scratch_area)?;
        }
    }

    let cas_report = cas.gc(dry_run)?;
    trash_area.removed = trash_area.removed.saturating_add(if dry_run {
        cas_report.candidates.len()
    } else {
        cas_report.removed.len()
    });
    trash_area.bytes = trash_area.bytes.saturating_add(cas_report.bytes);

    let (trash_removed, trash_bytes) = purge_trash(host, home, 0, dry_run)?;
    trash_area.removed = trash_area.removed.saturating_add(trash_removed);
    trash_area.bytes = trash_area.bytes.saturating_add(trash_bytes);

    Ok((report, actions_area, scratch_area, trash_area))
}

/// Run `xqua clean`.
pub fn run(home: &Home, host: &Host<'_>, args: &CleanArgs) -> Result<Output> {
    if args.for_cache && (args.all || args.input.is_some() || args.keep_latest.is_some()) {
        return Err(Error::usage(
            "clean.conflicting_scope",
            "--for-cache cannot be combined with --all, --in, or --keep-latest",
        ));
    }
    if args.all && args.input.is_some() {
        return Err(Error::usage(
            "clean.conflicting_scope",
            "--all cannot be combined with --in",
        ));
    }
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("clean.cwd", e))?;

    let (scope, scope_name, checkout_id, root_path, actor, subject) = if args.for_cache {
        (
            CleanScope::All,
            "for_cache",
            None,
            None,
            cli_actor(),
            cli_subject(),
        )
    } else if args.all {
        (
            CleanScope::All,
            "all",
            None,
            None,
            cli_actor(),
            cli_subject(),
        )
    } else {
        let context = resolve_context(home, host, args.input.as_deref(), &cwd)?;
        let (root, cid) = root_and_checkout(home, host, &context, &cwd)?;
        let actor = actor_for(&context);
        let subject = subject_for(&context);
        (
            CleanScope::Workspace {
                checkout_id: cid.clone(),
                root: root.clone(),
            },
            "workspace",
            Some(cid),
            Some(root),
            actor,
            subject,
        )
    };

    let events = EventLog::new(home, host);
    if !args.dry_run {
        events
            .append(
                "clean.requested",
                actor.clone(),
                subject.clone(),
                json!({
                    "scope": scope_name,
                    "dry_run": args.dry_run,
                    "keep_latest": args.keep_latest,
                    "checkout_id": checkout_id,
                }),
            )
            .map_err(|e| {
                Error::operational(
                    "event.append_failed",
                    format!("clean aborted, requested event failed: {}", e.message),
                )
            })?;
    }

    let cas = Cas::new(home, host);
    let options = CleanOptions {
        scope: scope.clone(),
        keep_latest: args.keep_latest,
        dry_run: args.dry_run,
    };
    let mut actions_area = CleanAreaReport::default();
    let mut scratch_area = CleanAreaReport::default();
    let mut trash_area = CleanAreaReport::default();
    let mut target_area = CleanAreaReport::default();

    let res = (|| -> Result<xqua_engine::CleanReport> {
        if args.for_cache {
            let (report, a_area, s_area, t_area) = clean_for_cache(home, host, &cas, args.dry_run)?;
            actions_area = a_area;
            scratch_area = s_area;
            trash_area = t_area;
            return Ok(report);
        }
        let report = xqua_engine::clean(host, home, &cas, &options)?;
        if args.all {
            if args.keep_latest.is_none_or(|n| n == 0) {
                actions_area = clean_actions(home, host, args.dry_run)?;
            }
            let any_engine_busy = report.engine.skipped_busy > 0 || report.shared.skipped_busy > 0;
            scratch_area = clean_orphan_scratch(home, host, any_engine_busy, args.dry_run)?;
            let (trash_removed, trash_bytes) = purge_trash(host, home, 0, args.dry_run)?;
            trash_area.removed = trash_removed;
            trash_area.bytes = trash_bytes;
        } else if args.keep_latest.is_none()
            && report.engine.skipped_busy == 0
            && report.cargo.skipped_busy == 0
            && let Some(ref root) = root_path
        {
            target_area = clean_workspace_target(host, root, args.dry_run)?;
        }
        Ok(report)
    })();

    let report = match res {
        Ok(report) => report,
        Err(error) => {
            if !args.dry_run {
                let _ = events.append(
                    "clean.failed",
                    actor,
                    subject,
                    json!({"scope": scope_name, "error": error.code}),
                );
            }
            return Err(error);
        }
    };

    let total_removed = report.engine.removed
        + report.shared.removed
        + report.cargo.removed
        + report.vendor.removed
        + report.js_dirs.removed
        + report.js_nm.removed
        + report.js_store.removed
        + report.js_trash.removed
        + report.py_dirs.removed
        + report.py_envs.removed
        + report.py_store.removed
        + report.py_trash.removed
        + report.go_dirs.removed
        + report.go_modcache.removed
        + report.go_store.removed
        + report.go_trash.removed
        + report.bridge_workspaces.removed
        + report.staged_scratch.removed
        + actions_area.removed
        + scratch_area.removed
        + trash_area.removed
        + target_area.removed;
    let total_bytes = report
        .engine
        .bytes
        .saturating_add(report.shared.bytes)
        .saturating_add(report.cargo.bytes)
        .saturating_add(report.vendor.bytes)
        .saturating_add(report.js_dirs.bytes)
        .saturating_add(report.js_nm.bytes)
        .saturating_add(report.js_store.bytes)
        .saturating_add(report.js_trash.bytes)
        .saturating_add(report.py_dirs.bytes)
        .saturating_add(report.py_envs.bytes)
        .saturating_add(report.py_store.bytes)
        .saturating_add(report.py_trash.bytes)
        .saturating_add(report.go_dirs.bytes)
        .saturating_add(report.go_modcache.bytes)
        .saturating_add(report.go_store.bytes)
        .saturating_add(report.go_trash.bytes)
        .saturating_add(report.bridge_workspaces.bytes)
        .saturating_add(report.staged_scratch.bytes)
        .saturating_add(actions_area.bytes)
        .saturating_add(scratch_area.bytes)
        .saturating_add(trash_area.bytes)
        .saturating_add(target_area.bytes);
    let total_skipped = report.engine.skipped_busy
        + report.shared.skipped_busy
        + report.cargo.skipped_busy
        + report.vendor.skipped_busy
        + report.js_dirs.skipped_busy
        + report.js_nm.skipped_busy
        + report.js_store.skipped_busy
        + report.js_trash.skipped_busy
        + report.py_dirs.skipped_busy
        + report.py_envs.skipped_busy
        + report.py_store.skipped_busy
        + report.py_trash.skipped_busy
        + report.go_dirs.skipped_busy
        + report.go_modcache.skipped_busy
        + report.go_store.skipped_busy
        + report.go_trash.skipped_busy
        + report.bridge_workspaces.skipped_busy
        + report.staged_scratch.skipped_busy
        + actions_area.skipped_busy
        + scratch_area.skipped_busy
        + trash_area.skipped_busy
        + target_area.skipped_busy;

    if !args.dry_run {
        events
            .append(
                "clean.completed",
                actor,
                subject,
                json!({
                    "scope": scope_name,
                    "keep_latest": args.keep_latest,
                    "removed": total_removed,
                    "reclaimed_bytes": total_bytes,
                    "skipped_busy": total_skipped,
                }),
            )
            .map_err(event_after_change)?;
    }

    let root_value = root_path
        .as_ref()
        .map(|p| Value::String(p.display().to_string()))
        .unwrap_or(Value::Null);
    let data = json!({
        "scope": scope_name,
        "dry_run": args.dry_run,
        "keep_latest": args.keep_latest,
        "checkout_id": checkout_id,
        "root": root_value,
        "reclaimed_bytes": total_bytes,
        "removed": total_removed,
        "skipped_busy": total_skipped,
        "areas": {
            "engine": report.engine,
            "shared": report.shared,
            "cargo": report.cargo,
            "vendor": report.vendor,
            "js_dirs": report.js_dirs,
            "js_nm": report.js_nm,
            "js_store": report.js_store,
            "js_trash": report.js_trash,
            "py_dirs": report.py_dirs,
            "py_envs": report.py_envs,
            "py_store": report.py_store,
            "py_trash": report.py_trash,
            "go_dirs": report.go_dirs,
            "go_modcache": report.go_modcache,
            "go_store": report.go_store,
            "go_trash": report.go_trash,
            "bridge_workspaces": report.bridge_workspaces,
            "staged_scratch": report.staged_scratch,
            "actions": actions_area,
            "scratch": scratch_area,
            "trash": trash_area,
            "target": target_area,
        }
    });

    let mut human = format!(
        "clean scope={scope_name} dry_run={} removed={total_removed} bytes={total_bytes} skipped_busy={total_skipped}",
        args.dry_run
    );
    if let Some(n) = args.keep_latest {
        human.push_str(&format!(" keep_latest={n}"));
    }
    human.push_str(&format!(
        " js_dirs={} js_nm={} js_store={} js_trash={} py_dirs={} py_envs={} py_store={} py_trash={} go_dirs={} go_modcache={} go_store={} go_trash={} bridge_workspaces={}",
        report.js_dirs.removed,
        report.js_nm.removed,
        report.js_store.removed,
        report.js_trash.removed,
        report.py_dirs.removed,
        report.py_envs.removed,
        report.py_store.removed,
        report.py_trash.removed,
        report.go_dirs.removed,
        report.go_modcache.removed,
        report.go_store.removed,
        report.go_trash.removed,
        report.bridge_workspaces.removed
    ));

    Ok(Output::new(data, human))
}
