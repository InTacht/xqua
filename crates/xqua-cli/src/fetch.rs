//! `xqua fetch`: validate the lock and fetch every locked registry crate.

use std::{io::IsTerminal, path::PathBuf};

use clap::Args;
use serde_json::json;
use xqua_fetch::{FetchOptions, FetchProgress, fetch};
use xqua_home::Home;
use xqua_os::{Error, Host, Result};
use xqua_record::{Actor, EventLog, Subject};

use crate::output::{Output, ProgressArg, event_after_change};

/// `xqua fetch` arguments.
#[derive(Args, Debug)]
pub struct FetchArgs {
    /// Make no network request; a miss is `registry.offline_miss`.
    #[arg(long)]
    pub offline: bool,
    /// Ignore cache TTL and revalidate.
    #[arg(long)]
    pub refresh: bool,
    /// Worker bound, defaulting to `[jobs].cpu` and capped at 8.
    #[arg(long, value_name = "N")]
    pub jobs: Option<u32>,
    /// Publish without a fetch root; GC may collect the result.
    #[arg(long)]
    pub no_retain: bool,
    /// Directory or Cargo.toml to discover the workspace from.
    #[arg(long, value_name = "P")]
    pub manifest_path: Option<PathBuf>,
    /// Registry base URL; the crates.io allowlist or a literal loopback URL.
    #[arg(long, value_name = "URL")]
    pub registry: Option<String>,
    /// Progress output mode: auto, plain, or off.
    #[arg(long, value_enum, default_value_t = ProgressArg::Auto)]
    pub progress: ProgressArg,
    /// Suppress progress and summary output.
    #[arg(short = 'q', long)]
    pub quiet: bool,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
}

fn actor() -> Actor {
    Actor {
        user: std::env::var("USER").unwrap_or_else(|_| "unknown".to_string()),
        session: "cli".to_string(),
        role: "user".to_string(),
        tool: "xqua".to_string(),
    }
}

fn subject(_manifest_path: &std::path::Path) -> Subject {
    Subject {
        session: "cli".to_string(),
        repos: Vec::new(),
    }
}

/// Run `xqua fetch`.
pub fn run(home: &Home, host: &Host<'_>, args: &FetchArgs) -> Result<Output> {
    let options = FetchOptions {
        manifest_path: args.manifest_path.clone(),
        registry: args.registry.clone(),
        offline: args.offline,
        refresh: args.refresh,
        jobs: args.jobs,
        no_retain: args.no_retain,
    };
    let events = EventLog::new(home, host);
    let level = xqua_engine::resolve_progress_level(
        args.progress.into_mode(),
        args.quiet,
        args.json,
        std::io::stderr().is_terminal(),
    );
    let reporter = (level != xqua_engine::ProgressLevel::Off)
        .then(|| xqua_engine::SyncProgressReporter::stderr(level, host.clock));
    let on_progress = |ev: FetchProgress<'_>| {
        if let Some(ref rep) = reporter {
            rep.on_fetch(ev);
        }
    };
    let progress_cb: Option<&(dyn Fn(FetchProgress<'_>) + Send + Sync)> =
        reporter.is_some().then_some(&on_progress);
    let (result, changed) = fetch::run_tracked_with_progress(host, home, &options, progress_cb);
    let report = match result {
        Ok(report) => report,
        Err(error) => {
            // A failure that published nothing writes no event; a failure after
            // a CAS, record, or root change reports it.
            if changed {
                let _ = events.append(
                    "fetch.failed",
                    actor(),
                    subject(&options.manifest_path.clone().unwrap_or_default()),
                    json!({"code": error.code}),
                );
            }
            return Err(error);
        }
    };
    if report.changed {
        // The change set is known only after the work; emit the pair now so a
        // fully cached no-op stays silent.
        events
            .append(
                "fetch.requested",
                actor(),
                subject(&report.manifest_path),
                json!({"lock": report.lock_path.display().to_string()}),
            )
            .map_err(|e| {
                Error::operational(
                    "event.append_failed",
                    format!("change kept, requested event failed: {}", e.message),
                )
            })?;
        for (name, version) in &report.yanked {
            events
                .append(
                    "fetch.yanked",
                    actor(),
                    subject(&report.manifest_path),
                    json!({"name": name, "version": version}),
                )
                .map_err(event_after_change)?;
        }
        events
            .append(
                "fetch.completed",
                actor(),
                subject(&report.manifest_path),
                json!({
                    "downloaded": report.downloaded,
                    "records": report.records,
                    "trees": report.trees,
                    "blobs": report.blobs,
                    "bytes": report.bytes,
                }),
            )
            .map_err(event_after_change)?;
    }
    let data = json!({
        "packages": report.packages,
        "downloaded": report.downloaded,
        "records": report.records,
        "trees": report.trees,
        "blobs": report.blobs,
        "bytes": report.bytes,
        "cached": !report.changed,
        "yanked": report.yanked.iter().map(|(n, v)| json!({"name": n, "version": v})).collect::<Vec<_>>(),
        "root": report.root,
        "manifest_path": report.manifest_path.display().to_string(),
        "lock_path": report.lock_path.display().to_string(),
        "jobs": report.jobs,
    });
    let human = if args.quiet && !args.json {
        String::new()
    } else if report.changed {
        format!(
            "packages={} downloaded={} records={} trees={} blobs={} bytes={} root={}",
            report.packages,
            report.downloaded,
            report.records,
            report.trees,
            report.blobs,
            report.bytes,
            report.root
        )
    } else {
        format!(
            "packages={} fully cached root={}",
            report.packages, report.root
        )
    };
    Ok(Output::new(data, human))
}
