//! `xqua fetch`: validate the lock and fetch every locked registry crate.

use std::{
    io::IsTerminal,
    path::{Path, PathBuf},
};

use clap::Args;
use serde_json::json;
use xqua_fetch::{FetchOptions, FetchProgress, FetchReport, fetch};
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
    /// Publish without a fetch root; GC may collect the result. Leaves writing
    /// the crate folders to the first build.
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

/// Write the crate folders for the next build. Every problem is a warning: the
/// sources are in the store, which is what a fetch promises.
fn write_crates(home: &Home, host: &Host<'_>, events: &EventLog<'_>, report: &FetchReport) {
    let (notes, written) =
        xqua_bridge::write_crates(host, home, &report.lock_bytes, &report.locked);
    if let Err(error) = written {
        eprintln!(
            "warning[{}]: the crate folders are not complete, the next build tries again: {}",
            error.code, error.message
        );
    }
    for note in notes {
        let subject = subject(&report.manifest_path);
        if let Err(error) = events.append(note.kind, actor(), subject, note.data) {
            eprintln!(
                "warning[{}]: the event {} is not recorded: {}",
                error.code, note.kind, error.message
            );
            return;
        }
    }
}

/// Run `xqua fetch`.
pub fn run(home: &Home, host: &Host<'_>, args: &FetchArgs) -> Result<Output> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("fetch.cwd", e))?;
    let start = args
        .manifest_path
        .as_ref()
        .and_then(|p| p.parent())
        .map(std::path::Path::to_path_buf)
        .unwrap_or(cwd);
    let explicit = args
        .manifest_path
        .as_deref()
        .filter(|p| host.fs.metadata(p).is_ok_and(|m| !m.is_dir));
    let detected = xqua_eco_js::discover_workspace(host, &start, None, explicit).ok();
    let want_rust = detected
        .as_ref()
        .map(|d| d.cargo_lock.is_some())
        .unwrap_or(true);
    // Polyglot auto mode fetches JS, Python, and Go only when that ecosystem
    // has a lockfile. An unlocked nested package.json, pyproject.toml, or
    // go.mod must not abort fetch of the ecosystems that are locked. A
    // JS-only, Python-only, or Go-only workspace still fetches without a lock
    // so the missing lock fails in that ecosystem.
    let want_npm = detected.as_ref().is_some_and(|d| match d.kind {
        xqua_eco_js::EcosystemKind::Rust
        | xqua_eco_js::EcosystemKind::Python
        | xqua_eco_js::EcosystemKind::Go => false,
        xqua_eco_js::EcosystemKind::Js => true,
        xqua_eco_js::EcosystemKind::Polyglot => d.js_lock.is_some(),
    });
    let want_py = detected.as_ref().is_some_and(|d| {
        (d.auto_py && d.py_lock.is_some()) || d.kind == xqua_eco_js::EcosystemKind::Python
    });
    let want_go = detected.as_ref().is_some_and(|d| {
        if !d.auto_go {
            false
        } else if d.kind == xqua_eco_js::EcosystemKind::Polyglot {
            d.go_sum.is_some() || d.go_work_sum.is_some()
        } else {
            d.go_mod.is_some() || d.go_work.is_some() || d.kind == xqua_eco_js::EcosystemKind::Go
        }
    });
    if let Some(found) = detected.as_ref() {
        if want_py {
            xqua_eco_js::detect::check_py_lock_supported(found)?;
        }
        if want_go {
            xqua_eco_js::detect::check_go_lock_supported(found)?;
        }
    }
    let rust_registry = args
        .registry
        .as_ref()
        .filter(|url| url.contains("crates.io") || url.contains("index.crates"));
    let npm_registry = args.registry.clone().filter(|_| rust_registry.is_none());
    let options = FetchOptions {
        manifest_path: args.manifest_path.clone(),
        registry: if want_rust {
            rust_registry.cloned().or_else(|| {
                if args.registry.is_some() && want_npm {
                    None
                } else {
                    args.registry.clone()
                }
            })
        } else {
            None
        },
        offline: args.offline,
        refresh: args.refresh,
        jobs: args.jobs,
        no_retain: args.no_retain,
    };
    let npm_options = FetchOptions {
        manifest_path: args.manifest_path.clone(),
        registry: if want_npm {
            npm_registry.or(args.registry.clone())
        } else {
            None
        },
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
    let (result, changed) = if want_rust {
        fetch::run_tracked_with_progress(host, home, &options, progress_cb)
    } else {
        (
            Ok(FetchReport {
                packages: 0,
                downloaded: 0,
                records: 0,
                trees: 0,
                blobs: 0,
                bytes: 0,
                changed: false,
                yanked: Vec::new(),
                root: String::new(),
                manifest_path: PathBuf::new(),
                lock_path: PathBuf::new(),
                jobs: args.jobs.unwrap_or(1),
                lock_bytes: Vec::new(),
                locked: Vec::new(),
            }),
            false,
        )
    };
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
    let npm = if want_npm {
        Some(xqua_fetch::fetch_npm_and_js_tools(
            host,
            home,
            &npm_options,
            None,
        )?)
    } else {
        None
    };
    if npm.as_ref().is_some_and(|report| report.changed) {
        let lock = npm
            .as_ref()
            .and_then(|report| report.lock_path.as_ref())
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        events
            .append(
                "fetch.requested",
                actor(),
                subject(&npm_options.manifest_path.clone().unwrap_or_default()),
                json!({"lock": lock, "ecosystem": "js"}),
            )
            .map_err(event_after_change)?;
        events
            .append(
                "fetch.completed",
                actor(),
                subject(&npm_options.manifest_path.clone().unwrap_or_default()),
                json!({
                    "downloaded": npm.as_ref().map(|r| r.downloaded).unwrap_or(0),
                    "records": npm.as_ref().map(|r| r.records).unwrap_or(0),
                    "ecosystem": "js",
                }),
            )
            .map_err(event_after_change)?;
    }
    let pypi = if want_py {
        let root = detected
            .as_ref()
            .and_then(|d| {
                d.py_lock
                    .as_deref()
                    .and_then(Path::parent)
                    .or(Some(&d.root))
            })
            .unwrap_or(&start)
            .to_path_buf();
        // Engine builds `PypiFetchOptions` with `retain: true`. This scope is
        // how `--no-retain` skips `state/roots/fetch-pypi-*`.
        let _retain = xqua_fetch::pypi::pypi_retain_scope(!args.no_retain);
        let report = xqua_engine::fetch_py(host, home, &root, args.offline)?;
        events
            .append(
                "fetch.completed",
                actor(),
                subject(&root),
                json!({
                    "downloaded": report.downloaded,
                    "cached": report.cached,
                    "ecosystem": "python",
                }),
            )
            .map_err(event_after_change)?;
        Some(report)
    } else {
        None
    };
    let go = if want_go {
        let root = detected
            .as_ref()
            .map(|d| d.root.clone())
            .unwrap_or(start.clone());
        // Engine builds `GoFetchOptions` with `retain: true`. This scope is
        // how `--no-retain` skips `state/roots/fetch-go-*`.
        let _retain = xqua_fetch::go::go_retain_scope(!args.no_retain);
        let nested = detected.as_ref().and_then(|d| d.go_mod.as_deref());
        let report = xqua_engine::fetch_go(host, home, &root, nested, args.offline)?;
        events
            .append(
                "fetch.completed",
                actor(),
                subject(&root),
                json!({
                    "downloaded": report.downloaded,
                    "cached": report.cached,
                    "ecosystem": "go",
                }),
            )
            .map_err(event_after_change)?;
        Some(report)
    } else {
        None
    };
    // The folders can fill the disk, so everything that the fetch must do comes
    // before them, and nothing from here on can fail it. A folder without a root
    // would stay until the next collection.
    if want_rust && !args.no_retain {
        write_crates(home, host, &events, &report);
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
        "npm_packages": npm.as_ref().map(|r| r.packages).unwrap_or(0),
        "npm_downloaded": npm.as_ref().map(|r| r.downloaded).unwrap_or(0),
        "npm_records": npm.as_ref().map(|r| r.records).unwrap_or(0),
        "npm_root": npm.as_ref().and_then(|r| r.root.clone()),
        "npm_toolchains": npm.as_ref().map(|r| r.toolchains_materialized).unwrap_or(0),
        "pypi_wheels": pypi.as_ref().map(|r| r.wheels.len()).unwrap_or(0),
        "pypi_downloaded": pypi.as_ref().map(|r| r.downloaded).unwrap_or(0),
        "pypi_cached": pypi.as_ref().map(|r| r.cached).unwrap_or(0),
        "go_modules": go.as_ref().map(|r| r.modules.len()).unwrap_or(0),
        "go_downloaded": go.as_ref().map(|r| r.downloaded).unwrap_or(0),
        "go_cached": go.as_ref().map(|r| r.cached).unwrap_or(0),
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

#[cfg(test)]
mod tests {
    use std::{
        io::ErrorKind,
        path::Path,
        sync::atomic::{AtomicBool, Ordering},
    };

    use flate2::{Compression, write::GzEncoder};
    use sha2::{Digest, Sha256};
    use xqua_os::{Failpoints, Fault};
    use xqua_test_support::registry::{RegistryEntry, RegistryServer};

    use super::*;

    /// A disk that a step of the crate folders fills, for good. The step itself
    /// still succeeds when `last` is set.
    struct Filled {
        at: &'static str,
        last: bool,
        full: AtomicBool,
    }

    impl Failpoints for Filled {
        fn check(&self, point: &str) -> std::result::Result<(), Fault> {
            let full = self.full.load(Ordering::SeqCst);
            let now = point == self.at;
            if now {
                self.full.store(true, Ordering::SeqCst);
            }
            if full || (now && !self.last) {
                return Err(Fault::Io(ErrorKind::StorageFull));
            }
            Ok(())
        }
    }

    /// A registry with `names`, and a workspace in `ws` that locks all of them.
    fn registry(ws: &Path, names: &[&str]) -> RegistryServer {
        let mut entries = Vec::new();
        let mut depends = String::new();
        let mut locked = String::new();
        for name in names {
            let mut archive = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(0);
            let path = format!("{name}-0.1.0/src/lib.rs");
            archive
                .append_data(&mut header, path, std::io::empty())
                .expect("append");
            let gzip = archive.into_inner().expect("tar");
            let krate = gzip.finish().expect("gzip");
            let sum = hex::encode(Sha256::digest(&krate));
            entries.push(RegistryEntry::new(
                format!("/{}", xqua_fetch::index::index_path(name)),
                format!(
                    "{{\"name\":\"{name}\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{sum}\",\"features\":{{}},\"yanked\":false}}\n"
                ),
            ));
            let path = format!("/crates/{name}/0.1.0/download");
            entries.push(RegistryEntry::new(path, krate));
            depends += &format!("{name} = \"=0.1.0\"\n");
            locked += &format!(
                "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{sum}\"\n"
            );
        }
        std::fs::create_dir_all(ws.join("src")).expect("ws");
        let write = |name: &str, text: String| std::fs::write(ws.join(name), text).expect(name);
        let app = "name = \"app\"\nversion = \"0.1.0\"\n";
        write("src/lib.rs", String::new());
        write(
            "Cargo.toml",
            format!("[package]\n{app}edition = \"2021\"\n[dependencies]\n{depends}"),
        );
        write(
            "Cargo.lock",
            format!("version = 4\n\n[[package]]\n{app}{locked}"),
        );
        let server = RegistryServer::start(entries).expect("registry");
        let config = format!("{{\"dl\":\"{}crates\"}}", server.url());
        server.set_entry(RegistryEntry::new("/config.json", config));
        server
    }

    /// The crate folders fill the disk, at their first step or with their last
    /// one. The fetch has everything it needs by then, so it still succeeds.
    #[test]
    fn test_folders_that_fill_the_disk_do_not_fail_the_fetch() {
        for (at, last) in [("vendor.marker", false), ("vendor.parents_sync", true)] {
            let dir = xqua_test_support::scratch("fetch-fills-disk");
            let ws = dir.join("ws");
            let server = registry(&ws, &["one", "three", "two"]);
            let real = Host::real();
            let env = xqua_home::MapEnv::new()
                .with_var("XQUA_HOME", dir.join("home").to_str().expect("utf8"));
            let home = Home::resolve(&env, &real).expect("home");
            home.ensure(&real).expect("ensure");
            let args = FetchArgs {
                offline: false,
                refresh: false,
                jobs: Some(1),
                no_retain: false,
                manifest_path: Some(ws.join("Cargo.toml")),
                registry: Some(server.url()),
                progress: ProgressArg::Off,
                quiet: true,
                json: true,
            };
            let disk = Filled {
                at,
                last,
                full: AtomicBool::new(false),
            };
            let host = Host {
                fs: real.fs,
                clock: real.clock,
                fp: &disk,
            };
            let output = run(&home, &host, &args).expect("fetch");
            assert!(disk.full.load(Ordering::SeqCst), "{at} was never reached");
            assert_eq!(output.data["downloaded"], 3, "{at}");

            // With space again, the next one has only the folders to write.
            let output = run(&home, &real, &args).expect("again");
            assert_eq!(output.data["downloaded"], 0, "{at}");
            let folders = std::fs::read_dir(xqua_bridge::crates_root(&home)).expect("folders");
            assert_eq!(folders.count(), 3, "{at}");
        }
    }
}
