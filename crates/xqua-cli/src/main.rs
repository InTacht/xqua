//! xqua: developer toolchain for the AI era.
//!
//! `xqua sim` runs deterministic simulation campaigns, `xqua upgrade` updates
//! this binary from the GitHub Releases of `InTacht/xqua`, `xqua version`
//! prints the version, and `xqua home`, `xqua doctor`, and `xqua store` manage
//! the xqua home and its content-addressed store.

use clap::{Parser, Subcommand};
use xqua_home::{Home, RealEnv};
use xqua_os::Host;

mod agents;
mod build;
mod clean;
mod daemon;
mod doctor;
mod events;
mod evidence;
mod exec;
mod fetch;
mod fix;
mod fmt;
mod home;
mod intel;
mod lock;
mod loops;
mod mcp;
mod output;
mod releases;
mod repo;
mod run;
mod session;
mod store;
mod task;
mod toolchain;
mod upgrade;
mod workspace;

#[derive(Parser)]
#[command(
    name = "xqua",
    version,
    about = "xqua: developer toolchain for the AI era."
)]
struct Cli {
    /// Seconds a blocking lock waits before exiting 2 `lock.timeout`.
    #[arg(long, global = true, default_value_t = 120, value_name = "SECS")]
    lock_timeout: u64,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Update this CLI to the newest compatible release (SemVer caret rule:
    /// same major from 1.0, same 0.y below it, never a 0.0.z or a prerelease).
    Upgrade {
        /// Install the newest release even across a breaking boundary (a new
        /// major, or a new 0.y).
        #[arg(long)]
        major: bool,
    },
    /// Print this CLI's version.
    Version,
    /// Print the resolved home.
    Home(home::HomeArgs),
    /// Check home health and report.
    Doctor(doctor::DoctorArgs),
    /// Manage the content-addressed store.
    Store(store::StoreArgs),
    /// Clean workspace or home build caches.
    Clean(clean::CleanArgs),
    /// Manage bare repository stores.
    Repo(repo::RepoArgs),
    /// Manage workspaces.
    Workspace(workspace::WorkspaceArgs),
    /// Manage sessions.
    Session(session::SessionArgs),
    /// Run an action through the scheduler and seal evidence.
    Run(run::RunArgs),
    /// List and run typed tasks declared in xqua.toml.
    Task(task::TaskArgs),
    /// Inspect and approve sealed evidence.
    Evidence(evidence::EvidenceArgs),
    /// Replay the durable event log.
    Events(events::EventsArgs),
    /// Control the optional scheduler daemon.
    Daemon(daemon::DaemonArgs),
    /// Validate the lock and fetch every locked registry crate.
    Fetch(fetch::FetchArgs),
    /// Serialize, check, or update Cargo.lock.
    Lock(lock::LockArgs),
    /// Adopt an installed Rust toolchain and pin it in xqua.lock.
    Toolchain(toolchain::ToolchainArgs),
    /// Build on the native engine, or run `cargo build` as one action (`--via cargo`).
    Build(build::BridgeCliArgs),
    /// Check on the native engine, or run `cargo check` as one action (`--via cargo`).
    Check(build::BridgeCliArgs),
    /// Run tests on the native engine or `cargo test` (`--via cargo`).
    Test(build::BridgeCliArgs),
    /// Lint on the native engine via `clippy-driver`, or run `cargo clippy` (`--via cargo`).
    Clippy(build::BridgeCliArgs),
    /// Apply safe machine-applicable compiler or clippy fixes transactionally.
    Fix(fix::FixArgs),
    /// Format Rust sources via `cargo fmt` with toolchain and Landlock isolation.
    Fmt(fmt::FmtArgs),
    /// Build one workspace binary on the native engine and execute it.
    Exec(exec::ExecArgs),
    /// Build and run the workspace `xtask` binary (`xqua exec -p xtask --bin xtask`).
    Xtask(exec::XtaskArgs),
    /// Deterministic offline Rust code intelligence and impact analysis.
    Intel(intel::IntelArgs),
    /// Run the synchronous stdio MCP server (JSON-RPC 2.0 over stdin/stdout).
    Mcp(mcp::McpArgs),
    /// Manage content-addressed loop packs under `<home>/loops/`.
    Loops(loops::LoopsArgs),
    /// Project canonical loop skills, agents, and rules into a workspace.
    Agents(agents::AgentsArgs),
    /// Deterministic campaign runner (`xqua sim --suite qa|integration|security|all`).
    ///
    /// Compiled in by the default `sim` feature. Flags override `xqua.config.json`
    /// `sim` defaults. Exit 0 pass, 1 campaign or determinism failure, 2 preflight.
    #[cfg(feature = "sim")]
    Sim(xqua_sim::cli::SimArgs),
}

fn main() -> anyhow::Result<()> {
    // Hidden mode: this process was re-executed as an action supervisor.
    xqua_os::run_supervisor_if_requested();
    // The bridge subcommands pass their argv to cargo unchanged, including a
    // literal `--`, so they are split before clap sees them.
    let raw: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Some(bridge) = build::split_argv(&raw) {
        run_bridge_cli(&bridge);
    }
    // Clap treats every parse failure as exit 2; xqua reserves 2 for operational
    // failures, so usage errors exit 1 while help and version exit 0.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let code = if error.use_stderr() { 1 } else { 0 };
            let _ = error.print();
            std::process::exit(code);
        }
    };
    let timeout_ns = cli.lock_timeout.saturating_mul(1_000_000_000);
    match cli.cmd {
        Cmd::Upgrade { major } => {
            if let Err(error) = upgrade::run(major) {
                eprintln!("xqua: {}: {}", error.code, error.message);
                std::process::exit(error.exit);
            }
            Ok(())
        }
        Cmd::Version => {
            println!("xqua {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Cmd::Home(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result = home::run(&host, &args);
            output::finish(command, json, result);
            Ok(())
        }
        Cmd::Doctor(args) => {
            let json = args.json;
            let host = Host::real();
            let result = doctor::run(&host, &args, timeout_ns);
            output::finish("doctor", json, result);
            Ok(())
        }
        Cmd::Store(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| store::run(&home, &host, &args));
            output::finish(command, json, result);
            Ok(())
        }
        Cmd::Clean(args) => {
            let json = args.json;
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| clean::run(&home, &host, &args));
            output::finish("clean", json, result);
            Ok(())
        }
        Cmd::Repo(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| repo::run(&home, &host, &args));
            output::finish(command, json, result);
            Ok(())
        }
        Cmd::Workspace(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| workspace::run(&home, &host, &args));
            output::finish(command, json, result);
            Ok(())
        }
        Cmd::Session(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| session::run(&home, &host, &args));
            output::finish(command, json, result);
            Ok(())
        }
        Cmd::Run(args) => {
            let json = args.json;
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| run::run(&home, &host, &args));
            match result {
                Ok(result) => {
                    let exit = result.exit_code();
                    if json {
                        output::print_data("run", exit == 0, run::result_value(&result));
                    } else {
                        eprintln!("{}", run::human_summary(&result));
                    }
                    std::process::exit(exit);
                }
                Err(error) => {
                    output::finish("run", json, Err(error));
                    Ok(())
                }
            }
        }
        Cmd::Task(args) => {
            let json = args.json();
            let command = args.command();
            let exit = {
                let host = Host::real();
                let result =
                    open_home(&host, timeout_ns).and_then(|home| task::run(&home, &host, &args));
                match result {
                    Ok(task::TaskRunOutput::List(output)) => {
                        output::finish(command, json, Ok(output));
                        return Ok(());
                    }
                    Ok(task::TaskRunOutput::Run { data, human, exit }) => {
                        if json {
                            output::print_data(command, exit == 0, data);
                        } else if !human.is_empty() {
                            eprintln!("{human}");
                        }
                        exit
                    }
                    Err(error) => {
                        output::finish(command, json, Err(error));
                        return Ok(());
                    }
                }
            };
            drop(args);
            std::process::exit(exit);
        }
        Cmd::Evidence(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| evidence::run(&home, &host, &args));
            output::finish(command, json, result);
            Ok(())
        }
        Cmd::Events(args) => {
            let json = args.json;
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| events::run(&home, &host, &args));
            output::finish("events", json, result);
            Ok(())
        }
        Cmd::Daemon(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result = match &args.cmd {
                daemon::DaemonCmd::Stop { .. } | daemon::DaemonCmd::Status { .. } => {
                    resolve_home(&host, timeout_ns).and_then(|home| daemon::run(&home, &args))
                }
                daemon::DaemonCmd::Ensure { .. } | daemon::DaemonCmd::Start { .. } => {
                    open_home(&host, timeout_ns).and_then(|home| daemon::run(&home, &args))
                }
            };
            output::finish(command, json, result);
            Ok(())
        }
        Cmd::Fetch(args) => {
            let json = args.json;
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| fetch::run(&home, &host, &args));
            output::finish("fetch", json, result);
            Ok(())
        }
        Cmd::Lock(args) => {
            let json = args.json;
            let exit = {
                let host = Host::real();
                let result =
                    open_home(&host, timeout_ns).and_then(|home| lock::run(&home, &host, &args));
                match result {
                    Ok(lock::LockResult::Output(output)) => {
                        output::finish("lock", json, Ok(output));
                        return Ok(());
                    }
                    Ok(lock::LockResult::Exit { data, human, exit }) => {
                        if json {
                            output::print_data("lock", exit == 0, data);
                        } else if !human.is_empty() {
                            println!("{human}");
                        }
                        exit
                    }
                    Err(error) => {
                        output::finish("lock", json, Err(error));
                        return Ok(());
                    }
                }
            };
            drop(args);
            std::process::exit(exit);
        }
        Cmd::Toolchain(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| toolchain::run(&home, &host, &args));
            output::finish(command, json, result);
            Ok(())
        }
        Cmd::Build(_) | Cmd::Check(_) | Cmd::Test(_) | Cmd::Clippy(_) => {
            // Reached only for forms `split_argv` hands back, such as a
            // non-UTF-8 argument.
            output::finish(
                "build",
                false,
                Err(xqua_os::Error::operational(
                    "conformance.unsupported",
                    "the native engine and --via cargo take UTF-8 arguments only",
                )),
            );
            Ok(())
        }
        Cmd::Fix(args) => {
            let json = args.json;
            let exit = {
                let host = Host::real();
                let result =
                    open_home(&host, timeout_ns).and_then(|home| fix::run(&home, &host, &args));
                match result {
                    Ok((data, exit)) => {
                        if json {
                            output::print_data("fix", exit == 0, data);
                        } else {
                            fix::print_human_summary(&data);
                        }
                        exit
                    }
                    Err(error) => {
                        output::finish("fix", json, Err(error));
                        return Ok(());
                    }
                }
            };
            drop(args);
            std::process::exit(exit);
        }
        Cmd::Fmt(args) => {
            let json = args.json;
            let exit = {
                let host = Host::real();
                let result =
                    open_home(&host, timeout_ns).and_then(|home| fmt::run(&home, &host, &args));
                match result {
                    Ok((data, exit)) => {
                        if json {
                            output::print_data("fmt", exit == 0, data);
                        }
                        exit
                    }
                    Err(error) => {
                        output::finish("fmt", json, Err(error));
                        return Ok(());
                    }
                }
            };
            drop(args);
            std::process::exit(exit);
        }
        Cmd::Exec(args) => {
            let json = args.json;
            let exit = {
                let host = Host::real();
                let result =
                    open_home(&host, timeout_ns).and_then(|home| exec::run(&home, &host, &args));
                match result {
                    Ok((data, exit)) => {
                        if json {
                            output::print_data("exec", exit == 0, data);
                        }
                        exit
                    }
                    Err(error) => {
                        output::finish("exec", json, Err(error));
                        return Ok(());
                    }
                }
            };
            drop(args);
            std::process::exit(exit);
        }
        Cmd::Xtask(args) => {
            let json = args.json;
            let exit = {
                let exec_args = args.into_exec();
                let host = Host::real();
                let result = open_home(&host, timeout_ns)
                    .and_then(|home| exec::run(&home, &host, &exec_args));
                match result {
                    Ok((data, exit)) => {
                        if json {
                            output::print_data("xtask", exit == 0, data);
                        }
                        exit
                    }
                    Err(error) => {
                        output::finish("xtask", json, Err(error));
                        return Ok(());
                    }
                }
            };
            std::process::exit(exit);
        }
        Cmd::Intel(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| intel::run(&home, &host, &args));
            output::finish(command, json, result);
            Ok(())
        }
        Cmd::Mcp(args) => {
            let code = mcp::run(&args, cli.lock_timeout);
            if code == 0 {
                Ok(())
            } else {
                std::process::exit(code);
            }
        }
        Cmd::Loops(args) => {
            let json = args.json();
            let command = args.command();
            let exit = {
                let host = Host::real();
                let result =
                    open_home(&host, timeout_ns).and_then(|home| loops::run(&home, &host, &args));
                match result {
                    Ok(loops::LoopsResult::Output(output)) => {
                        output::finish(command, json, Ok(output));
                        return Ok(());
                    }
                    Ok(loops::LoopsResult::Exit { data, human, exit }) => {
                        if json {
                            output::print_data(command, exit == 0, data);
                        } else if !human.is_empty() {
                            if exit == 0 {
                                println!("{human}");
                            } else {
                                eprintln!("{human}");
                            }
                        }
                        exit
                    }
                    Err(error) => {
                        output::finish(command, json, Err(error));
                        return Ok(());
                    }
                }
            };
            drop(args);
            std::process::exit(exit);
        }
        Cmd::Agents(args) => {
            let json = args.json();
            let command = args.command();
            let exit = {
                let host = Host::real();
                let result =
                    open_home(&host, timeout_ns).and_then(|home| agents::run(&home, &host, &args));
                match result {
                    Ok(agents::AgentsResult::Exit { data, human, exit }) => {
                        if json {
                            output::print_data(command, exit == 0, data);
                        } else if !human.is_empty() {
                            if exit == 0 {
                                println!("{human}");
                            } else {
                                eprintln!("{human}");
                            }
                        }
                        exit
                    }
                    Err(error) => {
                        output::finish(command, json, Err(error));
                        return Ok(());
                    }
                }
            };
            drop(args);
            std::process::exit(exit);
        }
        #[cfg(feature = "sim")]
        Cmd::Sim(args) => {
            let code = xqua_sim::cli::execute(args);
            if code == 0 {
                Ok(())
            } else {
                std::process::exit(code);
            }
        }
    }
}

fn run_bridge_cli(bridge: &build::BridgeCli) -> ! {
    let timeout_ns = bridge
        .lock_timeout
        .unwrap_or(120)
        .saturating_mul(1_000_000_000);
    let host = Host::real();
    let command = bridge.argv.get(1).cloned().unwrap_or_default();
    let result =
        open_home(&host, timeout_ns).and_then(|home| build::run_bridge(&home, &host, bridge));
    match result {
        Ok((data, exit)) => {
            if bridge.json {
                output::print_data(&command, exit == 0, data);
            } else if data
                .get("affected")
                .and_then(|a| a.get("skipped_all"))
                .and_then(serde_json::Value::as_bool)
                == Some(true)
            {
                let quiet = build::is_quiet_argv(&bridge.argv);
                if !(quiet && exit == 0) {
                    eprintln!("affected: 0 targets (nothing to {command})");
                }
            } else if data["engine"] == "native" {
                let quiet = build::is_quiet_argv(&bridge.argv);
                if !(quiet && exit == 0) {
                    eprintln!(
                        "exit={exit} enginekey={} units={} executed={} fresh={} racy={}",
                        data["enginekey"].as_str().unwrap_or(""),
                        data["units"],
                        data["executed"],
                        data["fresh"],
                        data["racy"]
                    );
                    if let Some(tests) = data.get("tests").and_then(serde_json::Value::as_object) {
                        let suites = tests.get("suites").and_then(|v| v.as_u64()).unwrap_or(0);
                        let passed = tests.get("passed").and_then(|v| v.as_u64()).unwrap_or(0);
                        let failed = tests.get("failed").and_then(|v| v.as_u64()).unwrap_or(0);
                        let ignored = tests.get("ignored").and_then(|v| v.as_u64()).unwrap_or(0);
                        let doc_passed = tests
                            .get("doctests_passed")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        let doc_failed = tests
                            .get("doctests_failed")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        let no_run = tests
                            .get("no_run")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        if no_run {
                            eprintln!("tests: no-run (0 suites executed)");
                        } else {
                            eprintln!(
                                "tests: suites={suites} passed={passed} failed={failed} ignored={ignored} doctests={doc_passed}/{}",
                                doc_passed + doc_failed
                            );
                        }
                    }
                }
            } else {
                eprintln!(
                    "exit={exit} key={} buildkey={} vendor_id={}",
                    data["key"].as_str().unwrap_or(""),
                    data["buildkey"].as_str().unwrap_or(""),
                    data["vendor_id"].as_str().unwrap_or("")
                );
            }
            std::process::exit(exit);
        }
        Err(error) => {
            output::finish(&command, bridge.json, Err(error));
            std::process::exit(1);
        }
    }
}

fn resolve_home(host: &Host<'_>, timeout_ns: u64) -> xqua_os::Result<Home> {
    let deadline = Some(host.clock.mono_ns().saturating_add(timeout_ns));
    Ok(Home::resolve(&RealEnv, host)?
        .with_lock_deadline(deadline)
        .with_lock_timeout(Some(timeout_ns)))
}

fn open_home(host: &Host<'_>, timeout_ns: u64) -> xqua_os::Result<Home> {
    let deadline = Some(host.clock.mono_ns().saturating_add(timeout_ns));
    let home = resolve_home(host, timeout_ns)?;
    home.ensure_with(host, deadline, Some(&xqua_record::JournalUpgrade))?;
    Ok(home)
}
