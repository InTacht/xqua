//! xqua: developer toolchain for the AI era.
//!
//! `xqua sim` runs deterministic simulation campaigns, `xqua upgrade` updates
//! this binary from the GitHub Releases of `InTacht/xqua`, `xqua version`
//! prints the version, and `xqua home`, `xqua doctor`, and `xqua store` manage
//! the xqua home and its content-addressed store.

use clap::{Parser, Subcommand};
use xqua_home::{Home, RealEnv};
use xqua_os::Host;

mod affected_guard;
mod agents;
mod bench;
mod build;
mod capabilities;
mod ci;
mod clean;
mod daemon;
mod doctor;
mod events;
mod evidence;
mod exec;
mod failure_output;
mod fetch;
mod fix;
mod fmt;
mod grants;
mod home;
mod init;
mod intel;
mod key;
mod laws;
mod lock;
mod lock_wait;
mod loops;
mod mcp;
mod metadata;
mod native;
mod output;
mod prove;
mod releases;
mod remote;
mod repo;
mod run;
mod server;
mod session;
mod shim;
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
    /// Seconds a blocking lock waits before exiting 2 `lock.timeout` [default: 120].
    #[arg(long, global = true, value_name = "SECS")]
    lock_timeout: Option<u64>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Update this CLI to the newest compatible release (SemVer caret rule:
    /// same major from 1.0, same 0.y below it, never a 0.0.z or a prerelease).
    ///
    /// `--version <VER>` installs that release exactly, including an older
    /// one. `VER` is `0.5.2` or `v0.5.2`. Anything that is not semver exits 2
    /// `upgrade.invalid_version`.
    Upgrade {
        /// Install the newest release even across a breaking boundary (a new
        /// major, or a new 0.y). Conflicts with `--version`.
        #[arg(long)]
        major: bool,
        /// Install this release exactly (`0.5.2` or `v0.5.2`), including a
        /// downgrade. The value is parsed as semver before any URL is built.
        #[arg(long, value_name = "VER")]
        version: Option<String>,
        /// Emit the JSON envelope.
        #[arg(long)]
        json: bool,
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
    Repo(Box<repo::RepoArgs>),
    /// Manage workspaces.
    Workspace(Box<workspace::WorkspaceArgs>),
    /// Initialize xqua workspace config, agentic MCP/rules setup, and offline index.
    Init(Box<init::InitArgs>),
    /// Manage sessions.
    Session(Box<session::SessionArgs>),
    /// Run an action through the scheduler and seal evidence.
    Run(Box<run::RunArgs>),
    /// List and run typed tasks declared in xqua.toml.
    Task(Box<task::TaskArgs>),
    /// Inspect and approve sealed evidence.
    Evidence(Box<evidence::EvidenceArgs>),
    /// Manage local Ed25519 approval signing keys.
    Key(key::KeyArgs),
    /// Replay the durable event log.
    Events(Box<events::EventsArgs>),
    /// Control the optional scheduler daemon.
    Daemon(daemon::DaemonArgs),
    /// Validate locks and fetch locked Rust, JS, Python, and Go packages.
    Fetch(Box<fetch::FetchArgs>),
    /// Serialize, check, or update Cargo.lock, and check JS, Python, and Go lockfiles.
    Lock(Box<lock::LockArgs>),
    /// Adopt an installed Rust toolchain and pin it in xqua.lock.
    Toolchain(Box<toolchain::ToolchainArgs>),
    /// Build Rust, JS, Python, or Go (`--eco <auto|rust|js|python|go|all>`), or `cargo build` (`--via cargo`).
    Build(Box<build::BridgeCliArgs>),
    /// Check Rust, JS, Python, or Go (`--eco <auto|rust|js|python|go|all>`), or `cargo check` (`--via cargo`).
    Check(Box<build::BridgeCliArgs>),
    /// Test Rust, JS, Python, or Go (`--eco <auto|rust|js|python|go|all>`), or `cargo test` (`--via cargo`).
    #[command(
        after_help = "Common forwarded test flags:\n  -p, --package <SPEC>     Test only the specified package\n  --workspace              Test all packages in the workspace\n  --exclude <SPEC>         Exclude packages from workspace testing\n  --no-fail-fast           Run all tests regardless of failure\n  --lib / --bins / --doc   Test only library, binary, or doc targets\n  --test <NAME>            Test only the specified integration test target\n  --bin <NAME>             Test only the specified binary target\n  -- <TEST_ARGS>...        Arguments passed to the test binary (e.g. --exact)"
    )]
    Test(Box<build::BridgeCliArgs>),
    /// Lint Rust, JS, Python, or Go (`--eco <auto|rust|js|python|go|all>`), or `cargo clippy` (`--via cargo`).
    Lint(Box<build::BridgeCliArgs>),
    /// Backward-compatible alias for `lint`.
    Clippy(Box<build::BridgeCliArgs>),
    /// Build one target on the native engine with crate-type or extra rustc flags, or run `cargo rustc` (`--via cargo`).
    Rustc(Box<build::BridgeCliArgs>),
    /// Apply safe machine-applicable compiler or clippy fixes transactionally.
    Fix(Box<fix::FixArgs>),
    /// Format Rust, JS, Python, or Go sources (`--eco <auto|rust|js|python|go|all>`) with toolchain and sandbox isolation.
    Fmt(Box<fmt::FmtArgs>),
    /// Build one workspace binary on the native engine and execute it.
    Exec(Box<exec::ExecArgs>),
    /// Build and run Rust benchmarks (`[[bench]]`) or profile the dev inner loop (`xqua bench loop`).
    Bench(Box<bench::BenchArgs>),
    /// Build and run the workspace `xtask` binary (`xqua exec -p xtask --bin xtask`).
    Xtask(Box<exec::XtaskArgs>),
    /// Deterministic offline Rust, JS, Python, and Go code intelligence and impact analysis.
    Intel(Box<intel::IntelArgs>),
    /// Run the synchronous stdio MCP server (JSON-RPC 2.0 over stdin/stdout).
    Mcp(mcp::McpArgs),
    /// Manage content-addressed loop packs under `<home>/loops/`.
    Loops(Box<loops::LoopsArgs>),
    /// Emit Cargo-compatible metadata JSON natively without invoking `cargo`.
    Metadata(Box<metadata::MetadataArgs>),
    /// Project canonical loop skills, agents, and rules into a workspace.
    Agents(Box<agents::AgentsArgs>),
    /// Manage remote CAS status, probes, pushes, and pulls.
    Remote(Box<remote::RemoteArgs>),
    /// Run the self-hostable HTTP/1.1 or `--stdio` remote CAS server.
    Server(Box<server::ServerArgs>),
    /// Install, uninstall, or inspect the transparent `cargo` multi-call shim.
    Shim(Box<shim::ShimArgs>),
    /// Unified fuzz, DST simulation, and Lean 4 / Rust formal verification (`xqua prove`).
    Prove(Box<prove::ProveArgs>),
    /// Read-only law verification, check-mutation/taint sentinels, and autoresearch metric loops.
    Laws(Box<laws::LawsArgs>),
    /// Static polyglot capability checking and runtime capability profile inspection.
    Capabilities(Box<capabilities::CapabilitiesArgs>),
    /// Run the compound CI verification pipeline (lock, fmt, clippy, test, and laws).
    Ci(Box<ci::CiArgs>),
    /// Deterministic campaign runner (`xqua sim --suite qa|integration|security|all`).
    ///
    /// Compiled in by the default `sim` feature. Flags override `xqua.config.json`
    /// `sim` defaults. Exit 0 pass, 1 campaign or determinism failure, 2 preflight.
    #[cfg(feature = "sim")]
    Sim(Box<xqua_sim::cli::SimArgs>),
}

const XQUA_SHIM_BINARY_MARKER: &[u8] = b"XQUA_MULTICALL_SHIM_V1_SENTINEL";

/// The arguments of `argv` if it is an `xqua exec` command line.
fn exec_args(argv: &[String]) -> std::result::Result<Option<exec::ExecArgs>, clap::Error> {
    Ok(match Cli::try_parse_from(argv)?.cmd {
        Cmd::Exec(args) => Some(*args),
        _ => None,
    })
}

fn main() -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        const WINDOWS_MAIN_STACK_BYTES: usize = 8 * 1024 * 1024;
        return std::thread::Builder::new()
            .name("main".to_string())
            .stack_size(WINDOWS_MAIN_STACK_BYTES)
            .spawn(real_main)
            .expect("spawn Windows main stack thread")
            .join()
            .unwrap_or_else(|payload| std::panic::resume_unwind(payload));
    }
    #[cfg(not(windows))]
    {
        real_main()
    }
}

fn real_main() -> anyhow::Result<()> {
    std::hint::black_box(XQUA_SHIM_BINARY_MARKER);
    // Hidden mode: this process was re-executed as an action supervisor.
    xqua_os::run_supervisor_if_requested();
    // Hidden mode: this process was re-executed as the local scheduler daemon.
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--xqua-internal-daemon")
    {
        std::process::exit(xqua_daemon::serve());
    }
    xqua_engine::cc_shim::dispatch_if_requested();
    xqua_engine::splice::dispatch_if_requested();
    lock_wait::take();
    let mut raw: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Some(arg0) = raw.first()
        && shim::is_cargo_invocation(arg0)
    {
        shim::dispatch_cargo_shim(&raw);
    }
    // Hidden mode: a task or gate started this `xqua` command natively.
    if let Err(error) = native::take_prefix(&mut raw) {
        eprintln!("xqua: {}: {}", error.code, error.message);
        std::process::exit(error.exit);
    }
    let ceiling = native::child().map(|child| child.ceiling);
    // The bridge subcommands pass their argv to cargo unchanged, including a
    // literal `--`, so they are split before clap sees them.
    if let Some(mut bridge) = build::split_argv(&raw) {
        bridge.ceiling = ceiling;
        run_bridge_cli(&bridge);
    }
    if let Some(bridge) = build::split_python_run(&raw) {
        run_bridge_cli(&bridge);
    }
    // Clap treats every parse failure as exit 2; xqua reserves 2 for operational
    // failures, so usage errors exit 1 while help and version exit 0.
    let cli = match Cli::try_parse_from(&raw) {
        Ok(cli) => cli,
        Err(error) => {
            let code = if error.use_stderr() { 1 } else { 0 };
            let _ = error.print();
            std::process::exit(code);
        }
    };
    lock_wait::set_explicit(cli.lock_timeout);
    let lock_timeout = cli.lock_timeout.unwrap_or(lock_wait::DEFAULT_SECS);
    let timeout_ns = lock_timeout.saturating_mul(1_000_000_000);
    match cli.cmd {
        Cmd::Upgrade {
            major,
            version,
            json,
        } => {
            output::finish("upgrade", json, upgrade::run(major, version.as_deref()));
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
        Cmd::Init(args) => {
            let json = args.json();
            let command = args.command();
            let exit = {
                let host = Host::real();
                let result =
                    open_home(&host, timeout_ns).and_then(|home| init::run(&home, &host, &args));
                match result {
                    Ok(init::InitResult::Exit { data, human, exit }) => {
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
                        } else {
                            if !human.is_empty() {
                                eprintln!("{human}");
                            }
                            print_why_rerun(&data);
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
        Cmd::Key(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| key::run(&home, &host, &args));
            output::finish(command, json, result);
            Ok(())
        }
        Cmd::Events(args) => {
            let json = args.json;
            let follow = args.follow;
            let host = Host::real();
            let result = resolve_home(&host, timeout_ns).and_then(|home| {
                if home.root().exists() {
                    let deadline = Some(host.clock.mono_ns().saturating_add(timeout_ns));
                    home.ensure_with(&host, deadline, Some(&xqua_record::JournalUpgrade))?;
                }
                events::run(&home, &host, &args)
            });
            if follow && result.is_ok() {
                return Ok(());
            }
            output::finish("events", json, result);
            Ok(())
        }
        Cmd::Daemon(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result = match &args.cmd {
                daemon::DaemonCmd::Stop { .. } | daemon::DaemonCmd::Status { .. } => {
                    resolve_home(&host, timeout_ns)
                        .and_then(|home| daemon::run(&home, &host, &args))
                }
                daemon::DaemonCmd::Ensure { .. } | daemon::DaemonCmd::Start { .. } => {
                    open_home(&host, timeout_ns).and_then(|home| daemon::run(&home, &host, &args))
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
        Cmd::Build(_)
        | Cmd::Check(_)
        | Cmd::Test(_)
        | Cmd::Lint(_)
        | Cmd::Clippy(_)
        | Cmd::Rustc(_) => {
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
        Cmd::Fmt(mut args) => {
            args.ceiling = ceiling;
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
        Cmd::Exec(mut args) => {
            args.ceiling = ceiling;
            let json = args.json;
            let exit = {
                let host = Host::real();
                let result =
                    open_home(&host, timeout_ns).and_then(|home| exec::run(&home, &host, &args));
                match result {
                    Ok((data, exit)) => {
                        native::report_own_loopback(&host, &data);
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
        Cmd::Bench(mut args) => {
            args.ceiling = ceiling;
            let json = args.json();
            let command = args.command();
            let exit = {
                let host = Host::real();
                let result =
                    open_home(&host, timeout_ns).and_then(|home| bench::run(&home, &host, &args));
                match result {
                    Ok((data, human, exit)) => {
                        if json {
                            output::print_data(command, exit == 0, data);
                        } else if !human.is_empty() {
                            println!("{human}");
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
            let code = mcp::run(&args, lock_timeout);
            if code == 0 {
                Ok(())
            } else {
                std::process::exit(code);
            }
        }
        Cmd::Metadata(args) => {
            let json = args.json;
            let no_deps = args.no_deps;
            let host = Host::real();
            let result = metadata::validate_args(&args)
                .and_then(|()| {
                    if no_deps {
                        resolve_home(&host, timeout_ns)
                    } else {
                        open_home(&host, timeout_ns)
                    }
                })
                .and_then(|home| metadata::run(&home, &host, &args));
            if json {
                output::finish(
                    "metadata",
                    true,
                    result.map(|meta| {
                        output::Output::new(
                            serde_json::to_value(meta).expect("encode metadata"),
                            String::new(),
                        )
                    }),
                );
            } else {
                match result {
                    Ok(meta) => {
                        println!("{}", serde_json::to_string(&meta).expect("encode metadata"));
                    }
                    Err(error) => {
                        eprintln!("xqua: {}: {}", error.code, error.message);
                        std::process::exit(error.exit);
                    }
                }
            }
            Ok(())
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
        Cmd::Remote(args) => {
            let json = args.json();
            let command = args.command();
            let exit = {
                let host = Host::real();
                let result =
                    open_home(&host, timeout_ns).and_then(|home| remote::run(&home, &host, &args));
                match result {
                    Ok(remote::RemoteResult::Output(output)) => {
                        output::finish(command, json, Ok(output));
                        return Ok(());
                    }
                    Ok(remote::RemoteResult::Exit { data, human, exit }) => {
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
        Cmd::Server(args) => {
            let json = args.json;
            let host = Host::real();
            if let Err(error) = server::run(&host, &args, timeout_ns) {
                output::finish("server", json, Err(error));
            }
            Ok(())
        }
        Cmd::Shim(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result = match &args.cmd {
                shim::ShimCmd::Status { .. } => {
                    resolve_home(&host, timeout_ns).and_then(|home| shim::run(&home, &host, &args))
                }
                shim::ShimCmd::Install { .. } | shim::ShimCmd::Uninstall { .. } => {
                    open_home(&host, timeout_ns).and_then(|home| shim::run(&home, &host, &args))
                }
            };
            output::finish(command, json, result);
            Ok(())
        }
        Cmd::Prove(args) => {
            let json = args.json;
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| prove::run(&home, &host, &args));
            match result {
                Ok(out) => {
                    if json {
                        output::print_data("prove", out.exit == 0, out.data);
                    } else if !out.human.is_empty() {
                        if out.exit == 0 {
                            println!("{}", out.human);
                        } else {
                            eprintln!("{}", out.human);
                        }
                    }
                    if out.exit == 0 {
                        Ok(())
                    } else {
                        std::process::exit(out.exit);
                    }
                }
                Err(error) => {
                    output::finish("prove", json, Err(error));
                    Ok(())
                }
            }
        }
        Cmd::Laws(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result =
                open_home(&host, timeout_ns).and_then(|home| laws::run(&home, &host, &args));
            match result {
                Ok(out) => {
                    if json {
                        output::print_data(command, out.exit == 0, out.data);
                    } else if !out.human.is_empty() {
                        if out.exit == 0 {
                            println!("{}", out.human);
                        } else {
                            eprintln!("{}", out.human);
                        }
                    }
                    if out.exit == 0 {
                        Ok(())
                    } else {
                        std::process::exit(out.exit);
                    }
                }
                Err(error) => {
                    output::finish(command, json, Err(error));
                    Ok(())
                }
            }
        }
        Cmd::Capabilities(args) => {
            let json = args.json();
            let command = args.command();
            let host = Host::real();
            let result = open_home(&host, timeout_ns)
                .and_then(|home| capabilities::run(&home, &host, &args));
            match result {
                Ok(out) => {
                    if json {
                        output::print_data(command, out.exit == 0, out.data);
                    } else if !out.human.is_empty() {
                        if out.exit == 0 {
                            println!("{}", out.human);
                        } else {
                            eprintln!("{}", out.human);
                        }
                    }
                    if out.exit == 0 {
                        Ok(())
                    } else {
                        std::process::exit(out.exit);
                    }
                }
                Err(error) => {
                    output::finish(command, json, Err(error));
                    Ok(())
                }
            }
        }
        Cmd::Ci(mut args) => {
            args.ceiling = ceiling;
            let json = args.json;
            let exit = {
                let host = Host::real();
                let result =
                    open_home(&host, timeout_ns).and_then(|home| ci::run(&home, &host, &args));
                match result {
                    Ok(out) => {
                        if json {
                            output::print_data("ci", out.exit == 0, out.data);
                        } else if !out.human.is_empty() {
                            if out.exit == 0 {
                                println!("{}", out.human);
                            } else {
                                eprintln!("{}", out.human);
                            }
                        }
                        out.exit
                    }
                    Err(error) => {
                        output::finish("ci", json, Err(error));
                        return Ok(());
                    }
                }
            };
            drop(args);
            std::process::exit(exit);
        }
        #[cfg(feature = "sim")]
        Cmd::Sim(args) => {
            let raw_argv: Vec<String> = raw
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            let host = Host::real();
            let started_at = host.clock.wall_ms();
            let outcome = xqua_sim::cli::execute_with_report(*args);
            let ended_at = host.clock.wall_ms();
            if outcome.check_determinism
                && !outcome.suites.is_empty()
                && std::env::var_os(xqua_build::IN_ACTION_ENV).is_none()
                && let Err(error) =
                    seal_sim_evidence(&host, timeout_ns, &raw_argv, &outcome, started_at, ended_at)
            {
                output::finish("sim", false, Err(error));
            }
            if outcome.exit == 0 {
                Ok(())
            } else {
                std::process::exit(outcome.exit);
            }
        }
    }
}

fn run_bridge_cli(bridge: &build::BridgeCli) -> ! {
    lock_wait::set_explicit(bridge.lock_timeout);
    let timeout_ns = bridge
        .lock_timeout
        .unwrap_or(lock_wait::DEFAULT_SECS)
        .saturating_mul(1_000_000_000);
    let host = Host::real();
    let command = bridge.argv.get(1).cloned().unwrap_or_default();
    let result =
        open_home(&host, timeout_ns).and_then(|home| build::run_bridge(&home, &host, bridge));
    match result {
        Ok((mut data, exit)) => {
            native::report_own_loopback(&host, &data);
            if bridge.json {
                failure_output::shorten_failed_test(&mut data);
                output::print_data(&command, exit == 0, data);
            } else {
                print_bridge_human_summary(bridge, &data, exit);
            }
            std::process::exit(exit);
        }
        Err(error) => {
            output::finish(&command, bridge.json, Err(error));
            std::process::exit(1);
        }
    }
}

pub(crate) fn print_bridge_human_summary(
    bridge: &build::BridgeCli,
    data: &serde_json::Value,
    exit: i32,
) {
    let command = bridge.argv.get(1).map(String::as_str).unwrap_or("");
    if data["affected_empty"] == true {
        // Printed with `--quiet` too: exit 0 alone would look like a tested change.
        eprintln!(
            "affected: {} files changed, no test selected",
            data["changed_files"]
        );
        print_why_rerun(data);
    } else if data
        .get("affected")
        .and_then(|a| a.get("skipped_all"))
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        let quiet = build::is_quiet_argv(&bridge.argv);
        if !(quiet && exit == 0) {
            eprintln!("affected: 0 targets (nothing to {command})");
            print_why_rerun(data);
        }
    } else if let Some(entries) = data.get("entries").and_then(serde_json::Value::as_array) {
        let ws_key = data
            .get("workspace_key")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if entries.is_empty() {
            println!("quarantine: 0 entries (workspace_key={ws_key})");
        } else {
            for entry in entries {
                let suite_id = entry
                    .get("suite_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let state = entry
                    .get("state")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let pinned = entry
                    .get("pinned")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let flake_count = entry
                    .get("flake_count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let reason = entry
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("-");
                println!(
                    "{suite_id} state={state} pinned={pinned} flake_count={flake_count} reason={reason}"
                );
            }
        }
    } else if let Some(cleared) = data.get("cleared").and_then(serde_json::Value::as_array) {
        let target = data
            .get("target")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let cleared_names: Vec<&str> = cleared
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        let pinned_names: Vec<&str> = data
            .get("pinned_unchanged")
            .and_then(serde_json::Value::as_array)
            .map(|arr| arr.iter().filter_map(serde_json::Value::as_str).collect())
            .unwrap_or_default();
        let cleared_str = if cleared_names.is_empty() {
            "none".to_string()
        } else {
            cleared_names.join(",")
        };
        let pinned_str = if pinned_names.is_empty() {
            "none".to_string()
        } else {
            pinned_names.join(",")
        };
        println!(
            "quarantine-clear target={target} cleared={cleared_str} pinned_unchanged={pinned_str}"
        );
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
            print_why_rerun(data);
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
                let suites_replayed = tests
                    .get("suites_replayed")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let suites_pruned = tests
                    .get("suites_pruned")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let suites_quarantined = tests
                    .get("suites_quarantined")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let suites_cancelled = tests
                    .get("suites_cancelled")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if no_run {
                    eprintln!("tests: no-run (0 suites executed)");
                } else {
                    let mut line = format!(
                        "tests: suites={suites} passed={passed} failed={failed} ignored={ignored} doctests={doc_passed}/{}",
                        doc_passed + doc_failed
                    );
                    if suites_replayed > 0 {
                        line.push_str(&format!(" replayed={suites_replayed}"));
                    }
                    if suites_pruned > 0 {
                        line.push_str(&format!(" pruned={suites_pruned}"));
                    }
                    if suites_quarantined > 0 {
                        line.push_str(&format!(" quarantined={suites_quarantined}"));
                    }
                    if suites_cancelled > 0 {
                        line.push_str(&format!(" cancelled={suites_cancelled}"));
                    }
                    eprintln!("{line}");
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
}

fn print_why_rerun(data: &serde_json::Value) {
    let Some(entries) = data.get("why_rerun").and_then(serde_json::Value::as_array) else {
        return;
    };
    for entry in entries {
        let unit = entry
            .get("unit")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let reason = entry
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let details: Vec<&str> = entry
            .get("details")
            .and_then(serde_json::Value::as_array)
            .map(|items| items.iter().filter_map(serde_json::Value::as_str).collect())
            .unwrap_or_default();
        let shared_hit = entry
            .get("shared_hit")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let suffix = if shared_hit { " [shared hit]" } else { "" };
        if details.is_empty() {
            eprintln!("why-rerun: {unit}: {reason}{suffix}");
        } else {
            eprintln!(
                "why-rerun: {unit}: {reason} ({}){suffix}",
                details.join(", ")
            );
        }
    }
}

pub(crate) fn resolve_home(host: &Host<'_>, timeout_ns: u64) -> xqua_os::Result<Home> {
    let deadline = Some(host.clock.mono_ns().saturating_add(timeout_ns));
    Ok(Home::resolve(&RealEnv, host)?
        .with_lock_deadline(deadline)
        .with_lock_timeout(Some(timeout_ns))
        .with_checkout_wait(lock_wait::checkout_wait_ns()))
}

pub(crate) fn open_home(host: &Host<'_>, timeout_ns: u64) -> xqua_os::Result<Home> {
    let deadline = Some(host.clock.mono_ns().saturating_add(timeout_ns));
    let home = resolve_home(host, timeout_ns)?;
    home.ensure_with(host, deadline, Some(&xqua_record::JournalUpgrade))?;
    Ok(home)
}

#[cfg(feature = "sim")]
fn sim_proof_summary(outcome: &xqua_sim::SimOutcome) -> xqua_record::VerificationSummary {
    let executed: Vec<String> = outcome
        .suites
        .iter()
        .map(|suite| format!("sim:{}:check_determinism", suite.suite))
        .collect();
    let assumptions = vec![
        format!("backend:{}", outcome.backend),
        format!("seeds:{}", outcome.seeds),
        format!("ticks:{}", outcome.ticks),
        format!("nodes:{}", outcome.nodes),
    ];
    let unverified = if outcome.exit == 0 {
        Vec::new()
    } else {
        vec![format!("sim:failed_exit={}", outcome.exit)]
    };
    let mut witnesses = std::collections::BTreeMap::new();
    witnesses.insert("root_seed".to_string(), outcome.root_seed_hex.clone());
    for suite in &outcome.suites {
        witnesses.insert(
            format!("suite:{}:passed", suite.suite),
            suite.passed.to_string(),
        );
        for (seed_hex, digest) in &suite.rng_trace_digests {
            witnesses.insert(
                format!("rng_trace:{}:{seed_hex}", suite.suite),
                digest.clone(),
            );
        }
    }
    let proven = if outcome.exit == 0 {
        executed.clone()
    } else {
        Vec::new()
    };
    let assumed = assumptions.clone();
    let witness_digest = xqua_cas::canonical_json(&witnesses).ok().map(|bytes| {
        xqua_cas::hash::hex_encode(&xqua_cas::hash::hash_bytes("xqua/sim-witness/v1", &bytes))
    });
    let toolchain = Some(format!("xqua-sim:{}", outcome.backend));
    xqua_record::VerificationSummary {
        executed,
        replayed_verified: Vec::new(),
        assumptions,
        unverified,
        witnesses,
        proven,
        assumed,
        witness_digest,
        toolchain,
    }
}

#[cfg(feature = "sim")]
fn seal_sim_evidence(
    host: &Host<'_>,
    timeout_ns: u64,
    raw_argv: &[String],
    outcome: &xqua_sim::SimOutcome,
    started_at: u64,
    ended_at: u64,
) -> xqua_os::Result<()> {
    let explicit_home = std::env::var_os("XQUA_HOME").is_some();
    let home = if explicit_home {
        open_home(host, timeout_ns)?
    } else {
        let Ok(resolved) = resolve_home(host, timeout_ns) else {
            return Ok(());
        };
        if host.fs.metadata(resolved.root()).is_err() {
            return Ok(());
        }
        let deadline = Some(host.clock.mono_ns().saturating_add(timeout_ns));
        if resolved
            .ensure_with(host, deadline, Some(&xqua_record::JournalUpgrade))
            .is_err()
        {
            return Ok(());
        }
        resolved
    };

    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let body = xqua_record::EvidenceBody {
        v: 1,
        kind: "action".to_string(),
        actor: xqua_record::Actor {
            user: std::env::var("USER").unwrap_or_else(|_| "unknown".to_string()),
            session: String::new(),
            role: "sim".to_string(),
            tool: "xqua".to_string(),
        },
        subject: xqua_record::Subject::default(),
        command: xqua_record::CommandSpec {
            tool: "xqua".to_string(),
            argv: raw_argv.to_vec(),
            cwd,
        },
        inputs: serde_json::json!({
            "backend": outcome.backend,
            "nodes": outcome.nodes,
            "root_seed": outcome.root_seed_hex,
            "seeds": outcome.seeds,
            "ticks": outcome.ticks,
        }),
        outputs: serde_json::json!({
            "passed": outcome.exit == 0,
            "suites": outcome.suites.iter().map(|s| &s.suite).collect::<Vec<_>>(),
        }),
        exit: outcome.exit,
        started_at,
        ended_at,
        body: serde_json::json!({
            "check_determinism": true,
            "sim": true,
        }),
        proof: Some(sim_proof_summary(outcome)),
    };

    if explicit_home {
        xqua_record::EvidenceLog::new(&home, host).append(body)?;
    } else {
        let _ = xqua_record::EvidenceLog::new(&home, host).append(body);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Cmd;

    #[test]
    fn cmd_enum_stays_compact_for_windows_stack() {
        let size = std::mem::size_of::<Cmd>();
        assert!(
            size <= 256,
            "Cmd enum grew to {size} bytes; box large variants to stay within Windows main stack"
        );
    }
}
