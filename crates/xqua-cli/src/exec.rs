//! `xqua exec` and `xqua xtask`: build one workspace binary on the native
//! engine (Phase 1) and execute it lock-free via `Scheduler::run_ephemeral`
//! (Phase 2).

use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use clap::{Args, Parser};
use serde_json::{Value, json};
use xqua_build::{
    Budget, CancelToken, EphemeralOutcome, EphemeralRequest, EphemeralStdio, IN_ACTION_ENV,
    Scheduler, Sink, Stream,
};
use xqua_engine::NativeCeiling;
use xqua_home::Home;
use xqua_os::{Error, Host, PathGrants, ReadPatchMode, Result, SandboxMode, SandboxPolicy};

use crate::{build, fmt::TempDirGuard, grants, output::ProgressArg, run::Context};

/// `xqua exec` arguments.
#[derive(Args, Debug)]
pub struct ExecArgs {
    /// Session to build and run in; defaults to the session whose worktree
    /// contains the working directory.
    #[arg(long = "in")]
    pub in_session: Option<String>,
    /// Path to Cargo.toml.
    #[arg(long = "manifest-path", value_name = "PATH")]
    pub manifest_path: Option<PathBuf>,
    /// Directory for all generated artifacts.
    #[arg(long = "target-dir", value_name = "PATH")]
    pub target_dir: Option<PathBuf>,
    /// Package containing the binary to build and execute.
    #[arg(short = 'p', long = "package")]
    pub package: Option<String>,
    /// Binary target name to build and execute.
    #[arg(long = "bin")]
    pub bin: Option<String>,
    /// Example target name to build and execute.
    #[arg(long = "example")]
    pub example: Option<String>,
    /// Build in release mode.
    #[arg(short = 'r', long = "release")]
    pub release: bool,
    /// Space- or comma-separated features to activate.
    #[arg(short = 'F', long = "features")]
    pub features: Vec<String>,
    /// Do not activate the `default` feature.
    #[arg(long = "no-default-features")]
    pub no_default_features: bool,
    /// Activate all available features.
    #[arg(long = "all-features")]
    pub all_features: bool,
    /// Number of parallel build jobs.
    #[arg(short = 'j', long = "jobs")]
    pub jobs: Option<u32>,
    /// Sandbox mode: auto, require, or off.
    #[arg(long, value_name = "MODE")]
    pub sandbox: Option<String>,
    /// Input verification mode: auto, require, or off.
    #[arg(long = "read-patch", value_name = "MODE")]
    pub read_patch: Option<String>,
    /// Allow the binary network access outside the run. Without it, the sandbox refuses
    /// TCP, and also UDP and DNS on macOS and where Linux gives the run its own loopback.
    #[arg(long)]
    pub network: bool,
    /// Let the binary read and execute PATH. Repeatable. The build never sees it.
    #[arg(long = "ro-path", value_name = "PATH")]
    pub ro_path: Vec<OsString>,
    /// Let the binary read, write, and execute PATH. Repeatable. The build never
    /// sees it.
    #[arg(long = "rw-path", value_name = "PATH")]
    pub rw_path: Vec<OsString>,
    /// Disable the remote cache for the build.
    #[arg(long = "no-remote")]
    pub no_remote: bool,
    /// Fail if the remote cache is missing or does not answer during the build.
    #[arg(long = "remote-require")]
    pub remote_require: bool,
    /// Progress output mode: auto, plain, or off.
    #[arg(long, value_enum, default_value_t = ProgressArg::Auto)]
    pub progress: ProgressArg,
    /// Suppress progress output.
    #[arg(short = 'q', long)]
    pub quiet: bool,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
    /// Arguments passed through to the executed binary after `--`.
    #[arg(last = true, allow_hyphen_values = true, value_name = "ARG")]
    pub args: Vec<String>,
    /// The bound of a native run.
    #[arg(skip)]
    pub ceiling: Option<NativeCeiling>,
}

/// `xqua xtask` arguments: shorthand for `xqua exec -p xtask --bin xtask -- <args>...`.
#[derive(Args, Debug)]
pub struct XtaskArgs {
    /// Session to build and run in; defaults to the session whose worktree
    /// contains the working directory.
    #[arg(long = "in")]
    pub in_session: Option<String>,
    /// Build in release mode.
    #[arg(short = 'r', long = "release")]
    pub release: bool,
    /// Directory for all generated artifacts.
    #[arg(long = "target-dir", value_name = "PATH")]
    pub target_dir: Option<PathBuf>,
    /// Space- or comma-separated features to activate.
    #[arg(short = 'F', long = "features")]
    pub features: Vec<String>,
    /// Do not activate the `default` feature.
    #[arg(long = "no-default-features")]
    pub no_default_features: bool,
    /// Activate all available features.
    #[arg(long = "all-features")]
    pub all_features: bool,
    /// Number of parallel build jobs.
    #[arg(short = 'j', long = "jobs")]
    pub jobs: Option<u32>,
    /// Sandbox mode: auto, require, or off.
    #[arg(long, value_name = "MODE")]
    pub sandbox: Option<String>,
    /// Input verification mode: auto, require, or off.
    #[arg(long = "read-patch", value_name = "MODE")]
    pub read_patch: Option<String>,
    /// Allow the binary network access outside the run. Without it, the sandbox refuses
    /// TCP, and also UDP and DNS on macOS and where Linux gives the run its own loopback.
    #[arg(long)]
    pub network: bool,
    /// Progress output mode: auto, plain, or off.
    #[arg(long, value_enum, default_value_t = ProgressArg::Auto)]
    pub progress: ProgressArg,
    /// Suppress progress output.
    #[arg(short = 'q', long)]
    pub quiet: bool,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
    /// Arguments forwarded to the `xtask` binary.
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "ARG"
    )]
    pub args: Vec<String>,
}

impl XtaskArgs {
    /// Lower `xqua xtask` arguments into `ExecArgs` for `-p xtask --bin xtask`.
    pub fn into_exec(self) -> ExecArgs {
        ExecArgs {
            in_session: self.in_session,
            manifest_path: None,
            target_dir: self.target_dir,
            package: Some("xtask".to_string()),
            bin: Some("xtask".to_string()),
            example: None,
            release: self.release,
            features: self.features,
            no_default_features: self.no_default_features,
            all_features: self.all_features,
            jobs: self.jobs,
            sandbox: self.sandbox,
            read_patch: self.read_patch,
            network: self.network,
            ro_path: Vec::new(),
            rw_path: Vec::new(),
            no_remote: false,
            remote_require: false,
            progress: self.progress,
            quiet: self.quiet,
            json: self.json,
            args: self.args,
            ceiling: None,
        }
    }
}

/// `xqua exec ...` as declared by a gate.
#[derive(Parser, Debug)]
#[command(name = "xqua exec", disable_help_flag = true)]
struct GateExecCli {
    #[command(flatten)]
    args: ExecArgs,
}

/// Parse a declared gate argv of the form `xqua exec ...`; `None` for any other
/// argv. The gate entry alone owns the session, sandbox, network, and input
/// verification, so flags that would restate or override them are refused.
pub(crate) fn parse_gate_argv(argv: &[String]) -> Result<Option<ExecArgs>> {
    if !matches!(argv, [tool, sub, ..] if tool == "xqua" && sub == "exec") {
        return Ok(None);
    }
    let args = GateExecCli::try_parse_from(&argv[1..])
        .map_err(|e| Error::usage("exec.bad_args", e.to_string().trim_end().to_string()))?
        .args;
    if args.in_session.is_some()
        || args.sandbox.is_some()
        || args.read_patch.is_some()
        || args.network
        || !args.ro_path.is_empty()
        || !args.rw_path.is_empty()
        || args.no_remote
        || args.remote_require
    {
        return Err(Error::usage(
            "gate.override_forbidden",
            "a gate argv never accepts --in, --sandbox, --read-patch, --network, --ro-path, --rw-path, --no-remote, or --remote-require on xqua exec; set sandbox, network, and ro_paths on the gate",
        ));
    }
    Ok(Some(args))
}

impl ExecArgs {
    /// The engine arguments of Phase 1: build the one selected binary.
    pub(crate) fn engine_args(&self) -> Result<xqua_engine::EngineArgs> {
        let mut engine_args = xqua_engine::EngineArgs::for_exec(
            self.package.clone(),
            self.bin.clone(),
            self.example.clone(),
            self.release,
            &self.features,
            self.no_default_features,
            self.all_features,
            self.jobs,
        )?;
        engine_args.set_presentation(self.quiet, self.progress.into_mode());
        if let Some(td) = &self.target_dir {
            engine_args
                .set_target_dir(xqua_bridge::validate_target_dir_raw(&td.to_string_lossy())?);
        }
        if let Some(mp) = &self.manifest_path {
            engine_args.set_manifest_path(mp.clone());
        }
        Ok(engine_args)
    }
}

struct NullSink;

impl Sink for NullSink {
    fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
}

/// Run `xqua exec` (and lowered `xqua xtask`), returning the JSON payload and
/// process exit code.
pub fn run(home: &Home, host: &Host<'_>, args: &ExecArgs) -> Result<(Value, i32)> {
    let config = home.config(host)?;
    let cli_sandbox = match &args.sandbox {
        Some(text) => Some(SandboxMode::parse(text).ok_or_else(|| {
            Error::usage("exec.bad_sandbox", "sandbox must be auto, require, or off")
        })?),
        None => None,
    };
    let mut sandbox_mode = cli_sandbox.unwrap_or(config.build_sandbox);
    let mut network = args.network;
    if let Some(ceiling) = args.ceiling {
        sandbox_mode = ceiling.tighten(sandbox_mode);
        network &= ceiling.network;
    }

    let cli_read_patch = match &args.read_patch {
        Some(text) => Some(ReadPatchMode::parse(text).ok_or_else(|| {
            Error::usage(
                "run.bad_read_patch",
                "read-patch must be auto, require, or off",
            )
        })?),
        None => None,
    };

    let mut engine_args = args.engine_args()?;
    if let Some(mode) = cli_read_patch {
        engine_args.set_read_patch(mode);
    }
    if let Some(mode) = cli_sandbox {
        engine_args.set_sandbox_override(mode);
    }
    if let Some(ceiling) = args.ceiling {
        engine_args.set_ceiling(ceiling);
    }

    let cwd = std::env::current_dir().map_err(|e| Error::from_io("run.cwd", e))?;
    let (context, canon_mp) = build::resolve_context_for_manifest(
        home,
        host,
        args.in_session.as_deref(),
        &cwd,
        args.manifest_path.as_deref(),
    )?;
    if let Some(mp) = canon_mp {
        engine_args.set_manifest_path(mp);
    }

    let specs = grants::specs_from_flags(&args.ro_path, &args.rw_path)?;
    if !specs.is_empty() {
        if sandbox_mode == SandboxMode::Off {
            return Err(Error::usage(
                "grant.sandbox_off",
                "--ro-path and --rw-path have no meaning without a sandbox; use --sandbox auto or require",
            ));
        }
        xqua_os::predict_status(&SandboxPolicy {
            mode: sandbox_mode,
            network,
            ..SandboxPolicy::default()
        })
        .map_err(|error| Error::from_io("sandbox.unsupported", error))?;
        // A mistake must show before the build runs anything. The result is dropped:
        // the build can change what the paths lead to.
        let roots = roots_before_build(home, host, &context, &engine_args, &cwd)?;
        grants::resolve_typed(home, host, &roots, &specs)?;
    }

    // Phase 1: native build with network = false; flushes WAL barrier and drops
    // all engine locks before returning.
    let built = build::run_engine_exec(
        home,
        host,
        &context,
        &engine_args,
        args.json,
        sandbox_mode,
        &cwd,
        crate::remote::RemoteFlags {
            no_remote: args.no_remote,
            remote_require: args.remote_require,
        },
    )?;
    if built.done.run.exit != 0 {
        let exit = built.done.run.exit;
        let data = json!({
            "exit": exit,
            "phase": "build",
            "build": built.data,
        });
        return Ok((data, exit));
    }

    let root_bin = sole_bin(&built.done.run)?;
    let path_grants = if specs.is_empty() {
        None
    } else {
        let done = &built.done;
        let dirs = [done.root.clone(), done.workspace_root.clone()];
        let roots =
            grants::Roots::find(home, host, &context, &dirs)?.with_target_dir(&done.target_dir);
        grants::resolve_typed(home, host, &roots, &specs)?
    };
    let command = format!("xqua exec {}", root_bin.name);
    if let Some(path_grants) = path_grants.as_ref().filter(|_| !args.json) {
        grants::announce(&command, path_grants);
    }

    // Phase 2: lock-free execution from caller `cwd` with caller env minus
    // `XQUA_IN_ACTION`.
    let mut env: BTreeMap<String, String> = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .collect();
    #[cfg(windows)]
    env.retain(|k, _| !k.eq_ignore_ascii_case(IN_ACTION_ENV));
    #[cfg(not(windows))]
    env.remove(IN_ACTION_ENV);
    crate::lock_wait::pass_on(&mut env);
    let stdio = if args.json {
        EphemeralStdio::PipedInheritStdin
    } else {
        EphemeralStdio::InheritForeground
    };
    let store_hold = xqua_engine::hold_shared_store(home, host, None)?;
    let outcome = run_bin(
        home,
        host,
        &built.done,
        root_bin,
        BinRun {
            args: &args.args,
            cwd,
            env,
            sandbox: sandbox_mode,
            network,
            stdio,
            sink: Box::new(NullSink),
            kill_leftovers: false,
            grants: path_grants.as_ref(),
            jobs: args.jobs,
        },
    )?;
    drop(store_hold);
    let exit = outcome.outcome.exit_code();
    let note = built
        .done
        .withheld_target_dir
        .as_ref()
        .filter(|_| exit != 0 && xqua_os::is_enforced_sandbox_label(&outcome.sandbox))
        .map(ToString::to_string);
    if let Some(note) = &note {
        eprintln!("note: {note}");
    }
    let mut data = json!({
        "exit": exit,
        "phase": "exec",
        "package": root_bin.package,
        "bin": root_bin.name,
        "bin_path": root_bin.path.to_string_lossy(),
        "sandbox": outcome.sandbox,
        "network": network,
        "own_loopback": outcome.own_loopback,
        "duration_ms": outcome.duration_ms,
        "stdout": String::from_utf8_lossy(&outcome.stdout),
        "stderr": String::from_utf8_lossy(&outcome.stderr),
        "stdout_truncated": outcome.stdout_truncated,
        "stderr_truncated": outcome.stderr_truncated,
        "build": built.data,
    });
    if let Some(note) = note {
        data["note"] = json!(note);
    }
    if let Some(path_grants) = &path_grants {
        grants::warn_unenforced(&command, &outcome.sandbox);
        data["path_grants"] = grants::to_json(path_grants, &outcome.sandbox);
    }
    Ok((data, exit))
}

/// The directories that the build of `args` will use, found without running it.
fn roots_before_build(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    args: &xqua_engine::EngineArgs,
    cwd: &Path,
) -> Result<grants::Roots> {
    let cwd = build::canon_simplified(host, cwd);
    let start = args.manifest_path().and_then(Path::parent).unwrap_or(&cwd);
    let (root, _) = build::root_and_checkout(home, host, context, start)?;
    let (workspace_root, _) = xqua_eco_rust::manifest::discover_root(host, Some(start))?;
    let workspace_root = build::canon_simplified(host, &workspace_root);
    let env: BTreeMap<String, String> = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .collect();
    let cargo_home = xqua_bridge::CargoHome::from_env(&env);
    let configs = xqua_bridge::scan_for_dir(
        host,
        start,
        cargo_home.as_ref().map(xqua_bridge::CargoHome::dir),
    )?;
    let in_session = context.session.is_some();
    let target_dir = xqua_bridge::resolve_target_dir(
        host,
        &xqua_bridge::TargetDirRequest {
            cli_target_dir: args.target_dir(),
            env: xqua_bridge::TargetDirEnv::Dev(&env),
            configs: &configs,
            caller_cwd: &cwd,
            workspace_root: &workspace_root,
            ctx_root: &root,
            home_root: home.root(),
            default_home: home.default_root(),
            cargo_home: cargo_home.as_ref(),
            policy: if in_session {
                xqua_bridge::PathPolicy::ContainmentRoot
            } else {
                xqua_bridge::PathPolicy::AllowExternalDeps
            },
            in_session_or_gate: in_session,
        },
    )?;
    let dirs = [root, workspace_root];
    Ok(grants::Roots::find(home, host, context, &dirs)?.with_target_dir(target_dir.path()))
}

/// The one binary a successful Phase 1 build selected.
pub(crate) fn sole_bin(run: &xqua_engine::EngineRun) -> Result<&xqua_engine::RootBin> {
    match run.uplifted_bins.as_slice() {
        [only] => Ok(only),
        [] => Err(Error::operational(
            "exec.no_bin",
            "build succeeded but produced no uplifted binary to execute",
        )),
        many => {
            let names: Vec<String> = many
                .iter()
                .map(|bin| format!("{}:{}", bin.package, bin.name))
                .collect();
            Err(Error::operational(
                "exec.ambiguous_bin",
                format!(
                    "build selected multiple binaries ({}); pass -p/--package, --bin, or --example",
                    names.join(", ")
                ),
            ))
        }
    }
}

/// How Phase 2 runs the built binary.
pub(crate) struct BinRun<'a> {
    /// Arguments after the program name.
    pub(crate) args: &'a [String],
    /// Working directory.
    pub(crate) cwd: PathBuf,
    /// Base environment; the `CARGO_*` identity and `TMPDIR` are added.
    pub(crate) env: BTreeMap<String, String>,
    /// OS sandbox mode of this run.
    pub(crate) sandbox: SandboxMode,
    /// Allow TCP bind and connect.
    pub(crate) network: bool,
    /// Standard I/O wiring.
    pub(crate) stdio: EphemeralStdio,
    /// Live output consumer.
    pub(crate) sink: Box<dyn Sink>,
    /// Kill background children once the binary exits.
    pub(crate) kill_leftovers: bool,
    /// Paths that the user opened to the binary.
    pub(crate) grants: Option<&'a PathGrants>,
    /// Optional explicit `-j` job count for budget env export.
    pub(crate) jobs: Option<u32>,
}

/// Phase 2: run the built binary lock-free and uncached.
pub(crate) fn run_bin(
    home: &Home,
    host: &Host<'_>,
    done: &build::EngineDone,
    bin: &xqua_engine::RootBin,
    run: BinRun<'_>,
) -> Result<EphemeralOutcome> {
    let config = home.config(host)?;
    let mut env = run.env;
    xqua_os::env_upsert(
        &mut env,
        "CARGO_MANIFEST_DIR",
        bin.manifest_dir.to_string_lossy().into_owned(),
    );
    xqua_os::env_upsert(&mut env, "CARGO_PKG_NAME", bin.package.clone());
    xqua_os::env_upsert(&mut env, "CARGO_BIN_NAME", bin.name.clone());

    let (scratch, sandbox) = if run.sandbox == SandboxMode::Off {
        (None, None)
    } else {
        let guard = TempDirGuard::new(home, host)?;
        let tmp = guard.path().to_string_lossy().into_owned();
        #[cfg(windows)]
        {
            xqua_os::env_upsert(&mut env, "TEMP", tmp.clone());
            xqua_os::env_upsert(&mut env, "TMP", tmp.clone());
        }
        xqua_os::env_upsert(&mut env, "TMPDIR", tmp);
        let mut policy = exec_sandbox(
            &done.root,
            &done.workspace_root,
            &bin.path,
            match done.withheld_target_dir {
                Some(_) => TargetGrant::Program(&bin.path),
                None => TargetGrant::Dir(&done.target_dir),
            },
            &build::canon_simplified(host, &run.cwd),
            guard.path(),
            &done.run.rustc,
            run.sandbox,
            run.network,
        );
        allow_managed_js_toolchains_ro(home, host, &mut policy);
        (Some(guard), Some(policy))
    };

    let mut argv = Vec::with_capacity(1 + run.args.len());
    argv.push(bin.path.to_string_lossy().into_owned());
    argv.extend(run.args.iter().cloned());

    // Phase 1 installed the global termination flag; bridge it into Phase 2's
    // CancelToken so SIGINT/SIGTERM cleanly cancels the child instead of hanging.
    let cancel = CancelToken::new();
    if xqua_os::termination_requested() {
        cancel.cancel();
    }
    let stop_poll = Arc::new(AtomicBool::new(false));
    let poll_handle = {
        let cancel = cancel.clone();
        let stop = Arc::clone(&stop_poll);
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if xqua_os::termination_requested() {
                    cancel.cancel();
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };

    let budget = Budget::for_jobs(&config, run.jobs);
    budget.export_unkeyed_env(&mut env, None);
    let mut scheduler = Scheduler::new(home, host, budget);
    if let Ok(exe) = std::env::current_exe() {
        scheduler = scheduler.with_supervisor(exe);
    }
    if run.kill_leftovers {
        scheduler = scheduler.with_leftovers_killed();
    }
    let outcome = scheduler.run_ephemeral_granted(
        EphemeralRequest {
            program: bin.path.clone(),
            argv,
            workdir: run.cwd,
            env,
            cancel: Some(cancel),
            sandbox,
            stdio: run.stdio,
            sink: run.sink,
        },
        run.grants,
    );

    stop_poll.store(true, Ordering::SeqCst);
    let _ = poll_handle.join();
    drop(scratch);
    outcome
}

/// What Phase 2 may use of a target directory outside the workspace.
#[derive(Clone, Copy)]
enum TargetGrant<'a> {
    /// The directory, with write access: the user chose it.
    Dir(&'a Path),
    /// Only the built binary, read-only. The engine refuses `dylib` crates, so a
    /// binary needs no Rust library beside it. One that links another library
    /// there, through an `$ORIGIN` run path, does not start.
    Program(&'a Path),
}

fn allow_managed_js_toolchains_ro(home: &Home, host: &Host<'_>, policy: &mut SandboxPolicy) {
    let js_tc = home.path("toolchains/js");
    if host.fs.metadata(&js_tc).is_ok_and(|m| m.is_dir) {
        if !policy.ro_paths.contains(&js_tc) {
            policy.ro_paths.push(js_tc.clone());
        }
        if let Ok(canon) = host.fs.canonicalize(&js_tc)
            && !policy.ro_paths.contains(&canon)
        {
            policy.ro_paths.push(canon);
        }
    }
}

/// Phase 2 OS sandbox policy for `xqua exec` and `xqua xtask`.
///
/// `ceiling: default sandbox keeps $XQUA_HOME and $HOME outside rw_paths; xtasks invoking nested xqua pass --sandbox off, revisit: scoped nested-xqua RPC`.
#[allow(clippy::too_many_arguments)]
fn exec_sandbox(
    root: &Path,
    workspace_root: &Path,
    bin_path: &Path,
    target: TargetGrant<'_>,
    cwd: &Path,
    scratch_tmp: &Path,
    rustc: &Path,
    mode: SandboxMode,
    network: bool,
) -> SandboxPolicy {
    let mut ro_paths = Vec::new();
    if let Some(dir) = xqua_os::toolchain_root(rustc) {
        ro_paths.push(dir);
    }
    if let Some(dir) = xqua_os::toolchain_link_root(rustc) {
        ro_paths.push(dir);
    }
    if !cwd.starts_with(root) && !cwd.starts_with(workspace_root) {
        ro_paths.push(cwd.to_path_buf());
    }
    let mut rw_paths = vec![root.to_path_buf()];
    // Below `root` the rule of `root` covers it.
    if !workspace_root.starts_with(root) {
        rw_paths.push(workspace_root.to_path_buf());
    }
    let outside = |path: &Path| !path.starts_with(root) && !path.starts_with(workspace_root);
    match target {
        TargetGrant::Dir(dir) if outside(dir) => rw_paths.push(dir.to_path_buf()),
        TargetGrant::Program(bin) if outside(bin) => ro_paths.push(bin.to_path_buf()),
        _ => {}
    }
    if outside(bin_path)
        && !matches!(target, TargetGrant::Dir(dir) if bin_path.starts_with(dir))
        && !ro_paths.iter().any(|p| p == bin_path)
    {
        ro_paths.push(bin_path.to_path_buf());
    }
    rw_paths.push(scratch_tmp.to_path_buf());
    SandboxPolicy {
        mode,
        ro_paths,
        rw_paths,
        optional_ro_paths: xqua_os::system_optional_ro(network),
        deny_ro_paths: Vec::new(),
        ro_override_paths: Vec::new(),
        rw_files: vec![xqua_os::dev_null()],
        network,
        own_loopback: true,
        own_pty: true,
        held_dirs: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn test_xtask_lowers_to_exec() {
        let xtask = XtaskArgs {
            in_session: Some("sess-1".into()),
            release: true,
            target_dir: Some(PathBuf::from("custom-target")),
            features: vec!["a,b".into()],
            no_default_features: true,
            all_features: false,
            jobs: Some(2),
            sandbox: Some("off".into()),
            read_patch: None,
            network: true,
            progress: ProgressArg::Plain,
            quiet: true,
            json: true,
            args: vec!["check".into(), "--flag".into()],
        };
        let lowered = xtask.into_exec();
        assert_eq!(lowered.in_session.as_deref(), Some("sess-1"));
        assert_eq!(lowered.manifest_path, None);
        assert_eq!(lowered.target_dir, Some(PathBuf::from("custom-target")));
        assert_eq!(lowered.package.as_deref(), Some("xtask"));
        assert_eq!(lowered.bin.as_deref(), Some("xtask"));
        assert!(lowered.release);
        assert_eq!(lowered.features, ["a,b"]);
        assert!(lowered.no_default_features);
        assert!(!lowered.all_features);
        assert_eq!(lowered.jobs, Some(2));
        assert_eq!(lowered.sandbox.as_deref(), Some("off"));
        assert!(lowered.network);
        assert_eq!(lowered.progress, ProgressArg::Plain);
        assert!(lowered.quiet);
        assert!(lowered.json);
        assert_eq!(lowered.args, ["check", "--flag"]);
    }

    #[test]
    fn test_exec_sandbox_policy() {
        let ws = PathBuf::from("/tmp/ws");
        let tmp = PathBuf::from("/tmp/scratch");
        let rustc = PathBuf::from("/nonexistent/rustc");
        let pol = exec_sandbox(
            &ws,
            &ws,
            &ws.join("target/debug/app"),
            TargetGrant::Dir(&ws.join("target")),
            &ws,
            &tmp,
            &rustc,
            SandboxMode::Require,
            false,
        );
        assert!(!pol.network);
        assert_eq!(pol.mode, SandboxMode::Require);
        assert_eq!(pol.rw_paths, [ws.clone(), tmp.clone()]);
        assert!(pol.ro_paths.is_empty());
        assert_eq!(pol.rw_files, [xqua_os::dev_null()]);

        // A Cargo root below the workspace needs no rule of its own.
        let sub_ws = PathBuf::from("/tmp/ws/crates/sub");
        let outside_cwd = PathBuf::from("/tmp/other");
        let ext_target = PathBuf::from("/tmp/ext-target");
        let sub_pol = exec_sandbox(
            &ws,
            &sub_ws,
            &ext_target.join("debug/app"),
            TargetGrant::Dir(&ext_target),
            &outside_cwd,
            &tmp,
            &rustc,
            SandboxMode::Auto,
            true,
        );
        assert!(sub_pol.network);
        assert_eq!(sub_pol.mode, SandboxMode::Auto);
        assert_eq!(
            sub_pol.rw_paths,
            [ws.clone(), ext_target.clone(), tmp.clone()]
        );
        assert_eq!(sub_pol.ro_paths, [outside_cwd]);

        let bin = ext_target.join("debug/app");
        let closed = exec_sandbox(
            &ws,
            &ws,
            &bin,
            TargetGrant::Program(&bin),
            &ws,
            &tmp,
            &rustc,
            SandboxMode::Require,
            false,
        );
        assert_eq!(closed.rw_paths, [ws, tmp]);
        assert_eq!(closed.ro_paths, [bin]);
    }
}
