//! `xqua fmt`: format Rust workspaces through `cargo fmt` with toolchain
//! resolution, OS sandbox isolation, and zero action-cache replay.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use clap::Args;
use serde_json::{Value, json};
use xqua_build::{
    Budget, EphemeralRequest, EphemeralStdio, Scheduler, default_env, resolve_tool_in_env,
};
use xqua_eco_rust::{
    toolchain::{self, RealProbe},
    xqua_lock::XquaLock,
};
use xqua_home::Home;
use xqua_os::{Error, Host, Result, SandboxMode, SandboxPolicy};

use crate::{
    build::EnvelopeSink,
    run::{CliSink, resolve_context},
};

/// `xqua fmt` arguments.
#[derive(Args, Debug)]
pub struct FmtArgs {
    /// Session to format in; defaults to the session whose worktree contains
    /// the working directory.
    #[arg(long = "in")]
    pub in_session: Option<String>,
    /// Rustup toolchain override (for example `nightly` or `+nightly`).
    #[arg(long, value_name = "SPEC", allow_hyphen_values = true)]
    pub toolchain: Option<String>,
    /// Check formatting without modifying files.
    #[arg(long)]
    pub check: bool,
    /// Format all workspace members from the workspace root.
    #[arg(long)]
    pub all: bool,
    /// Sandbox mode: auto, require, or off.
    #[arg(long, value_name = "MODE")]
    pub sandbox: Option<String>,
    /// Ecosystem selector: rust, js, python, go, or all.
    #[arg(long, value_name = "ECO")]
    pub eco: Option<String>,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
    /// Arguments passed through to `rustfmt` after `--`.
    #[arg(last = true, allow_hyphen_values = true, value_name = "RUSTFMT_ARG")]
    pub rustfmt_args: Vec<String>,
}

/// Scoped scratch directory under `<home>/build/scratch/ephemeral/<rand16>`.
/// Removed on drop; callers must drop it before calling `std::process::exit`.
pub(crate) struct TempDirGuard(PathBuf);

impl TempDirGuard {
    /// Create a fresh ephemeral scratch directory under `home`.
    pub(crate) fn new(home: &Home, host: &Host<'_>) -> Result<Self> {
        let suffix = xqua_os::random_16_hex().map_err(|e| Error::from_io("scratch.random", e))?;
        let path = home.path("build/scratch/ephemeral").join(suffix);
        host.fs
            .create_dir_all(&path)
            .map_err(|e| Error::from_io("scratch.create", e))?;
        Ok(Self(path))
    }

    /// The scratch directory path.
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run `xqua fmt` and return the JSON payload and process exit code.
pub fn run(home: &Home, host: &Host<'_>, args: &FmtArgs) -> Result<(Value, i32)> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("run.cwd", e))?;
    run_in(home, host, args, &cwd)
}

/// Run `xqua fmt` with an explicit caller working directory.
pub fn run_in(home: &Home, host: &Host<'_>, args: &FmtArgs, cwd: &Path) -> Result<(Value, i32)> {
    let eco = match args.eco.as_deref() {
        None => xqua_eco_js::EcosystemFilter::Auto,
        Some(value) => match xqua_eco_js::EcosystemFilter::parse(value) {
            Some(parsed) => parsed,
            None => {
                return Err(Error::usage(
                    "eco.unsupported_flag",
                    "eco must be auto, rust, js, python, go, or all",
                ));
            }
        },
    };
    let detected = xqua_eco_js::discover_workspace(host, cwd, None, None).ok();
    let kind = detected.as_ref().map(|d| d.kind);
    let has_js = detected
        .as_ref()
        .is_some_and(|d| d.js_manifest.is_some() || d.js_lock.is_some() || !d.tsconfigs.is_empty());
    let has_py = detected.as_ref().is_some_and(|d| {
        d.py_manifest.is_some() || d.py_lock.is_some() || !d.unsupported_py_locks.is_empty()
    });
    let has_go = detected.as_ref().is_some_and(|d| {
        d.go_mod.is_some()
            || d.go_work.is_some()
            || d.go_sum.is_some()
            || !d.unsupported_go_locks.is_empty()
    });
    let has_rust = detected
        .as_ref()
        .is_some_and(|d| d.cargo_manifest.is_some());
    let run_js = match (eco, kind) {
        (xqua_eco_js::EcosystemFilter::Js, _) => true,
        (
            xqua_eco_js::EcosystemFilter::Rust
            | xqua_eco_js::EcosystemFilter::Python
            | xqua_eco_js::EcosystemFilter::Go,
            _,
        ) => false,
        (_, Some(xqua_eco_js::EcosystemKind::Js)) => true,
        (
            xqua_eco_js::EcosystemFilter::All | xqua_eco_js::EcosystemFilter::Auto,
            Some(xqua_eco_js::EcosystemKind::Polyglot),
        ) => has_js,
        _ => false,
    };
    let run_py = match (eco, kind) {
        (xqua_eco_js::EcosystemFilter::Python, _) => true,
        (
            xqua_eco_js::EcosystemFilter::Rust
            | xqua_eco_js::EcosystemFilter::Js
            | xqua_eco_js::EcosystemFilter::Go,
            _,
        ) => false,
        (_, Some(xqua_eco_js::EcosystemKind::Python)) => true,
        (
            xqua_eco_js::EcosystemFilter::All | xqua_eco_js::EcosystemFilter::Auto,
            Some(xqua_eco_js::EcosystemKind::Polyglot),
        ) => has_py,
        _ => false,
    };
    let run_go = match (eco, kind) {
        (xqua_eco_js::EcosystemFilter::Go, _) => true,
        (
            xqua_eco_js::EcosystemFilter::Rust
            | xqua_eco_js::EcosystemFilter::Js
            | xqua_eco_js::EcosystemFilter::Python,
            _,
        ) => false,
        (_, Some(xqua_eco_js::EcosystemKind::Go)) => true,
        (
            xqua_eco_js::EcosystemFilter::All | xqua_eco_js::EcosystemFilter::Auto,
            Some(xqua_eco_js::EcosystemKind::Polyglot),
        ) => has_go,
        _ => false,
    };
    let run_rust = match (eco, kind) {
        (
            xqua_eco_js::EcosystemFilter::Js
            | xqua_eco_js::EcosystemFilter::Python
            | xqua_eco_js::EcosystemFilter::Go,
            _,
        ) => false,
        (
            _,
            Some(
                xqua_eco_js::EcosystemKind::Js
                | xqua_eco_js::EcosystemKind::Python
                | xqua_eco_js::EcosystemKind::Go,
            ),
        ) => false,
        (
            xqua_eco_js::EcosystemFilter::All | xqua_eco_js::EcosystemFilter::Auto,
            Some(xqua_eco_js::EcosystemKind::Polyglot),
        ) => has_rust,
        _ => true,
    };
    let mut phases = Vec::new();
    if run_rust {
        phases.push(run_rust_fmt(home, host, args, cwd)?);
    }
    if run_js {
        phases.push(run_js_fmt(home, host, args, cwd)?);
    }
    if run_py {
        phases.push(run_py_fmt(home, host, args, cwd)?);
    }
    if run_go {
        phases.push(run_go_fmt(home, host, args, cwd)?);
    }
    if phases.is_empty() {
        return run_rust_fmt(home, host, args, cwd);
    }
    if phases.len() == 1 {
        return Ok(phases.remove(0));
    }
    let exit = phases
        .iter()
        .map(|(_, code)| *code)
        .find(|code| *code != 0)
        .unwrap_or(0);
    let mut merged = serde_json::Map::new();
    merged.insert("ecosystem".to_string(), json!("polyglot"));
    merged.insert("exit".to_string(), json!(exit));
    if run_rust {
        merged.insert("rust".to_string(), phases.remove(0).0);
    }
    if run_js {
        merged.insert("js".to_string(), phases.remove(0).0);
    }
    if run_py {
        merged.insert("python".to_string(), phases.remove(0).0);
    }
    if run_go {
        merged.insert("go".to_string(), phases.remove(0).0);
    }
    Ok((Value::Object(merged), exit))
}

fn run_go_fmt(home: &Home, host: &Host<'_>, args: &FmtArgs, cwd: &Path) -> Result<(Value, i32)> {
    let sandbox = match args.sandbox.as_deref() {
        Some(text) => Some(SandboxMode::parse(text).ok_or_else(|| {
            Error::usage("fmt.bad_sandbox", "sandbox must be auto, require, or off")
        })?),
        None => None,
    };
    let mut argv = vec!["xqua".to_string(), "fmt".to_string()];
    if args.check {
        argv.push("--check".to_string());
    }
    let cli = crate::build::BridgeCli {
        argv,
        input: args.in_session.clone(),
        json: args.json,
        lock_timeout: None,
        affected: false,
        base: None,
        parse_error: None,
        read_patch: None,
        no_remote: false,
        remote_require: false,
        cwd: Some(cwd.to_path_buf()),
        eco: xqua_eco_js::EcosystemFilter::Go,
        sandbox,
        allow_daemon_auto_start: true,
        no_failure_context: false,
        context_budget_bytes: None,
    };
    crate::build::run_bridge(home, host, &cli)
}

fn run_py_fmt(home: &Home, host: &Host<'_>, args: &FmtArgs, cwd: &Path) -> Result<(Value, i32)> {
    let sandbox = match args.sandbox.as_deref() {
        Some(text) => Some(SandboxMode::parse(text).ok_or_else(|| {
            Error::usage("fmt.bad_sandbox", "sandbox must be auto, require, or off")
        })?),
        None => None,
    };
    let mut argv = vec!["xqua".to_string(), "fmt".to_string()];
    if args.check {
        argv.push("--check".to_string());
    }
    let cli = crate::build::BridgeCli {
        argv,
        input: args.in_session.clone(),
        json: args.json,
        lock_timeout: None,
        affected: false,
        base: None,
        parse_error: None,
        read_patch: None,
        no_remote: false,
        remote_require: false,
        cwd: Some(cwd.to_path_buf()),
        eco: xqua_eco_js::EcosystemFilter::Python,
        sandbox,
        allow_daemon_auto_start: true,
        no_failure_context: false,
        context_budget_bytes: None,
    };
    crate::build::run_bridge(home, host, &cli)
}

fn run_rust_fmt(home: &Home, host: &Host<'_>, args: &FmtArgs, cwd: &Path) -> Result<(Value, i32)> {
    let config = home.config(host)?;
    let sandbox_mode = match &args.sandbox {
        Some(text) => SandboxMode::parse(text).ok_or_else(|| {
            Error::usage("fmt.bad_sandbox", "sandbox must be auto, require, or off")
        })?,
        None => config.build_sandbox,
    };

    let context = resolve_context(home, host, args.in_session.as_deref(), cwd)?;
    let (discovered_root, _) = xqua_eco_rust::manifest::discover_root(host, Some(cwd))?;
    let workspace_root = host
        .fs
        .canonicalize(&discovered_root)
        .unwrap_or(discovered_root);
    // M1: when a session is active, never allow Cargo workspace discovery to
    // escape the session worktree (critical when check == false mutates files).
    if context.session.is_some()
        && !crate::run::path_contains(host, &context.worktree, &workspace_root)
    {
        return Err(Error::usage(
            "fmt.workspace_outside_session",
            format!(
                "workspace root {} is outside session worktree {}",
                workspace_root.display(),
                context.worktree.display()
            ),
        ));
    }
    let workdir = if args.all {
        workspace_root.clone()
    } else {
        host.fs
            .canonicalize(cwd)
            .unwrap_or_else(|_| cwd.to_path_buf())
    };

    let (cargo_path, toolchain_label, declared) =
        resolve_cargo(host, &workspace_root, args.toolchain.as_deref())?;

    let canon_cargo = host
        .fs
        .canonicalize(&cargo_path)
        .unwrap_or_else(|_| cargo_path.clone());
    let tc_bin = canon_cargo.parent().ok_or_else(|| {
        Error::operational(
            "toolchain.component_missing",
            format!(
                "cargo path {} has no parent directory",
                canon_cargo.display()
            ),
        )
    })?;
    let cargo_fmt_name = format!("cargo-fmt{}", std::env::consts::EXE_SUFFIX);
    let rustfmt_name = format!("rustfmt{}", std::env::consts::EXE_SUFFIX);
    let cargo_fmt_path = tc_bin.join(&cargo_fmt_name);
    let rustfmt_path = tc_bin.join(&rustfmt_name);
    if !is_regular_file(host, &cargo_fmt_path) || !is_regular_file(host, &rustfmt_path) {
        return Err(Error::operational(
            "toolchain.component_missing",
            format!(
                "rustfmt component is missing for toolchain {toolchain_label}: expected {cargo_fmt_name} and {rustfmt_name} in {}",
                tc_bin.display()
            ),
        ));
    }

    let scratch = TempDirGuard::new(home, host)?;
    let cargo_home = scratch.path().join("cargo-home");
    let tmp_dir = scratch.path().join("tmp");
    host.fs
        .create_dir_all(&cargo_home)
        .map_err(|e| Error::from_io("scratch.create", e))?;
    host.fs
        .create_dir_all(&tmp_dir)
        .map_err(|e| Error::from_io("scratch.create", e))?;

    let mut env = default_env(&declared);
    prepend_path(&mut env, tc_bin);
    env.insert(
        "CARGO".to_string(),
        canon_cargo.to_string_lossy().into_owned(),
    );
    env.insert(
        "CARGO_HOME".to_string(),
        cargo_home.to_string_lossy().into_owned(),
    );
    env.insert(
        "RUSTFMT".to_string(),
        rustfmt_path.to_string_lossy().into_owned(),
    );
    env.insert("XQUA_SHIM_BYPASS".to_string(), "1".to_string());
    let tmp_str = tmp_dir.to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        env.insert("TEMP".to_string(), tmp_str.clone());
        env.insert("TMP".to_string(), tmp_str.clone());
        for name in ["SYSTEMROOT", "USERPROFILE"] {
            if let Ok(value) = std::env::var(name) {
                env.insert(name.to_string(), value);
            }
        }
    }
    env.insert("TMPDIR".to_string(), tmp_str);

    let argv = build_fmt_argv(args.all, args.check, &args.rustfmt_args);
    let session_worktree = context.session.as_ref().map(|_| context.worktree.as_path());
    let ancestor_ro = ancestor_config_files(host, &workspace_root, session_worktree);
    let sandbox = fmt_sandbox(
        &workspace_root,
        scratch.path(),
        &cargo_path,
        args.check,
        sandbox_mode,
        &ancestor_ro,
    );
    let mut scheduler = Scheduler::new(home, host, Budget::from_config(&config));
    if let Ok(exe) = std::env::current_exe() {
        scheduler = scheduler.with_supervisor(exe);
    }
    let outcome = scheduler.run_ephemeral(EphemeralRequest {
        program: canon_cargo,
        argv,
        workdir,
        env,
        cancel: None,
        sandbox: Some(sandbox),
        stdio: EphemeralStdio::PipedNullStdin,
        sink: if args.json {
            Box::new(EnvelopeSink)
        } else {
            Box::new(CliSink)
        },
    })?;
    drop(scratch);

    let exit = outcome.outcome.exit_code();
    let data = json!({
        "exit": exit,
        "check": args.check,
        "all": args.all,
        "toolchain": toolchain_label,
        "sandbox": outcome.sandbox,
        "duration_ms": outcome.duration_ms,
    });
    Ok((data, exit))
}

fn run_js_fmt(home: &Home, host: &Host<'_>, args: &FmtArgs, cwd: &Path) -> Result<(Value, i32)> {
    let config = home.config(host)?;
    let sandbox_mode = match &args.sandbox {
        Some(text) => SandboxMode::parse(text).ok_or_else(|| {
            Error::usage("fmt.bad_sandbox", "sandbox must be auto, require, or off")
        })?,
        None => config.build_sandbox,
    };
    let context = resolve_context(home, host, args.in_session.as_deref(), cwd)?;
    let detected = xqua_eco_js::discover_workspace(
        host,
        cwd,
        context.session.as_ref().map(|_| context.worktree.as_path()),
        None,
    )?;
    let workspace_root = host
        .fs
        .canonicalize(&detected.root)
        .unwrap_or(detected.root);
    if context.session.is_some()
        && !crate::run::path_contains(host, &context.worktree, &workspace_root)
    {
        return Err(Error::usage(
            "fmt.workspace_outside_session",
            format!(
                "workspace root {} is outside session worktree {}",
                workspace_root.display(),
                context.worktree.display()
            ),
        ));
    }
    let lock = XquaLock::load(host, &workspace_root.join("xqua.lock"))?;
    let order = ["oxfmt", "biome", "prettier"];
    let mut chosen: Option<xqua_eco_js::JsToolchainSpec> = None;
    if let Some(lock) = &lock {
        for name in order {
            if let Some(pin) = lock.js_pin_for(name, xqua_eco_rust::HOST_TRIPLE) {
                chosen = Some(xqua_eco_js::JsToolchainSpec {
                    tool: pin.tool.clone(),
                    host: pin.host.clone(),
                    version: pin.version.clone(),
                    source: pin.source.clone(),
                    binary_hash: pin.binary_hash.clone(),
                    npm_package: pin.npm_package.clone(),
                    integrity: pin.integrity.clone(),
                    registry: pin.registry.clone(),
                });
                break;
            }
        }
    }
    let spec = chosen.ok_or_else(|| {
        Error::operational(
            "toolchain.not_installed",
            "no adopted oxfmt, biome, or prettier pin in xqua.lock",
        )
    })?;
    let bin = xqua_eco_js::resolve_locked_js_tool(host, home.root(), &spec)?;
    let mut argv = vec![bin.to_string_lossy().into_owned()];
    match spec.tool.as_str() {
        "biome" => {
            argv.push("format".to_string());
            if args.check {
                argv.push("--check".to_string());
            } else {
                argv.push("--write".to_string());
            }
            argv.push(".".to_string());
        }
        "prettier" => {
            if args.check {
                argv.push("--check".to_string());
            } else {
                argv.push("--write".to_string());
            }
            argv.push(".".to_string());
        }
        _ => {
            if args.check {
                argv.push("--check".to_string());
            }
            argv.push(".".to_string());
        }
    }
    let scratch = TempDirGuard::new(home, host)?;
    let policy = SandboxPolicy {
        mode: sandbox_mode,
        ro_paths: {
            let mut ro = vec![bin.clone()];
            if args.check {
                ro.push(workspace_root.clone());
            }
            ro
        },
        rw_paths: if args.check {
            vec![scratch.path().to_path_buf()]
        } else {
            vec![workspace_root.clone(), scratch.path().to_path_buf()]
        },
        optional_ro_paths: xqua_os::system_optional_ro(false),
        rw_files: vec![xqua_os::dev_null()],
        network: false,
    };
    let mut env = BTreeMap::new();
    env.insert(
        "TMPDIR".to_string(),
        scratch.path().to_string_lossy().into_owned(),
    );
    let mut scheduler = Scheduler::new(home, host, Budget::from_config(&config));
    if let Ok(exe) = std::env::current_exe() {
        scheduler = scheduler.with_supervisor(exe);
    }
    let outcome = scheduler.run_ephemeral(EphemeralRequest {
        program: bin,
        argv,
        workdir: workspace_root,
        env,
        cancel: None,
        sandbox: Some(policy),
        stdio: EphemeralStdio::PipedNullStdin,
        sink: if args.json {
            Box::new(EnvelopeSink)
        } else {
            Box::new(CliSink)
        },
    })?;
    drop(scratch);
    let exit = outcome.outcome.exit_code();
    let data = json!({
        "ecosystem": "js",
        "exit": exit,
        "check": args.check,
        "tool": spec.tool,
        "sandbox": outcome.sandbox,
        "network": false,
        "replayed": false,
        "duration_ms": outcome.duration_ms,
    });
    Ok((data, exit))
}

fn normalize_toolchain_spec(raw: &str) -> Result<String> {
    let spec = raw.strip_prefix('+').unwrap_or(raw);
    if spec.is_empty() || spec.starts_with('-') {
        return Err(Error::usage(
            "fmt.bad_toolchain",
            format!("invalid toolchain specification {raw:?}"),
        ));
    }
    Ok(spec.to_string())
}

fn resolve_cargo(
    host: &Host<'_>,
    workspace_root: &Path,
    explicit: Option<&str>,
) -> Result<(PathBuf, String, BTreeMap<String, String>)> {
    if let Some(raw) = explicit {
        let spec = normalize_toolchain_spec(raw)?;
        let mut declared = BTreeMap::new();
        declared.insert("RUSTUP_TOOLCHAIN".to_string(), spec.clone());
        let env_base = default_env(&declared);
        let path = env_base.get("PATH").cloned().unwrap_or_default();
        let tool = resolve_tool_in_env("cargo", &path, &declared)?;
        return Ok((tool.tool_path, spec, declared));
    }

    let lock = XquaLock::load(host, &workspace_root.join("xqua.lock"))?;
    let recorded = toolchain::recorded_channel(
        host,
        workspace_root,
        lock.as_ref(),
        xqua_eco_rust::HOST_TRIPLE,
    )?;
    let probe = RealProbe;
    match toolchain::resolve(
        host,
        &probe,
        workspace_root,
        recorded.as_deref(),
        xqua_eco_rust::HOST_TRIPLE,
    ) {
        Ok(resolved) => {
            let cargo = resolved.cargo.ok_or_else(|| {
                Error::operational(
                    "toolchain.component_missing",
                    format!(
                        "toolchain {} has no cargo binary; xqua fmt requires cargo",
                        resolved.channel
                    ),
                )
            })?;
            Ok((cargo, resolved.channel, BTreeMap::new()))
        }
        Err(err) if err.code == "toolchain.no_channel" => {
            let env_base = default_env(&BTreeMap::new());
            let path = env_base.get("PATH").cloned().unwrap_or_default();
            let tool = resolve_tool_in_env("cargo", &path, &BTreeMap::new())?;
            let label = infer_toolchain_label(&tool.tool_path);
            Ok((tool.tool_path, label, BTreeMap::new()))
        }
        Err(err) => Err(err),
    }
}

fn infer_toolchain_label(cargo_path: &Path) -> String {
    if let Ok(tc) = std::env::var("RUSTUP_TOOLCHAIN")
        && !tc.is_empty()
    {
        return tc;
    }
    if let Some(root) = xqua_os::toolchain_root(cargo_path)
        && let Some(name) = root.file_name().and_then(|n| n.to_str())
    {
        return name.to_string();
    }
    cargo_path.display().to_string()
}

fn is_regular_file(host: &Host<'_>, path: &Path) -> bool {
    host.fs.metadata(path).is_ok_and(|meta| !meta.is_dir)
}

pub(crate) fn prepend_path(env: &mut BTreeMap<String, String>, dir: &Path) {
    let sep = if cfg!(windows) { ';' } else { ':' };
    let lead = dir.to_string_lossy().into_owned();
    let current = env.get("PATH").cloned().unwrap_or_default();
    let already_leading = current.split(sep).next().is_some_and(|first| first == lead);
    if !already_leading {
        env.insert(
            "PATH".to_string(),
            if current.is_empty() {
                lead
            } else {
                format!("{lead}{sep}{current}")
            },
        );
    }
}

fn build_fmt_argv(all: bool, check: bool, rustfmt_args: &[String]) -> Vec<String> {
    let mut argv = vec!["cargo".to_string(), "fmt".to_string()];
    if all {
        argv.push("--all".to_string());
    }
    let need_check = check && !rustfmt_args.iter().any(|arg| arg == "--check");
    if need_check || !rustfmt_args.is_empty() {
        argv.push("--".to_string());
        if need_check {
            argv.push("--check".to_string());
        }
        argv.extend(rustfmt_args.iter().cloned());
    }
    argv
}

fn ancestor_config_candidates(dir: &Path) -> [PathBuf; 4] {
    [
        dir.join(".cargo").join("config.toml"),
        dir.join(".cargo").join("config"),
        dir.join(".rustfmt.toml"),
        dir.join("rustfmt.toml"),
    ]
}

/// Collect read-only ancestor Cargo and rustfmt config files strictly above
/// `workspace_root` up to and including the enclosing VCS checkout root (or
/// active session worktree). Never walks outside a checkout or follows symlinks
/// outside it.
fn ancestor_config_files(
    host: &Host<'_>,
    workspace_root: &Path,
    session_worktree: Option<&Path>,
) -> Vec<PathBuf> {
    let canon_session = session_worktree.map(|root| {
        host.fs
            .canonicalize(root)
            .unwrap_or_else(|_| root.to_path_buf())
    });
    if host.fs.metadata(&workspace_root.join(".git")).is_ok()
        || canon_session.as_deref() == Some(workspace_root)
    {
        return Vec::new();
    }

    let mut ancestors = Vec::new();
    let mut checkout_root = None;
    let mut current = workspace_root.parent();
    while let Some(dir) = current {
        ancestors.push(dir);
        if host.fs.metadata(&dir.join(".git")).is_ok() || canon_session.as_deref() == Some(dir) {
            checkout_root = Some(dir);
            break;
        }
        current = dir.parent();
    }

    let Some(checkout_root) = checkout_root else {
        return Vec::new();
    };
    let canon_checkout = host
        .fs
        .canonicalize(checkout_root)
        .unwrap_or_else(|_| checkout_root.to_path_buf());

    let mut files = Vec::new();
    for dir in ancestors {
        for candidate in ancestor_config_candidates(dir) {
            let Ok(canon) = host.fs.canonicalize(&candidate) else {
                continue;
            };
            if !canon.starts_with(&canon_checkout) {
                continue;
            }
            if is_regular_file(host, &canon) && !files.contains(&canon) {
                files.push(canon);
            }
        }
    }
    files
}

fn fmt_sandbox(
    workspace_root: &Path,
    scratch_tmp: &Path,
    cargo: &Path,
    check: bool,
    mode: SandboxMode,
    ancestor_ro_files: &[PathBuf],
) -> SandboxPolicy {
    let mut ro_paths = Vec::new();
    if let Some(dir) = xqua_os::toolchain_root(cargo) {
        ro_paths.push(dir);
    }
    if let Some(dir) = xqua_os::toolchain_link_root(cargo) {
        ro_paths.push(dir);
    }
    let mut rw_paths = vec![scratch_tmp.to_path_buf()];
    if check {
        ro_paths.push(workspace_root.to_path_buf());
    } else {
        rw_paths.push(workspace_root.to_path_buf());
    }
    let mut optional_ro_paths = xqua_os::system_optional_ro(false);
    optional_ro_paths.extend(ancestor_ro_files.iter().cloned());
    SandboxPolicy {
        mode,
        ro_paths,
        rw_paths,
        optional_ro_paths,
        rw_files: vec![xqua_os::dev_null()],
        network: false,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn test_normalize_toolchain_spec() {
        assert_eq!(normalize_toolchain_spec("nightly").unwrap(), "nightly");
        assert_eq!(normalize_toolchain_spec("+nightly").unwrap(), "nightly");
        assert_eq!(
            normalize_toolchain_spec("+1.97.1-x86_64-unknown-linux-gnu").unwrap(),
            "1.97.1-x86_64-unknown-linux-gnu"
        );
        for bad in ["", "+", "-nightly", "+-nightly"] {
            let err = normalize_toolchain_spec(bad).unwrap_err();
            assert_eq!(err.code, "fmt.bad_toolchain", "{bad}");
            assert_eq!(err.exit, xqua_os::EXIT_USAGE, "{bad}");
        }
    }

    #[test]
    fn test_build_fmt_argv() {
        assert_eq!(build_fmt_argv(false, false, &[]), ["cargo", "fmt"]);
        assert_eq!(build_fmt_argv(true, false, &[]), ["cargo", "fmt", "--all"]);
        assert_eq!(
            build_fmt_argv(true, true, &[]),
            ["cargo", "fmt", "--all", "--", "--check"]
        );
        assert_eq!(
            build_fmt_argv(false, true, &["--edition".into(), "2021".into()]),
            ["cargo", "fmt", "--", "--check", "--edition", "2021"]
        );
        // Do not duplicate `--check` when already forwarded after `--`.
        assert_eq!(
            build_fmt_argv(false, true, &["--check".into(), "--verbose".into()]),
            ["cargo", "fmt", "--", "--check", "--verbose"]
        );
    }

    #[test]
    fn test_fmt_sandbox_ro_vs_rw_workspace() {
        let ws = PathBuf::from("/tmp/ws");
        let tmp = PathBuf::from("/tmp/scratch");
        let cargo = PathBuf::from("/nonexistent/cargo");
        let ancestor_cfg = PathBuf::from("/tmp/repo/.cargo/config.toml");
        let check_pol = fmt_sandbox(
            &ws,
            &tmp,
            &cargo,
            true,
            SandboxMode::Require,
            std::slice::from_ref(&ancestor_cfg),
        );
        assert!(!check_pol.network);
        assert!(check_pol.ro_paths.contains(&ws));
        assert!(!check_pol.rw_paths.contains(&ws));
        assert!(check_pol.rw_paths.contains(&tmp));
        assert!(check_pol.optional_ro_paths.contains(&ancestor_cfg));
        assert!(!check_pol.rw_paths.contains(&ancestor_cfg));

        let edit_pol = fmt_sandbox(
            &ws,
            &tmp,
            &cargo,
            false,
            SandboxMode::Require,
            std::slice::from_ref(&ancestor_cfg),
        );
        assert!(!edit_pol.network);
        assert!(!edit_pol.ro_paths.contains(&ws));
        assert!(edit_pol.rw_paths.contains(&ws));
        assert!(edit_pol.rw_paths.contains(&tmp));
        assert!(edit_pol.optional_ro_paths.contains(&ancestor_cfg));
        assert!(!edit_pol.rw_paths.contains(&ancestor_cfg));
    }

    #[test]
    fn test_ancestor_config_files_bounded_by_vcs_root() {
        let fs = xqua_os::RealFs;
        let clock = xqua_os::RealClock;
        let fp = xqua_os::NoFailpoints;
        let host = Host::new(&fs, &clock, &fp);

        let dir = xqua_test_support::scratch("fmt-ancestor-cfg-unit");
        let _ = std::fs::remove_dir_all(&dir);
        let outer = dir.join("outer");
        let repo = outer.join("repo");
        let sub = repo.join("crates/sub");
        std::fs::create_dir_all(outer.join(".cargo")).unwrap();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(".cargo")).unwrap();
        std::fs::create_dir_all(repo.join("crates/.cargo")).unwrap();
        std::fs::create_dir_all(&sub).unwrap();

        let outer_cfg = outer.join(".cargo/config.toml");
        let repo_cfg = repo.join(".cargo/config.toml");
        let repo_legacy = repo.join(".cargo/config");
        let repo_rustfmt = repo.join(".rustfmt.toml");
        let mid_cfg = repo.join("crates/.cargo/config.toml");
        std::fs::write(&outer_cfg, "[build]\njobs = 1\n").unwrap();
        std::fs::write(&repo_cfg, "[build]\njobs = 2\n").unwrap();
        std::fs::write(&repo_legacy, "[build]\njobs = 3\n").unwrap();
        std::fs::write(&repo_rustfmt, "edition = \"2021\"\n").unwrap();
        std::fs::write(&mid_cfg, "[build]\njobs = 4\n").unwrap();

        let canon_sub = host.fs.canonicalize(&sub).unwrap();
        let found = ancestor_config_files(&host, &canon_sub, None);
        assert!(found.contains(&host.fs.canonicalize(&repo_cfg).unwrap()));
        assert!(found.contains(&host.fs.canonicalize(&repo_legacy).unwrap()));
        assert!(found.contains(&host.fs.canonicalize(&repo_rustfmt).unwrap()));
        assert!(found.contains(&host.fs.canonicalize(&mid_cfg).unwrap()));
        assert!(!found.contains(&host.fs.canonicalize(&outer_cfg).unwrap()));

        // Symlink inside checkout pointing outside checkout is ignored.
        #[cfg(unix)]
        {
            let escape = repo.join("rustfmt.toml");
            std::os::unix::fs::symlink(&outer_cfg, &escape).unwrap();
            let found_sym = ancestor_config_files(&host, &canon_sub, None);
            assert!(!found_sym.contains(&host.fs.canonicalize(&outer_cfg).unwrap()));
            std::fs::remove_file(&escape).unwrap();
        }

        // Workspace without enclosing VCS root returns empty.
        let no_git_sub = outer.join("nogit/sub");
        std::fs::create_dir_all(&no_git_sub).unwrap();
        let canon_nogit = host.fs.canonicalize(&no_git_sub).unwrap();
        assert!(ancestor_config_files(&host, &canon_nogit, None).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
