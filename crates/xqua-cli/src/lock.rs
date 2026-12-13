//! `xqua lock`: serialize `Cargo.lock` byte for byte, check canonical form, or
//! update `Cargo.lock` from `Cargo.toml` through the adopted toolchain's cargo.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use clap::Args;
use serde_json::{Value, json};
use xqua_build::{Budget, EphemeralRequest, EphemeralStdio, Scheduler, default_env};
use xqua_eco_rust::{
    CargoLock, manifest,
    toolchain::{self, RealProbe},
    xqua_lock::XquaLock,
};
use xqua_home::{Config, Home};
use xqua_os::{Error, Host, Result, SandboxMode, SandboxPolicy};
use xqua_record::{Actor, EventLog, Subject};

use crate::{
    build::EnvelopeSink,
    fmt::{TempDirGuard, prepend_path},
    output::{Output, event_after_change},
    run::CliSink,
};

/// `xqua lock` arguments.
#[derive(Args, Clone, Debug)]
pub struct LockArgs {
    /// Only check that the file round-trips byte for byte.
    #[arg(long)]
    pub check: bool,
    /// Directory or Cargo.toml to discover the workspace from.
    #[arg(long, value_name = "P")]
    pub manifest_path: Option<PathBuf>,
    /// Update `Cargo.lock` from `Cargo.toml` using the adopted toolchain's cargo.
    #[arg(long)]
    pub update: bool,
    /// Package spec to update (repeatable; requires `--update`).
    #[arg(
        short = 'p',
        long = "package",
        value_name = "SPEC",
        allow_hyphen_values = true
    )]
    pub package: Vec<String>,
    /// Exact version for the single `--package` spec (requires `--update`).
    #[arg(long, value_name = "VER", allow_hyphen_values = true)]
    pub precise: Option<String>,
    /// Resolve without network access (requires `--update`).
    #[arg(long)]
    pub offline: bool,
    /// Sandbox mode for `--update`: auto, require, or off.
    #[arg(long, value_name = "MODE")]
    pub sandbox: Option<String>,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
}

/// Outcome of `xqua lock`.
pub enum LockResult {
    /// Standard `--check` or canonicalize output (exits 0).
    Output(Output),
    /// `--update` child process result (exits with `exit`; JSON `"ok": exit == 0`).
    Exit {
        /// JSON `data` payload.
        data: Value,
        /// Human summary (printed only when non-empty).
        human: String,
        /// Process exit code.
        exit: i32,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct UpdateOpts {
    packages: Vec<String>,
    precise: Option<String>,
    offline: bool,
    sandbox: SandboxMode,
}

#[derive(Debug, PartialEq, Eq)]
enum LockMode {
    Check,
    Canonicalize,
    Update(UpdateOpts),
}

impl LockArgs {
    fn into_mode(self, default_sandbox: SandboxMode) -> Result<LockMode> {
        if self.check && self.update {
            return Err(Error::usage(
                "lock.conflicting_flags",
                "--check cannot be combined with --update",
            ));
        }
        let has_update_flag = !self.package.is_empty()
            || self.precise.is_some()
            || self.offline
            || self.sandbox.is_some();
        if !self.update {
            if has_update_flag {
                return Err(Error::usage(
                    "lock.update_required",
                    "--package, --precise, --offline, and --sandbox require --update",
                ));
            }
            return Ok(if self.check {
                LockMode::Check
            } else {
                LockMode::Canonicalize
            });
        }
        if self.precise.is_some() && self.package.len() != 1 {
            return Err(Error::usage(
                "lock.bad_precise",
                "--precise requires exactly one --package",
            ));
        }
        for spec in &self.package {
            if spec.is_empty() || spec.starts_with('-') {
                return Err(Error::usage(
                    "lock.bad_arg",
                    format!("invalid --package value {spec:?}"),
                ));
            }
        }
        if let Some(ver) = &self.precise
            && (ver.is_empty() || ver.starts_with('-'))
        {
            return Err(Error::usage(
                "lock.bad_arg",
                format!("invalid --precise value {ver:?}"),
            ));
        }
        let sandbox = match &self.sandbox {
            Some(text) => SandboxMode::parse(text).ok_or_else(|| {
                Error::usage("lock.bad_sandbox", "sandbox must be auto, require, or off")
            })?,
            None => default_sandbox,
        };
        Ok(LockMode::Update(UpdateOpts {
            packages: self.package,
            precise: self.precise,
            offline: self.offline,
            sandbox,
        }))
    }
}

fn actor() -> Actor {
    Actor {
        user: std::env::var("USER").unwrap_or_else(|_| "unknown".to_string()),
        session: "cli".to_string(),
        role: "user".to_string(),
        tool: "xqua".to_string(),
    }
}

fn subject() -> Subject {
    Subject {
        session: "cli".to_string(),
        repos: Vec::new(),
    }
}

/// Run `xqua lock`.
pub fn run(home: &Home, host: &Host<'_>, args: &LockArgs) -> Result<LockResult> {
    let config = home.config(host)?;
    let mode = args.clone().into_mode(config.build_sandbox)?;
    match mode {
        LockMode::Check => {
            run_check_or_canonicalize(home, host, args, true).map(LockResult::Output)
        }
        LockMode::Canonicalize => {
            run_check_or_canonicalize(home, host, args, false).map(LockResult::Output)
        }
        LockMode::Update(opts) => run_update(home, host, &config, args, &opts),
    }
}

fn run_check_or_canonicalize(
    home: &Home,
    host: &Host<'_>,
    args: &LockArgs,
    check: bool,
) -> Result<Output> {
    let (root_dir, _manifest) = manifest::discover_root(host, args.manifest_path.as_deref())?;
    let lock_path = root_dir.join("Cargo.lock");
    let lock = CargoLock::load(host, &lock_path)?;
    let rendered = lock.serialize()?;
    let current = host
        .fs
        .read(&lock_path)
        .map_err(|e| Error::from_io("lock.read", e))?;
    let identical = current == rendered.as_bytes();
    if check {
        if !identical {
            return Err(Error::operational(
                "lock.stale",
                format!(
                    "{} is not in cargo's canonical form; run `xqua lock`",
                    lock_path.display()
                ),
            ));
        }
        let data = json!({
            "path": lock_path.display().to_string(),
            "version": lock.version.number(),
            "packages": lock.packages.len(),
            "identical": true,
        });
        return Ok(Output::new(
            data,
            format!(
                "{} version {} packages={} identical",
                lock_path.display(),
                lock.version.number(),
                lock.packages.len()
            ),
        ));
    }
    let events = EventLog::new(home, host);
    if identical {
        let data = json!({
            "path": lock_path.display().to_string(),
            "version": lock.version.number(),
            "packages": lock.packages.len(),
            "changed": false,
        });
        return Ok(Output::new(
            data,
            format!("{} unchanged", lock_path.display()),
        ));
    }
    events
        .append(
            "lock.requested",
            actor(),
            subject(),
            json!({"path": lock_path.display().to_string()}),
        )
        .map_err(|e| {
            Error::operational(
                "event.append_failed",
                format!("change aborted, requested event failed: {}", e.message),
            )
        })?;
    let changed = lock.write(host, &home.cas_tmp(), &lock_path)?;
    if changed {
        events
            .append(
                "lock.completed",
                actor(),
                subject(),
                json!({"path": lock_path.display().to_string()}),
            )
            .map_err(event_after_change)?;
    }
    let data = json!({
        "path": lock_path.display().to_string(),
        "version": lock.version.number(),
        "packages": lock.packages.len(),
        "changed": changed,
    });
    Ok(Output::new(
        data,
        format!("{} rewritten", lock_path.display()),
    ))
}

// ceiling: xqua lock --update delegates resolution to the adopted toolchain
// bin/cargo (requiring a cargo component), revisit: Section F.18 native
// sparse-index resolver behind the same CLI contract.
fn run_update(
    home: &Home,
    host: &Host<'_>,
    config: &Config,
    args: &LockArgs,
    opts: &UpdateOpts,
) -> Result<LockResult> {
    let (root_dir, _root_manifest) = manifest::discover_root(host, args.manifest_path.as_deref())?;
    let workspace_root = host
        .fs
        .canonicalize(&root_dir)
        .map_err(|e| Error::from_io("lock.read", e))?;
    let canon_manifest = workspace_root.join("Cargo.toml");
    let workspace = manifest::load_workspace(host, &canon_manifest)?;

    let xqua_lock = XquaLock::load(host, &workspace_root.join("xqua.lock"))?;
    let recorded = toolchain::recorded_channel(
        host,
        &workspace_root,
        xqua_lock.as_ref(),
        xqua_eco_rust::HOST_TRIPLE,
    )?;
    let probe = RealProbe;
    let resolved = toolchain::resolve(
        host,
        &probe,
        &workspace_root,
        recorded.as_deref(),
        xqua_eco_rust::HOST_TRIPLE,
    )?;
    if xqua_lock
        .as_ref()
        .is_some_and(|lock| lock.pin_for(&resolved.identity.host).is_some())
    {
        toolchain::check_locked(&resolved, xqua_lock.as_ref())?;
    }
    let raw_cargo = resolved.cargo.clone().ok_or_else(|| {
        Error::operational(
            "toolchain.component_missing",
            format!(
                "toolchain {} has no cargo binary; xqua lock --update requires cargo",
                resolved.channel
            ),
        )
    })?;
    let raw_rustc = resolved.rustc.clone();
    let canon_cargo = host
        .fs
        .canonicalize(&raw_cargo)
        .unwrap_or_else(|_| raw_cargo.clone());
    let canon_rustc = host
        .fs
        .canonicalize(&raw_rustc)
        .unwrap_or_else(|_| raw_rustc.clone());

    let lock_path = workspace_root.join("Cargo.lock");
    let before_bytes = match host.fs.read(&lock_path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(Error::from_io("lock.read", e)),
    };
    if before_bytes.is_none() && !opts.packages.is_empty() {
        return Err(Error::operational(
            "lock.missing",
            format!(
                "{} does not exist; generate it before updating specific packages",
                lock_path.display()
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

    let sandbox = lock_sandbox(
        &workspace_root,
        scratch.path(),
        &raw_cargo,
        &canon_cargo,
        &raw_rustc,
        &canon_rustc,
        opts.offline,
        opts.sandbox,
    );
    xqua_os::predict_status(&sandbox).map_err(sandbox_error)?;

    let mut env = default_env(&BTreeMap::new());
    if let Some(tc_bin) = canon_cargo.parent() {
        prepend_path(&mut env, tc_bin);
    }
    env.insert(
        "CARGO".to_string(),
        canon_cargo.to_string_lossy().into_owned(),
    );
    env.insert(
        "RUSTC".to_string(),
        canon_rustc.to_string_lossy().into_owned(),
    );
    env.insert(
        "CARGO_HOME".to_string(),
        cargo_home.to_string_lossy().into_owned(),
    );
    env.insert(
        "CARGO_REGISTRIES_CRATES_IO_PROTOCOL".to_string(),
        "sparse".to_string(),
    );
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
    if opts.offline {
        env.insert("CARGO_NET_OFFLINE".to_string(), "true".to_string());
    }

    let argv = build_cargo_argv(before_bytes.is_some(), &canon_manifest, opts);
    let events = EventLog::new(home, host);
    events
        .append(
            "lock.requested",
            actor(),
            subject(),
            json!({
                "path": lock_path.display().to_string(),
                "mode": "update",
                "offline": opts.offline,
                "packages": opts.packages,
                "precise": opts.precise,
            }),
        )
        .map_err(|e| {
            Error::operational(
                "event.append_failed",
                format!("change aborted, requested event failed: {}", e.message),
            )
        })?;

    let mut scheduler = Scheduler::new(home, host, Budget::from_config(config));
    if let Ok(exe) = std::env::current_exe() {
        scheduler = scheduler.with_supervisor(exe);
    }
    let run_result = scheduler.run_ephemeral(EphemeralRequest {
        program: canon_cargo,
        argv,
        workdir: workspace_root.clone(),
        env,
        cancel: None,
        sandbox: Some(sandbox),
        stdio: EphemeralStdio::PipedNullStdin,
        sink: if args.json {
            Box::new(EnvelopeSink)
        } else {
            Box::new(CliSink)
        },
    });
    drop(scratch);

    let outcome = match run_result {
        Ok(outcome) => outcome,
        Err(error) => {
            return Err(rollback_and_fail(
                home,
                host,
                &events,
                &lock_path,
                before_bytes.as_deref(),
                error,
            ));
        }
    };

    let exit = outcome.outcome.exit_code();
    let stderr_text = String::from_utf8_lossy(&outcome.stderr).into_owned();
    if exit != 0 {
        if let Err(rollback_err) = restore_lock(home, host, &lock_path, before_bytes.as_deref()) {
            let _ = events.append(
                "lock.failed",
                actor(),
                subject(),
                json!({
                    "path": lock_path.display().to_string(),
                    "code": rollback_err.code,
                }),
            );
            return Err(rollback_err);
        }
        let _ = events.append(
            "lock.failed",
            actor(),
            subject(),
            json!({
                "path": lock_path.display().to_string(),
                "exit": exit,
            }),
        );
        let data = json!({
            "exit": exit,
            "path": lock_path.display().to_string(),
            "version": Value::Null,
            "packages": Value::Null,
            "changed": false,
            "offline": opts.offline,
            "toolchain": resolved.channel,
            "sandbox": outcome.sandbox,
            "duration_ms": outcome.duration_ms,
            "stderr": stderr_text,
            "stderr_truncated": outcome.stderr_truncated,
        });
        return Ok(LockResult::Exit {
            data,
            human: String::new(),
            exit,
        });
    }

    let post = (|| -> Result<(CargoLock, Vec<u8>)> {
        let lock = CargoLock::load(host, &lock_path)?;
        workspace.validate_lock(host, &lock)?;
        let _ = lock.write(host, &home.cas_tmp(), &lock_path)?;
        let after_bytes = host
            .fs
            .read(&lock_path)
            .map_err(|e| Error::from_io("lock.read", e))?;
        Ok((lock, after_bytes))
    })();

    let (lock, after_bytes) = match post {
        Ok(ok) => ok,
        Err(error) => {
            return Err(rollback_and_fail(
                home,
                host,
                &events,
                &lock_path,
                before_bytes.as_deref(),
                error,
            ));
        }
    };

    let changed = before_bytes.as_deref() != Some(after_bytes.as_slice());
    let version = lock.version.number();
    let packages = lock.packages.len();
    events
        .append(
            "lock.completed",
            actor(),
            subject(),
            json!({
                "path": lock_path.display().to_string(),
                "mode": "update",
                "version": version,
                "packages": packages,
                "changed": changed,
            }),
        )
        .map_err(event_after_change)?;

    let data = json!({
        "exit": 0,
        "path": lock_path.display().to_string(),
        "version": version,
        "packages": packages,
        "changed": changed,
        "offline": opts.offline,
        "toolchain": resolved.channel,
        "sandbox": outcome.sandbox,
        "duration_ms": outcome.duration_ms,
        "stderr": stderr_text,
        "stderr_truncated": outcome.stderr_truncated,
    });
    let human = if changed {
        format!(
            "{} updated (version {} packages={})",
            lock_path.display(),
            version,
            packages
        )
    } else {
        format!(
            "{} unchanged (version {} packages={})",
            lock_path.display(),
            version,
            packages
        )
    };
    Ok(LockResult::Exit {
        data,
        human,
        exit: 0,
    })
}

fn rollback_and_fail(
    home: &Home,
    host: &Host<'_>,
    events: &EventLog<'_>,
    lock_path: &Path,
    before_bytes: Option<&[u8]>,
    error: Error,
) -> Error {
    let final_err = match restore_lock(home, host, lock_path, before_bytes) {
        Ok(()) => error,
        Err(rollback_err) => rollback_err,
    };
    let _ = events.append(
        "lock.failed",
        actor(),
        subject(),
        json!({
            "path": lock_path.display().to_string(),
            "code": final_err.code,
        }),
    );
    final_err
}

fn restore_lock(
    home: &Home,
    host: &Host<'_>,
    lock_path: &Path,
    before_bytes: Option<&[u8]>,
) -> Result<()> {
    match before_bytes {
        Some(bytes) => {
            if host.fs.read(lock_path).ok().as_deref() == Some(bytes) {
                return Ok(());
            }
            xqua_os::atomic_write_mode(host.fs, &home.cas_tmp(), lock_path, bytes, 0o644).map_err(
                |e| {
                    Error::invariant(
                        "lock.rollback_failed",
                        format!("failed to restore {} after error: {e}", lock_path.display()),
                    )
                },
            )
        }
        None => match host.fs.remove_file(lock_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::invariant(
                "lock.rollback_failed",
                format!(
                    "failed to remove newly created {} after error: {e}",
                    lock_path.display()
                ),
            )),
        },
    }
}

fn sandbox_error(error: std::io::Error) -> Error {
    let message = error.to_string();
    if error.kind() == std::io::ErrorKind::Unsupported || message.contains("sandbox.unsupported") {
        Error::operational(
            "sandbox.unsupported",
            "OS sandbox cannot enforce the requested policy",
        )
    } else {
        Error::operational("sandbox.setup_failed", message)
    }
}

fn build_cargo_argv(has_lock: bool, manifest_path: &Path, opts: &UpdateOpts) -> Vec<String> {
    let subcmd = if has_lock {
        "update"
    } else {
        "generate-lockfile"
    };
    let mut argv = vec![
        "cargo".to_string(),
        subcmd.to_string(),
        "--manifest-path".to_string(),
        manifest_path.to_string_lossy().into_owned(),
    ];
    if opts.offline {
        argv.push("--offline".to_string());
    }
    for spec in &opts.packages {
        argv.push("-p".to_string());
        argv.push(spec.clone());
    }
    if let Some(ver) = &opts.precise {
        argv.push("--precise".to_string());
        argv.push(ver.clone());
    }
    argv
}

#[allow(clippy::too_many_arguments)]
fn lock_sandbox(
    workspace_root: &Path,
    scratch_dir: &Path,
    raw_cargo: &Path,
    canon_cargo: &Path,
    raw_rustc: &Path,
    canon_rustc: &Path,
    offline: bool,
    mode: SandboxMode,
) -> SandboxPolicy {
    let mut ro_paths = Vec::new();
    for candidate in [
        xqua_os::toolchain_root(canon_cargo),
        xqua_os::toolchain_link_root(raw_cargo),
        xqua_os::toolchain_root(canon_rustc),
        xqua_os::toolchain_link_root(raw_rustc),
    ]
    .into_iter()
    .flatten()
    {
        if !ro_paths.contains(&candidate) {
            ro_paths.push(candidate);
        }
    }
    let network = !offline;
    SandboxPolicy {
        mode,
        ro_paths,
        rw_paths: vec![workspace_root.to_path_buf(), scratch_dir.to_path_buf()],
        optional_ro_paths: xqua_os::system_optional_ro(network),
        rw_files: vec![xqua_os::dev_null()],
        network,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn base_args() -> LockArgs {
        LockArgs {
            check: false,
            manifest_path: None,
            update: false,
            package: Vec::new(),
            precise: None,
            offline: false,
            sandbox: None,
            json: false,
        }
    }

    #[test]
    fn test_into_mode_valid_variants() {
        let args = base_args();
        assert_eq!(
            args.into_mode(SandboxMode::Auto).unwrap(),
            LockMode::Canonicalize
        );

        let mut check_args = base_args();
        check_args.check = true;
        assert_eq!(
            check_args.into_mode(SandboxMode::Auto).unwrap(),
            LockMode::Check
        );

        let mut upd = base_args();
        upd.update = true;
        upd.package = vec!["serde".into()];
        upd.precise = Some("1.0.210".into());
        upd.offline = true;
        upd.sandbox = Some("require".into());
        assert_eq!(
            upd.into_mode(SandboxMode::Auto).unwrap(),
            LockMode::Update(UpdateOpts {
                packages: vec!["serde".into()],
                precise: Some("1.0.210".into()),
                offline: true,
                sandbox: SandboxMode::Require,
            })
        );
    }

    #[test]
    fn test_into_mode_rejects_illegal_combinations() {
        let mut conflict = base_args();
        conflict.check = true;
        conflict.update = true;
        let err = conflict.into_mode(SandboxMode::Auto).unwrap_err();
        assert_eq!(err.code, "lock.conflicting_flags");
        assert_eq!(err.exit, xqua_os::EXIT_USAGE);

        for args in [
            {
                let mut a = base_args();
                a.offline = true;
                a
            },
            {
                let mut a = base_args();
                a.package = vec!["foo".into()];
                a
            },
            {
                let mut a = base_args();
                a.precise = Some("1.0.0".into());
                a
            },
            {
                let mut a = base_args();
                a.sandbox = Some("off".into());
                a
            },
        ] {
            let err = args.clone().into_mode(SandboxMode::Auto).unwrap_err();
            assert_eq!(err.code, "lock.update_required");
            assert_eq!(err.exit, xqua_os::EXIT_USAGE);
            let mut with_check = args;
            with_check.check = true;
            let err = with_check.into_mode(SandboxMode::Auto).unwrap_err();
            assert_eq!(err.code, "lock.update_required");
        }

        let mut no_pkg_precise = base_args();
        no_pkg_precise.update = true;
        no_pkg_precise.precise = Some("1.0.0".into());
        assert_eq!(
            no_pkg_precise
                .into_mode(SandboxMode::Auto)
                .unwrap_err()
                .code,
            "lock.bad_precise"
        );

        let mut two_pkg_precise = base_args();
        two_pkg_precise.update = true;
        two_pkg_precise.package = vec!["a".into(), "b".into()];
        two_pkg_precise.precise = Some("1.0.0".into());
        assert_eq!(
            two_pkg_precise
                .into_mode(SandboxMode::Auto)
                .unwrap_err()
                .code,
            "lock.bad_precise"
        );

        for bad in ["", "-foo", "--manifest-path"] {
            let mut a = base_args();
            a.update = true;
            a.package = vec![bad.into()];
            let err = a.into_mode(SandboxMode::Auto).unwrap_err();
            assert_eq!(err.code, "lock.bad_arg", "package {bad:?}");
            assert_eq!(err.exit, xqua_os::EXIT_USAGE);

            let mut b = base_args();
            b.update = true;
            b.package = vec!["ok".into()];
            b.precise = Some(bad.into());
            let err = b.into_mode(SandboxMode::Auto).unwrap_err();
            assert_eq!(err.code, "lock.bad_arg", "precise {bad:?}");
            assert_eq!(err.exit, xqua_os::EXIT_USAGE);
        }

        let mut bad_sb = base_args();
        bad_sb.update = true;
        bad_sb.sandbox = Some("bogus".into());
        let err = bad_sb.into_mode(SandboxMode::Auto).unwrap_err();
        assert_eq!(err.code, "lock.bad_sandbox");
        assert_eq!(err.exit, xqua_os::EXIT_USAGE);
    }

    #[test]
    fn test_build_cargo_argv() {
        let manifest = PathBuf::from("/ws/Cargo.toml");
        let gen_opts = UpdateOpts {
            packages: Vec::new(),
            precise: None,
            offline: true,
            sandbox: SandboxMode::Auto,
        };
        assert_eq!(
            build_cargo_argv(false, &manifest, &gen_opts),
            [
                "cargo",
                "generate-lockfile",
                "--manifest-path",
                "/ws/Cargo.toml",
                "--offline",
            ]
        );

        let upd_opts = UpdateOpts {
            packages: vec!["serde".into()],
            precise: Some("1.0.210".into()),
            offline: false,
            sandbox: SandboxMode::Require,
        };
        assert_eq!(
            build_cargo_argv(true, &manifest, &upd_opts),
            [
                "cargo",
                "update",
                "--manifest-path",
                "/ws/Cargo.toml",
                "-p",
                "serde",
                "--precise",
                "1.0.210",
            ]
        );
    }

    #[test]
    fn test_lock_sandbox_offline_vs_online() {
        let ws = PathBuf::from("/tmp/ws");
        let scratch = PathBuf::from("/tmp/scratch");
        let raw_cargo = PathBuf::from("/opt/tc/bin/cargo");
        let raw_rustc = PathBuf::from("/opt/tc/bin/rustc");

        let offline = lock_sandbox(
            &ws,
            &scratch,
            &raw_cargo,
            &raw_cargo,
            &raw_rustc,
            &raw_rustc,
            true,
            SandboxMode::Require,
        );
        assert!(!offline.network);
        assert_eq!(offline.mode, SandboxMode::Require);
        assert_eq!(offline.rw_paths, vec![ws.clone(), scratch.clone()]);
        assert_eq!(offline.ro_paths, vec![PathBuf::from("/opt/tc")]);
        assert!(
            !offline
                .optional_ro_paths
                .contains(&PathBuf::from("/run/systemd/resolve"))
        );

        let online = lock_sandbox(
            &ws,
            &scratch,
            &raw_cargo,
            &raw_cargo,
            &raw_rustc,
            &raw_rustc,
            false,
            SandboxMode::Auto,
        );
        assert!(online.network);
        assert_eq!(online.mode, SandboxMode::Auto);
        assert!(
            online
                .optional_ro_paths
                .contains(&PathBuf::from("/run/systemd/resolve"))
        );
    }
}
