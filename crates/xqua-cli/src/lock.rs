//! `xqua lock`: serialize `Cargo.lock` byte for byte, check canonical form, or
//! generate/update `Cargo.lock` from `Cargo.toml` via the native sparse
//! resolver (or `--via cargo`).

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use clap::Args;
use serde_json::{Value, json};
use xqua_build::{Budget, EphemeralRequest, EphemeralStdio, Scheduler, default_env};
use xqua_eco_rust::{
    CargoLock,
    build_manifest::{parse_build_manifest_with_root, parse_root},
    manifest,
    resolve::{ResolveRequest, ResolverVersion, UpdateSpec, parse_msrv, preflight_native_support},
    toolchain::{self, RealProbe},
    xqua_lock::XquaLock,
};
use xqua_fetch::index_client::{IndexResolveOptions, resolve_lock};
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
    /// Update `Cargo.lock` from `Cargo.toml`.
    #[arg(long)]
    pub update: bool,
    /// Generate a fresh `Cargo.lock` v4 from `Cargo.toml`.
    #[arg(long)]
    pub generate: bool,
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
    /// Refresh workspace path-package versions only, without resolving registry dependencies (requires `--update`).
    #[arg(short = 'w', long = "workspace")]
    pub workspace: bool,
    /// Resolve without network access (requires `--update` or `--generate`).
    #[arg(long)]
    pub offline: bool,
    /// Bypass index cache TTL and revalidate via conditional GET (requires `--update` or `--generate`).
    #[arg(long)]
    pub refresh: bool,
    /// Sparse registry URL override (crates.io or loopback test registry).
    #[arg(long, value_name = "URL")]
    pub registry: Option<String>,
    /// Resolution engine override (`cargo` delegates to the adopted toolchain's `bin/cargo`).
    #[arg(long, value_name = "ENGINE")]
    pub via: Option<String>,
    /// Sandbox mode for `--via cargo`: auto, require, or off.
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
    /// `--update` / `--generate` result (exits with `exit`; JSON `"ok": exit == 0`).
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
enum ResolveKind {
    Generate,
    Update {
        packages: Vec<String>,
        precise: Option<String>,
        workspace: bool,
    },
}

#[derive(Debug, PartialEq, Eq)]
enum ResolveEngine {
    Native,
    Cargo,
}

#[derive(Debug, PartialEq, Eq)]
struct ResolveOpts {
    kind: ResolveKind,
    offline: bool,
    refresh: bool,
    registry: Option<String>,
    engine: ResolveEngine,
    sandbox: SandboxMode,
}

#[derive(Debug, PartialEq, Eq)]
enum LockMode {
    Check,
    Canonicalize,
    Resolve(ResolveOpts),
}

impl LockArgs {
    fn into_mode(self, default_sandbox: SandboxMode) -> Result<LockMode> {
        if self.check && (self.update || self.generate) {
            return Err(Error::usage(
                "lock.conflicting_flags",
                "--check cannot be combined with --update or --generate",
            ));
        }
        if self.update && self.generate {
            return Err(Error::usage(
                "lock.conflicting_flags",
                "--generate cannot be combined with --update",
            ));
        }
        let is_resolve = self.update || self.generate;
        let has_resolve_flag = !self.package.is_empty()
            || self.precise.is_some()
            || self.workspace
            || self.offline
            || self.refresh
            || self.registry.is_some()
            || self.via.is_some()
            || self.sandbox.is_some();
        if !is_resolve {
            if has_resolve_flag {
                return Err(Error::usage(
                    "lock.update_required",
                    "--package, --precise, --workspace, --offline, --refresh, --registry, --via, and --sandbox require --update or --generate",
                ));
            }
            return Ok(if self.check {
                LockMode::Check
            } else {
                LockMode::Canonicalize
            });
        }
        if self.generate && (!self.package.is_empty() || self.precise.is_some() || self.workspace) {
            return Err(Error::usage(
                "lock.update_required",
                "--package, --precise, and --workspace require --update",
            ));
        }
        if self.workspace && (!self.package.is_empty() || self.precise.is_some()) {
            return Err(Error::usage(
                "lock.conflicting_flags",
                "--workspace cannot be combined with --package or --precise",
            ));
        }
        if self.offline && self.refresh {
            return Err(Error::usage(
                "lock.conflicting_flags",
                "--offline cannot be combined with --refresh",
            ));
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
        if let Some(url) = &self.registry
            && (url.is_empty() || url.starts_with('-'))
        {
            return Err(Error::usage(
                "lock.bad_arg",
                format!("invalid --registry value {url:?}"),
            ));
        }
        let sandbox = match &self.sandbox {
            Some(text) => SandboxMode::parse(text).ok_or_else(|| {
                Error::usage("lock.bad_sandbox", "sandbox must be auto, require, or off")
            })?,
            None => default_sandbox,
        };
        let engine = match self.via.as_deref() {
            None => ResolveEngine::Native,
            Some("cargo") => ResolveEngine::Cargo,
            Some(_) => {
                return Err(Error::operational(
                    "conformance.unsupported",
                    "the only --via engine is cargo; omit --via for the native resolver or pass --via cargo",
                ));
            }
        };
        if self.sandbox.is_some() && engine == ResolveEngine::Native {
            return Err(Error::usage(
                "lock.sandbox_requires_via_cargo",
                "--sandbox requires --via cargo; the native resolver runs in-process without a subprocess",
            ));
        }
        let kind = if self.generate {
            ResolveKind::Generate
        } else {
            ResolveKind::Update {
                packages: self.package,
                precise: self.precise,
                workspace: self.workspace,
            }
        };
        Ok(LockMode::Resolve(ResolveOpts {
            kind,
            offline: self.offline,
            refresh: self.refresh,
            registry: self.registry,
            engine,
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
    if let Some(go) = go_lock_prelude(home, host, args, &mode)? {
        return Ok(go);
    }
    if let Some(py) = py_lock_prelude(home, host, args, &mode)? {
        return Ok(py);
    }
    if let Some(js) = js_lock_prelude(home, host, args, &mode)? {
        return Ok(js);
    }
    match mode {
        LockMode::Check => {
            run_check_or_canonicalize(home, host, args, true).map(LockResult::Output)
        }
        LockMode::Canonicalize => {
            run_check_or_canonicalize(home, host, args, false).map(LockResult::Output)
        }
        LockMode::Resolve(opts) => match opts.engine {
            ResolveEngine::Native => run_native_resolve(home, host, &config, args, &opts),
            ResolveEngine::Cargo => run_update_via_cargo(home, host, &config, args, &opts),
        },
    }
}

fn go_lock_prelude(
    _home: &Home,
    host: &Host<'_>,
    args: &LockArgs,
    mode: &LockMode,
) -> Result<Option<LockResult>> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("lock.cwd", e))?;
    let start = args
        .manifest_path
        .as_ref()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or(cwd);
    let explicit = args
        .manifest_path
        .as_deref()
        .filter(|p| host.fs.metadata(p).is_ok_and(|meta| !meta.is_dir));
    let Ok(detected) = xqua_eco_js::discover_workspace(host, &start, None, explicit) else {
        return Ok(None);
    };
    xqua_eco_js::detect::check_go_lock_supported(&detected)?;
    if !detected.auto_go {
        return Ok(None);
    }
    let go_only = detected.kind == xqua_eco_js::EcosystemKind::Go
        && detected.cargo_manifest.is_none()
        && detected.js_manifest.is_none()
        && detected.py_manifest.is_none();
    if go_only && matches!(mode, LockMode::Resolve(_)) {
        return Err(Error::usage(
            "lock.go_generate_unsupported",
            "xqua lock --generate and --update do not resolve go.mod or go.sum",
        ));
    }
    let Some(lock_path) = detected.go_sum.clone().or(detected.go_work_sum.clone()) else {
        return Ok(None);
    };
    if !matches!(mode, LockMode::Check | LockMode::Canonicalize) {
        return Ok(None);
    }
    let parsed = xqua_eco_go::load_go_sum(host, &lock_path, true)?;
    // A Go module with a sidecar `bun.lock` is still checked as Go. Falling
    // through would fail `js.lockfile_unsupported` before `go.sum` is reported.
    let sidecar_js = detected.cargo_lock.is_none()
        && detected.js_lock.is_none()
        && !detected.unsupported_js_locks.is_empty();
    if !go_only && !sidecar_js {
        return Ok(None);
    }
    let data = json!({
        "path": lock_path.display().to_string(),
        "packages": parsed.entries.len(),
        "identical": true,
        "ecosystem": "go",
    });
    Ok(Some(LockResult::Output(Output::new(
        data,
        format!("{} packages={}", lock_path.display(), parsed.entries.len()),
    ))))
}

fn py_lock_prelude(
    _home: &Home,
    host: &Host<'_>,
    args: &LockArgs,
    mode: &LockMode,
) -> Result<Option<LockResult>> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("lock.cwd", e))?;
    let start = args
        .manifest_path
        .as_ref()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or(cwd);
    let explicit = args
        .manifest_path
        .as_deref()
        .filter(|p| host.fs.metadata(p).is_ok_and(|meta| !meta.is_dir));
    let Ok(detected) = xqua_eco_js::discover_workspace(host, &start, None, explicit) else {
        return Ok(None);
    };
    xqua_eco_js::detect::check_py_lock_supported(&detected)?;
    if !detected.auto_py {
        return Ok(None);
    }
    let python_only = detected.kind == xqua_eco_js::EcosystemKind::Python
        && detected.cargo_manifest.is_none()
        && detected.js_manifest.is_none();
    if python_only && matches!(mode, LockMode::Resolve(_)) {
        return Err(Error::usage(
            "lock.py_generate_unsupported",
            "xqua lock --generate and --update do not resolve uv.lock or pylock.toml",
        ));
    }
    let Some(lock_path) = detected.py_lock.clone() else {
        return Ok(None);
    };
    if !matches!(mode, LockMode::Check | LockMode::Canonicalize) {
        return Ok(None);
    }
    let parsed = xqua_eco_python::PyLockfile::load(host, &lock_path)?;
    parsed.check_canonical()?;
    if let Some(manifest) = &detected.py_manifest {
        let workspace = xqua_eco_python::PyWorkspace::load(host, manifest)?;
        parsed.validate_workspace(&workspace)?;
    }
    if !python_only {
        return Ok(None);
    }
    let data = json!({
        "path": lock_path.display().to_string(),
        "packages": parsed.entries.len(),
        "identical": true,
        "ecosystem": "python",
    });
    Ok(Some(LockResult::Output(Output::new(
        data,
        format!("{} packages={}", lock_path.display(), parsed.entries.len()),
    ))))
}

fn js_lock_prelude(
    home: &Home,
    host: &Host<'_>,
    args: &LockArgs,
    mode: &LockMode,
) -> Result<Option<LockResult>> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("lock.cwd", e))?;
    let start = args
        .manifest_path
        .as_ref()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or(cwd);
    let explicit = args
        .manifest_path
        .as_deref()
        .filter(|p| host.fs.metadata(p).is_ok_and(|meta| !meta.is_dir));
    let Ok(detected) = xqua_eco_js::discover_workspace(host, &start, None, explicit) else {
        return Ok(None);
    };
    // Nested JS recorded on a Rust, Python, or Go workspace is not part of
    // auto `xqua lock`. `--eco js` and a cwd inside that tree use kind Js.
    if !matches!(
        detected.kind,
        xqua_eco_js::EcosystemKind::Js | xqua_eco_js::EcosystemKind::Polyglot
    ) {
        return Ok(None);
    }
    xqua_eco_js::detect::check_js_lock_supported(&detected)?;
    let js_only =
        detected.kind == xqua_eco_js::EcosystemKind::Js && detected.cargo_manifest.is_none();
    if js_only && let LockMode::Resolve(opts) = mode {
        let lock_name = detected
            .js_lock
            .as_deref()
            .and_then(|p| p.file_name())
            .and_then(|name| name.to_str());
        if matches!(
            lock_name,
            Some("pnpm-lock.yaml" | "bun.lock" | "yarn.lock" | "deno.lock")
        ) {
            let name = lock_name.unwrap_or("lockfile");
            return Err(Error::usage(
                "lock.js_generate_unsupported",
                format!(
                    "xqua lock --generate and --update do not resolve {name}; {name} is check-only"
                ),
            ));
        }
        return run_js_resolve(home, host, &detected, opts).map(Some);
    }
    let Some(lock_path) = detected.js_lock.clone() else {
        return Ok(None);
    };
    if !matches!(mode, LockMode::Check | LockMode::Canonicalize) {
        return Ok(None);
    }
    let check = matches!(mode, LockMode::Check);
    let bytes = host
        .fs
        .read(&lock_path)
        .map_err(|e| Error::from_io("lock.read", e))?;
    let sorted = xqua_eco_js::PackageLock::check_canonical_path(&bytes, &lock_path)?;
    let lock_name = lock_path.file_name().and_then(|name| name.to_str());
    let check_only_name = matches!(
        lock_name,
        Some("pnpm-lock.yaml" | "bun.lock" | "yarn.lock" | "deno.lock")
    );
    if !sorted && (check_only_name || check) {
        let message = if check_only_name {
            format!(
                "{} is not in canonical form; xqua lock does not rewrite {}",
                lock_path.display(),
                lock_name.unwrap_or("lockfile")
            )
        } else {
            format!(
                "{} is not in canonical form; run `xqua lock`",
                lock_path.display()
            )
        };
        return Err(Error::operational("js.lock_invalid", message));
    }
    if !check && !sorted && !check_only_name {
        let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
            Error::operational("js.lock_invalid", format!("package-lock.json: {e}"))
        })?;
        let rendered = serde_json::to_vec_pretty(&value).map_err(|e| {
            Error::operational("js.lock_invalid", format!("package-lock.json: {e}"))
        })?;
        xqua_os::atomic_write(
            host.fs,
            &home.cas_tmp(),
            &lock_path,
            &rendered,
            xqua_os::FileMode::Private,
        )?;
    }
    let parsed = xqua_eco_js::PackageLock::load(host, &lock_path)?;
    if detected.js_manifest.is_some() {
        let ws_root = detected
            .js_manifest
            .as_ref()
            .and_then(|path| path.parent())
            .unwrap_or(detected.root.as_path());
        let ws = xqua_eco_js::JsWorkspace::load(host, ws_root)?;
        parsed.validate_workspace(&ws)?;
    }
    if detected.cargo_lock.is_some() && !js_only {
        return Ok(None);
    }
    let data = json!({
        "path": lock_path.display().to_string(),
        "lockfile_version": parsed.lockfile_version,
        "packages": parsed.packages.len(),
        "identical": sorted || !check,
        "ecosystem": "js",
    });
    Ok(Some(LockResult::Output(Output::new(
        data,
        format!(
            "{} lockfileVersion {} packages={}",
            lock_path.display(),
            parsed.lockfile_version,
            parsed.packages.len()
        ),
    ))))
}

fn run_js_resolve(
    home: &Home,
    host: &Host<'_>,
    detected: &xqua_eco_js::DetectedWorkspace,
    opts: &ResolveOpts,
) -> Result<LockResult> {
    if opts.engine == ResolveEngine::Cargo {
        return Err(Error::usage(
            "lock.js_flag_unsupported",
            "--via cargo is not supported for JavaScript workspaces",
        ));
    }
    let (generate_fresh, packages, precise_raw, workspace_only) = match &opts.kind {
        ResolveKind::Generate => (true, &[][..], None, false),
        ResolveKind::Update {
            packages,
            precise,
            workspace,
        } => (false, packages.as_slice(), precise.as_deref(), *workspace),
    };
    if workspace_only {
        return Err(Error::usage(
            "lock.js_flag_unsupported",
            "--workspace is not supported for JavaScript workspaces",
        ));
    }
    let Some(manifest_path) = detected.js_manifest.as_deref() else {
        return Err(Error::operational(
            "js.manifest_invalid",
            "package.json is required for xqua lock --generate/--update",
        ));
    };
    let ws_root = manifest_path.parent().unwrap_or(detected.root.as_path());
    let lock_path = ws_root.join("package-lock.json");
    let before_bytes = match host.fs.read(&lock_path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(Error::from_io("lock.read", e)),
    };
    if !generate_fresh && !packages.is_empty() && before_bytes.is_none() {
        return Err(Error::operational(
            "lock.missing",
            format!(
                "{} does not exist; generate it before updating specific packages",
                lock_path.display()
            ),
        ));
    }
    let ws = xqua_eco_js::JsWorkspace::load(host, ws_root)?;
    let existing_lock = if !generate_fresh && before_bytes.is_some() {
        Some(xqua_eco_js::PackageLock::load(host, &lock_path)?)
    } else {
        None
    };

    let mode_label = if generate_fresh { "generate" } else { "update" };
    let events = EventLog::new(home, host);
    events
        .append(
            "lock.requested",
            actor(),
            subject(),
            json!({
                "path": lock_path.display().to_string(),
                "mode": mode_label,
                "ecosystem": "js",
                "engine": "native",
                "offline": opts.offline,
                "refresh": opts.refresh,
                "packages": packages,
                "precise": precise_raw,
            }),
        )
        .map_err(|e| {
            Error::operational(
                "event.append_failed",
                format!("change aborted, requested event failed: {}", e.message),
            )
        })?;

    let started_ns = host.clock.mono_ns();
    let update_packages: BTreeSet<String> = packages.iter().cloned().collect();
    let req = xqua_eco_js::JsResolveRequest {
        workspace: &ws,
        existing_lock: existing_lock.as_ref(),
        generate_fresh,
        update_packages,
        precise: precise_raw,
    };
    let post = (|| -> Result<xqua_eco_js::JsResolveOutcome> {
        let mut client = xqua_fetch::open_npm_packument_client(
            host,
            home,
            opts.registry.as_deref(),
            opts.offline,
            opts.refresh,
        )?;
        let outcome = xqua_eco_js::resolve_npm_lock(&req, &mut client)?;
        let parsed = xqua_eco_js::PackageLock::parse(&outcome.bytes, &lock_path)?;
        parsed.validate_workspace(&ws)?;
        for pkg in parsed.packages.values() {
            if pkg.is_external_tarball()
                && let Some(url) = pkg.resolved.as_deref()
            {
                client.check_url(url)?;
            }
        }
        xqua_os::atomic_write_mode(host.fs, &home.cas_tmp(), &lock_path, &outcome.bytes, 0o644)
            .map_err(|e| Error::from_io("lock.write", e))?;
        Ok(outcome)
    })();
    let duration_ms = host.clock.mono_ns().saturating_sub(started_ns) / 1_000_000;
    let outcome = match post {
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
    let changed = before_bytes.as_deref() != Some(outcome.bytes.as_slice());
    events
        .append(
            "lock.completed",
            actor(),
            subject(),
            json!({
                "path": lock_path.display().to_string(),
                "mode": mode_label,
                "ecosystem": "js",
                "engine": "native",
                "lockfile_version": outcome.lockfile_version,
                "packages": outcome.packages,
                "changed": changed,
            }),
        )
        .map_err(event_after_change)?;

    let data = json!({
        "exit": 0,
        "path": lock_path.display().to_string(),
        "ecosystem": "js",
        "lockfile_version": outcome.lockfile_version,
        "packages": outcome.packages,
        "changed": changed,
        "offline": opts.offline,
        "engine": "native",
        "duration_ms": duration_ms,
    });
    let human = lock_human_summary(
        &lock_path,
        changed,
        i64::from(outcome.lockfile_version),
        outcome.packages,
    );
    Ok(LockResult::Exit {
        data,
        human,
        exit: 0,
    })
}

fn run_check_or_canonicalize(
    home: &Home,
    host: &Host<'_>,
    args: &LockArgs,
    check: bool,
) -> Result<Output> {
    let (root_dir, root_manifest) = manifest::discover_root(host, args.manifest_path.as_deref())?;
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
        // A workspace that only cargo can load has no other check here.
        if let Ok(workspace) = manifest::load_workspace(host, &root_manifest) {
            workspace.check_members_locked(&lock)?;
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

fn resolver_label(v: ResolverVersion) -> &'static str {
    match v {
        ResolverVersion::V1 => "1",
        ResolverVersion::V2 => "2",
        ResolverVersion::V3 => "3",
    }
}

fn run_native_resolve(
    home: &Home,
    host: &Host<'_>,
    config: &Config,
    args: &LockArgs,
    opts: &ResolveOpts,
) -> Result<LockResult> {
    let (root_dir, _root_manifest) = manifest::discover_root(host, args.manifest_path.as_deref())?;
    let workspace_root = xqua_os::simplify_windows_verbatim(
        host.fs
            .canonicalize(&root_dir)
            .map_err(|e| Error::from_io("lock.read", e))?,
    );
    let canon_manifest = workspace_root.join("Cargo.toml");
    let workspace = manifest::load_workspace(host, &canon_manifest)?;

    let (generate_fresh, packages, precise_raw, workspace_only): (
        bool,
        &[String],
        Option<&str>,
        bool,
    ) = match &opts.kind {
        ResolveKind::Generate => (true, &[], None, false),
        ResolveKind::Update {
            packages,
            precise,
            workspace,
        } => (false, packages.as_slice(), precise.as_deref(), *workspace),
    };

    let lock_path = workspace_root.join("Cargo.lock");
    let before_bytes = match host.fs.read(&lock_path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(Error::from_io("lock.read", e)),
    };
    if before_bytes.is_none() && (workspace_only || !packages.is_empty()) {
        return Err(Error::operational(
            "lock.missing",
            format!(
                "{} does not exist; generate it before updating specific packages",
                lock_path.display()
            ),
        ));
    }

    if workspace_only {
        let existing_lock = CargoLock::load(host, &lock_path)?;
        let events = EventLog::new(home, host);
        events
            .append(
                "lock.requested",
                actor(),
                subject(),
                json!({
                    "path": lock_path.display().to_string(),
                    "mode": "update",
                    "engine": "native",
                    "offline": true,
                    "workspace": true,
                }),
            )
            .map_err(|e| {
                Error::operational(
                    "event.append_failed",
                    format!("change aborted, requested event failed: {}", e.message),
                )
            })?;
        let started_ns = host.clock.mono_ns();
        let member_versions: BTreeMap<String, semver::Version> = workspace
            .members
            .iter()
            .map(|m| (m.name.clone(), m.version.clone()))
            .collect();
        let post = (|| -> Result<(CargoLock, Vec<u8>)> {
            let refreshed = existing_lock.refresh_workspace_versions(&member_versions)?;
            workspace.validate_lock_with_registry(host, &refreshed, opts.registry.as_deref())?;
            let _ = refreshed.write(host, &home.cas_tmp(), &lock_path)?;
            let after_bytes = host
                .fs
                .read(&lock_path)
                .map_err(|e| Error::from_io("lock.read", e))?;
            Ok((refreshed, after_bytes))
        })();
        let duration_ms = host.clock.mono_ns().saturating_sub(started_ns) / 1_000_000;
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
        let packages_count = lock.packages.len();
        events
            .append(
                "lock.completed",
                actor(),
                subject(),
                json!({
                    "path": lock_path.display().to_string(),
                    "mode": "update",
                    "engine": "native",
                    "workspace": true,
                    "version": version,
                    "packages": packages_count,
                    "changed": changed,
                }),
            )
            .map_err(event_after_change)?;
        let data = json!({
            "exit": 0,
            "path": lock_path.display().to_string(),
            "version": version,
            "packages": packages_count,
            "changed": changed,
            "offline": true,
            "workspace": true,
            "engine": "native",
            "resolver": "workspace",
            "sandbox": "in-process",
            "duration_ms": duration_ms,
            "stderr": "",
            "stderr_truncated": false,
        });
        let human = lock_human_summary(&lock_path, changed, version, packages_count);
        return Ok(LockResult::Exit {
            data,
            human,
            exit: 0,
        });
    }

    let update_specs = packages
        .iter()
        .map(|s| UpdateSpec::parse(s))
        .collect::<Result<Vec<_>>>()?;
    let precise = precise_raw
        .map(semver::Version::parse)
        .transpose()
        .map_err(|e| {
            Error::usage(
                "lock.bad_arg",
                format!(
                    "invalid --precise version {:?}: {e}",
                    precise_raw.unwrap_or("")
                ),
            )
        })?;

    let existing_lock = if !generate_fresh && before_bytes.is_some() {
        Some(CargoLock::load(host, &lock_path)?)
    } else {
        None
    };

    preflight_native_support(
        host,
        &workspace,
        existing_lock.as_ref(),
        generate_fresh,
        opts.registry.as_deref(),
    )?;

    let root_info = parse_root(host, &canon_manifest)?;
    let closure = manifest::path_closure_manifests(host, &workspace)?;
    let path_packages = closure
        .into_iter()
        .map(|(_, own_ws_root, m)| {
            parse_build_manifest_with_root(host, &m.path, Some(&own_ws_root))
        })
        .collect::<Result<Vec<_>>>()?;

    let member_dirs: BTreeSet<PathBuf> = workspace
        .members
        .iter()
        .map(|m| manifest::normalize(&m.dir))
        .collect();
    let mut msrv_cap = path_packages
        .iter()
        .filter(|p| member_dirs.contains(&manifest::normalize(&p.dir)))
        .filter_map(|p| p.rust_version.as_deref().and_then(parse_msrv))
        .max();
    if msrv_cap.is_none()
        && let Some(xqua_lock) = XquaLock::load(host, &workspace_root.join("xqua.lock"))?
        && let Some(pin) = xqua_lock.pin_for(xqua_eco_rust::HOST_TRIPLE)
    {
        msrv_cap = parse_msrv(&pin.release);
    }

    let mode_label = if generate_fresh { "generate" } else { "update" };
    let events = EventLog::new(home, host);
    events
        .append(
            "lock.requested",
            actor(),
            subject(),
            json!({
                "path": lock_path.display().to_string(),
                "mode": mode_label,
                "engine": "native",
                "offline": opts.offline,
                "refresh": opts.refresh,
                "packages": packages,
                "precise": precise_raw,
            }),
        )
        .map_err(|e| {
            Error::operational(
                "event.append_failed",
                format!("change aborted, requested event failed: {}", e.message),
            )
        })?;

    let started_ns = host.clock.mono_ns();
    let request = ResolveRequest {
        workspace: &workspace,
        root_info: &root_info,
        path_packages,
        existing_lock: existing_lock.as_ref(),
        generate_fresh,
        update_specs,
        precise,
        msrv_cap,
    };
    let index_opts = IndexResolveOptions {
        registry: opts.registry.clone(),
        offline: opts.offline,
        refresh: opts.refresh,
        jobs: Some(config.jobs_cpu),
    };

    let post = (|| -> Result<(CargoLock, ResolverVersion, Vec<u8>)> {
        let outcome = resolve_lock(host, home, &request, &index_opts)?;
        workspace.validate_lock_with_registry(host, &outcome.lock, opts.registry.as_deref())?;
        let _ = outcome.lock.write(host, &home.cas_tmp(), &lock_path)?;
        let after_bytes = host
            .fs
            .read(&lock_path)
            .map_err(|e| Error::from_io("lock.read", e))?;
        Ok((outcome.lock, outcome.resolver_version, after_bytes))
    })();
    let duration_ms = host.clock.mono_ns().saturating_sub(started_ns) / 1_000_000;

    let (lock, resolver_version, after_bytes) = match post {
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
    let packages_count = lock.packages.len();
    let resolver = resolver_label(resolver_version);

    events
        .append(
            "lock.completed",
            actor(),
            subject(),
            json!({
                "path": lock_path.display().to_string(),
                "mode": mode_label,
                "engine": "native",
                "version": version,
                "packages": packages_count,
                "changed": changed,
            }),
        )
        .map_err(event_after_change)?;

    let data = json!({
        "exit": 0,
        "path": lock_path.display().to_string(),
        "version": version,
        "packages": packages_count,
        "changed": changed,
        "offline": opts.offline,
        "engine": "native",
        "resolver": resolver,
        "sandbox": "in-process",
        "duration_ms": duration_ms,
        "stderr": "",
        "stderr_truncated": false,
    });
    let human = lock_human_summary(&lock_path, changed, version, packages_count);
    Ok(LockResult::Exit {
        data,
        human,
        exit: 0,
    })
}

fn run_update_via_cargo(
    home: &Home,
    host: &Host<'_>,
    config: &Config,
    args: &LockArgs,
    opts: &ResolveOpts,
) -> Result<LockResult> {
    if opts.registry.is_some() {
        return Err(Error::operational(
            "conformance.registry_unsupported",
            "--registry is only supported by the native resolver; omit --via cargo",
        ));
    }

    let (root_dir, _root_manifest) = manifest::discover_root(host, args.manifest_path.as_deref())?;
    let workspace_root = xqua_os::simplify_windows_verbatim(
        host.fs
            .canonicalize(&root_dir)
            .map_err(|e| Error::from_io("lock.read", e))?,
    );
    let canon_manifest = workspace_root.join("Cargo.toml");
    let workspace = manifest::load_workspace(host, &canon_manifest)?;

    let (generate_fresh, packages, precise, workspace_only) = match &opts.kind {
        ResolveKind::Generate => (true, &[][..], None, false),
        ResolveKind::Update {
            packages,
            precise,
            workspace,
        } => (false, packages.as_slice(), precise.as_deref(), *workspace),
    };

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
                "toolchain {} has no cargo binary; xqua lock --via cargo requires cargo",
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
    if before_bytes.is_none() && !packages.is_empty() {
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

    let mut sandbox = lock_sandbox(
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
    sandbox.hold_path(&workspace_root)?;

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
    if opts.offline {
        env.insert("CARGO_NET_OFFLINE".to_string(), "true".to_string());
    }

    let argv = build_cargo_argv(
        !generate_fresh && before_bytes.is_some(),
        &canon_manifest,
        opts.offline,
        workspace_only,
        packages,
        precise,
    );
    let mode_label = if generate_fresh { "generate" } else { "update" };
    let events = EventLog::new(home, host);
    events
        .append(
            "lock.requested",
            actor(),
            subject(),
            json!({
                "path": lock_path.display().to_string(),
                "mode": mode_label,
                "engine": "cargo",
                "offline": opts.offline,
                "packages": packages,
                "precise": precise,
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
        workdir: workspace_root,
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
            "engine": "cargo",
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
    let packages_count = lock.packages.len();
    events
        .append(
            "lock.completed",
            actor(),
            subject(),
            json!({
                "path": lock_path.display().to_string(),
                "mode": mode_label,
                "engine": "cargo",
                "version": version,
                "packages": packages_count,
                "changed": changed,
            }),
        )
        .map_err(event_after_change)?;

    let data = json!({
        "exit": 0,
        "path": lock_path.display().to_string(),
        "version": version,
        "packages": packages_count,
        "changed": changed,
        "offline": opts.offline,
        "engine": "cargo",
        "toolchain": resolved.channel,
        "sandbox": outcome.sandbox,
        "duration_ms": outcome.duration_ms,
        "stderr": stderr_text,
        "stderr_truncated": outcome.stderr_truncated,
    });
    let human = lock_human_summary(&lock_path, changed, version, packages_count);
    Ok(LockResult::Exit {
        data,
        human,
        exit: 0,
    })
}

fn lock_human_summary(lock_path: &Path, changed: bool, version: i64, packages: usize) -> String {
    if changed {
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
    }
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

fn build_cargo_argv(
    use_update: bool,
    manifest_path: &Path,
    offline: bool,
    workspace_only: bool,
    packages: &[String],
    precise: Option<&str>,
) -> Vec<String> {
    let subcmd = if use_update {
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
    if offline {
        argv.push("--offline".to_string());
    }
    if workspace_only {
        argv.push("--workspace".to_string());
    }
    for spec in packages {
        argv.push("-p".to_string());
        argv.push(spec.clone());
    }
    if let Some(ver) = precise {
        argv.push("--precise".to_string());
        argv.push(ver.to_string());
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
        deny_ro_paths: Vec::new(),
        ro_override_paths: Vec::new(),
        rw_files: vec![xqua_os::dev_null()],
        network,
        own_loopback: false,
        own_pty: false,
        held_dirs: Vec::new(),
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
            generate: false,
            package: Vec::new(),
            precise: None,
            workspace: false,
            offline: false,
            refresh: false,
            registry: None,
            via: None,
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
        upd.via = Some("cargo".into());
        assert_eq!(
            upd.into_mode(SandboxMode::Auto).unwrap(),
            LockMode::Resolve(ResolveOpts {
                kind: ResolveKind::Update {
                    packages: vec!["serde".into()],
                    precise: Some("1.0.210".into()),
                    workspace: false,
                },
                offline: true,
                refresh: false,
                registry: None,
                engine: ResolveEngine::Cargo,
                sandbox: SandboxMode::Require,
            })
        );

        let mut ws_upd = base_args();
        ws_upd.update = true;
        ws_upd.workspace = true;
        ws_upd.offline = true;
        assert_eq!(
            ws_upd.into_mode(SandboxMode::Auto).unwrap(),
            LockMode::Resolve(ResolveOpts {
                kind: ResolveKind::Update {
                    packages: Vec::new(),
                    precise: None,
                    workspace: true,
                },
                offline: true,
                refresh: false,
                registry: None,
                engine: ResolveEngine::Native,
                sandbox: SandboxMode::Auto,
            })
        );

        let mut gen_args = base_args();
        gen_args.generate = true;
        gen_args.refresh = true;
        gen_args.registry = Some("http://127.0.0.1:8080/".into());
        assert_eq!(
            gen_args.into_mode(SandboxMode::Auto).unwrap(),
            LockMode::Resolve(ResolveOpts {
                kind: ResolveKind::Generate,
                offline: false,
                refresh: true,
                registry: Some("http://127.0.0.1:8080/".into()),
                engine: ResolveEngine::Native,
                sandbox: SandboxMode::Auto,
            })
        );
    }

    #[test]
    fn test_into_mode_rejects_illegal_combinations() {
        for mut conflict in [
            {
                let mut a = base_args();
                a.check = true;
                a.update = true;
                a
            },
            {
                let mut a = base_args();
                a.check = true;
                a.generate = true;
                a
            },
            {
                let mut a = base_args();
                a.generate = true;
                a.update = true;
                a
            },
            {
                let mut a = base_args();
                a.update = true;
                a.offline = true;
                a.refresh = true;
                a
            },
            {
                let mut a = base_args();
                a.generate = true;
                a.offline = true;
                a.refresh = true;
                a
            },
            {
                let mut a = base_args();
                a.update = true;
                a.workspace = true;
                a.package = vec!["foo".into()];
                a
            },
            {
                let mut a = base_args();
                a.update = true;
                a.workspace = true;
                a.precise = Some("1.0.0".into());
                a
            },
        ] {
            let err = conflict.clone().into_mode(SandboxMode::Auto).unwrap_err();
            assert_eq!(err.code, "lock.conflicting_flags");
            assert_eq!(err.exit, xqua_os::EXIT_USAGE);
            conflict.json = true;
            assert_eq!(
                conflict.into_mode(SandboxMode::Auto).unwrap_err().code,
                "lock.conflicting_flags"
            );
        }

        for args in [
            {
                let mut a = base_args();
                a.offline = true;
                a
            },
            {
                let mut a = base_args();
                a.refresh = true;
                a
            },
            {
                let mut a = base_args();
                a.registry = Some("http://127.0.0.1:8080/".into());
                a
            },
            {
                let mut a = base_args();
                a.via = Some("cargo".into());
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
            {
                let mut a = base_args();
                a.generate = true;
                a.package = vec!["foo".into()];
                a
            },
            {
                let mut a = base_args();
                a.generate = true;
                a.precise = Some("1.0.0".into());
                a
            },
            {
                let mut a = base_args();
                a.workspace = true;
                a
            },
            {
                let mut a = base_args();
                a.generate = true;
                a.workspace = true;
                a
            },
        ] {
            let err = args.clone().into_mode(SandboxMode::Auto).unwrap_err();
            assert_eq!(err.code, "lock.update_required");
            assert_eq!(err.exit, xqua_os::EXIT_USAGE);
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

            let mut c = base_args();
            c.generate = true;
            c.registry = Some(bad.into());
            let err = c.into_mode(SandboxMode::Auto).unwrap_err();
            assert_eq!(err.code, "lock.bad_arg", "registry {bad:?}");
            assert_eq!(err.exit, xqua_os::EXIT_USAGE);
        }

        let mut bad_sb = base_args();
        bad_sb.update = true;
        bad_sb.sandbox = Some("bogus".into());
        let err = bad_sb.into_mode(SandboxMode::Auto).unwrap_err();
        assert_eq!(err.code, "lock.bad_sandbox");
        assert_eq!(err.exit, xqua_os::EXIT_USAGE);

        let mut bad_via = base_args();
        bad_via.update = true;
        bad_via.via = Some("npm".into());
        let err = bad_via.into_mode(SandboxMode::Auto).unwrap_err();
        assert_eq!(err.code, "conformance.unsupported");
        assert_eq!(err.exit, xqua_os::EXIT_OPERATIONAL);

        let mut native_sb = base_args();
        native_sb.update = true;
        native_sb.sandbox = Some("require".into());
        let err = native_sb.into_mode(SandboxMode::Auto).unwrap_err();
        assert_eq!(err.code, "lock.sandbox_requires_via_cargo");
        assert_eq!(err.exit, xqua_os::EXIT_USAGE);
    }

    #[test]
    fn test_build_cargo_argv() {
        let manifest = PathBuf::from("/ws/Cargo.toml");
        assert_eq!(
            build_cargo_argv(false, &manifest, true, false, &[], None),
            [
                "cargo",
                "generate-lockfile",
                "--manifest-path",
                "/ws/Cargo.toml",
                "--offline",
            ]
        );

        assert_eq!(
            build_cargo_argv(
                true,
                &manifest,
                false,
                false,
                &["serde".into()],
                Some("1.0.210"),
            ),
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

        assert_eq!(
            build_cargo_argv(true, &manifest, true, true, &[], None),
            [
                "cargo",
                "update",
                "--manifest-path",
                "/ws/Cargo.toml",
                "--offline",
                "--workspace",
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
        // Only Linux has this path.
        assert_eq!(
            online
                .optional_ro_paths
                .contains(&PathBuf::from("/run/systemd/resolve")),
            cfg!(target_os = "linux")
        );
    }
}
