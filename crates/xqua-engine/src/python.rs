//! Virtual `site-packages` and hermetic Python check, lint, fmt, test, build, and run.
//!
//! Environments materialize under `<home>/build/py/envs/<env_key>/site-packages`.
//! Wheels are hardlinked (copy fallback) from `<home>/build/py/store/<pkg_key>`,
//! which is filled from `store/pypi`. Editable workspace packages are `.pth`
//! entries. The worktree never receives a `.venv` or `__pycache__`.
//!
//! Lock acquisition is ascending: rank 21 (`build/py/envs/locks`), then rank 23
//! (`build/py/store/locks`, dropped before rank 26), then rank 26
//! (`build/py/locks`). [`PyPrepared`] declares the rank-26 guard before the
//! rank-21 guard so Rust drops 26 and then 21.
//!
//! Child processes go through [`xqua_build::Scheduler`] (`run_ephemeral` /
//! `run_ephemeral_traced`). This module does not construct `std::process::Command`.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use xqua_build::{
    ActionSpec, Budget, DiagnosticsReport, EphemeralRequest, EphemeralStdio, Mount, ProcessOutcome,
    PyTestRunner, RelPath, Scheduler, Sink, Stream, ToolId, TracedEphemeralRequest,
    compress_diagnostics, materialize_read_patch, parse_mypy_or_ty_text, parse_pyright_json,
    parse_pytest_failures, parse_ruff_json, parse_ruff_json_with_fixes, span_from_failure_location,
};
use xqua_cas::{
    BlobKey, Cas,
    hash::{canonical_json, checkout_id, hash, hex_encode, is_hex64},
};
use xqua_eco_python::{
    PyMarkerEnv, PyProbeInfo, PyToolKind, PyToolchainProbe, PyToolchainSpec, PyWheel, PyWorkspace,
    RealPyProbe, hash_tool_binary, py_build_key, py_env_key, pypi_package_key,
    resolve_locked_py_tool, select_wheel_for_target,
};
use xqua_eco_rust::{HOST_TRIPLE, XquaLock, xqua_lock::PythonToolchainPin};
use xqua_fetch::{PypiFetchOptions, PypiPackageRecord, PypiWheelRequest, fetch_pypi};
use xqua_home::Home;
use xqua_os::{
    Error, FileMode, Host, LockHandle, LockMode, ReadPatchMode, Result, SandboxMode, SandboxPolicy,
    Sharing, TraceRequest, atomic_write, dev_null, lock_with, py_envs_root, py_store_root,
    share_file, sync_dir_path, system_optional_ro, toolchain_root,
};

use crate::fix::{FixPassOutcome, merge_reports, resolve_raw_fix_candidates};

const DOMAIN_PY_SOURCE: &str = "xqua/py-source/v1";
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Python engine phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PyMode {
    Check,
    Lint,
    Fmt,
    Test,
    Build,
    Run,
}

impl PyMode {
    /// Stable CLI spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            PyMode::Check => "check",
            PyMode::Lint => "lint",
            PyMode::Fmt => "fmt",
            PyMode::Test => "test",
            PyMode::Build => "build",
            PyMode::Run => "run",
        }
    }

    /// Test is the only mode that senses ReadPatch impurities.
    pub fn sense_impurities(self) -> bool {
        matches!(self, PyMode::Test)
    }
}

/// Inputs for [`prepare_py`] and [`run_py`].
#[derive(Clone, Debug)]
pub struct PyRunOptions {
    pub mode: PyMode,
    pub workspace_root: PathBuf,
    pub manifest_path: Option<PathBuf>,
    pub sandbox: SandboxMode,
    pub read_patch: ReadPatchMode,
    pub typechecker: Option<String>,
    pub test_runner: Option<String>,
    pub extra_args: Vec<String>,
    pub supervisor: Option<PathBuf>,
    pub offline: bool,
    /// `xqua fmt --check`: pass `ruff format --check` and do not rewrite files.
    pub check: bool,
    pub capability_profile: Option<crate::RuntimeCapabilityProfile>,
}

impl PyRunOptions {
    /// Run `mode` in `workspace_root` with sandbox `auto` and ReadPatch off.
    pub fn new(mode: PyMode, workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            mode,
            workspace_root: workspace_root.into(),
            manifest_path: None,
            sandbox: SandboxMode::Auto,
            read_patch: ReadPatchMode::Off,
            typechecker: None,
            test_runner: None,
            extra_args: Vec::new(),
            supervisor: None,
            offline: true,
            check: false,
            capability_profile: None,
        }
    }
}

/// Narrowed ReadPatch inputs. Never lists `toolchains/python` or `build/py/store`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyReadPatch {
    pub allowed_external_ro: Vec<PathBuf>,
    pub sense_impurities: bool,
}

/// Owner record at `build/py/owners/<buildkey>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PyOwnerRecord {
    pub v: u32,
    pub buildkey: String,
    pub env_key: String,
    pub checkout_id: String,
    pub last_used_ms: u64,
    pub pkg_keys: Vec<String>,
    pub root: String,
}

/// Cached [`crate::REPLAY_STAMP_FILE`] body under `build/py/dirs/<buildkey>/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PyReplayStamp {
    pub exit: i32,
    pub tool_binary_hash: String,
    pub python_binary_hash: String,
    pub env_key: String,
    pub mode: String,
    pub sandbox_mode: String,
    pub read_patch_mode: String,
    pub argv: Vec<String>,
    pub manifest_rel: String,
    pub worktree: String,
    pub source_digest: String,
    pub read_patch_status: String,
    pub read_patch_blob: String,
}

/// One Python unit inside a [`PyRun`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyUnitReport {
    pub mode: PyMode,
    pub exit_code: i32,
    pub outcome: ProcessOutcome,
    pub diagnostics: DiagnosticsReport,
    pub stdout: String,
    pub stderr: String,
    pub read_patch_status: String,
    pub read_patch_canon: String,
}

/// Result of [`run_py`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyRun {
    pub mode: PyMode,
    pub env_key: String,
    pub buildkey: String,
    pub network: bool,
    pub units: Vec<PyUnitReport>,
}

struct SelectedWheel {
    name: String,
    version: String,
    filename: String,
    url: Option<String>,
    integrity: String,
    pkg_key: String,
}

/// Prepared Python action. Rank 26 is declared before rank 21 so drop releases 26 first.
pub struct PyPrepared {
    _build_guard: Box<dyn LockHandle>,
    _env_guard: Box<dyn LockHandle>,
    mode: PyMode,
    policy: SandboxPolicy,
    read_patch: PyReadPatch,
    read_patch_mode: ReadPatchMode,
    worktree: PathBuf,
    home_root: PathBuf,
    env_key: String,
    buildkey: String,
    env_dir: PathBuf,
    /// Tool caches, kept between runs.
    scratch_dir: PathBuf,
    /// `TMPDIR`, emptied before each run.
    tmp_dir: PathBuf,
    tool_path: PathBuf,
    argv: Vec<String>,
    env: BTreeMap<String, String>,
    action: ActionSpec,
    skip_spawn: bool,
    supervisor: Option<PathBuf>,
    tool_binary_hash: String,
    python_binary_hash: String,
    manifest_rel: String,
    sandbox_mode: SandboxMode,
    test_runner: PyTestRunner,
    home: Home,
}

impl PyPrepared {
    pub fn action_spec(&self) -> &ActionSpec {
        &self.action
    }
}

impl PyPrepared {
    pub fn mode(&self) -> PyMode {
        self.mode
    }

    pub fn env_key(&self) -> &str {
        &self.env_key
    }

    pub fn buildkey(&self) -> &str {
        &self.buildkey
    }

    pub fn env_dir(&self) -> &Path {
        &self.env_dir
    }

    pub fn sandbox_policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    pub fn read_patch(&self) -> &PyReadPatch {
        &self.read_patch
    }

    pub fn tool_binary_hash(&self) -> &str {
        &self.tool_binary_hash
    }

    pub fn python_binary_hash(&self) -> &str {
        &self.python_binary_hash
    }

    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    pub fn manifest_rel(&self) -> &str {
        &self.manifest_rel
    }

    pub fn worktree_label(&self) -> String {
        norm_path(&self.worktree)
    }

    pub fn sandbox_mode(&self) -> SandboxMode {
        self.sandbox_mode
    }

    pub fn read_patch_mode(&self) -> ReadPatchMode {
        self.read_patch_mode
    }

    /// Run the prepared tool. Locks stay held until `self` drops.
    pub fn execute(&self, host: &Host<'_>) -> Result<PyUnitReport> {
        host.barrier()?;
        if self.skip_spawn {
            return Ok(self.unit_from(
                ProcessOutcome::Exited { exit: 0 },
                Vec::new(),
                Vec::new(),
                "off",
                String::new(),
            ));
        }
        // Reads in there are not recorded. The build lock keeps other runs out
        // of it.
        xqua_build::renew_dir(host.fs, &self.tmp_dir)
            .map_err(|err| Error::from_io("py.materialize", err))?;
        let budget = Budget::from_config(&self.home.config(host)?);
        let mut scheduler = Scheduler::new(&self.home, host, budget);
        if let Some(supervisor) = &self.supervisor {
            scheduler = scheduler.with_supervisor(supervisor.clone());
        }
        let (process, stdout, stderr, status, canon) = if self.read_patch_mode == ReadPatchMode::Off
        {
            let outcome = scheduler.run_ephemeral(EphemeralRequest {
                program: self.tool_path.clone(),
                argv: self.argv.clone(),
                workdir: self.worktree.clone(),
                env: crate::exec::suite_env(&self.env),
                cancel: None,
                sink: Box::new(NopSink),
                sandbox: Some(self.policy.clone()),
                stdio: EphemeralStdio::PipedNullStdin,
            })?;
            (
                outcome.outcome,
                outcome.stdout,
                outcome.stderr,
                "off".to_string(),
                String::new(),
            )
        } else {
            let traced = scheduler.run_ephemeral_traced(TracedEphemeralRequest {
                program: self.tool_path.clone(),
                argv: self.argv.clone(),
                workdir: self.worktree.clone(),
                env: crate::exec::suite_env(&self.env),
                cancel: None,
                sink: Box::new(NopSink),
                sandbox: Some(self.policy.clone()),
                stdio: EphemeralStdio::PipedNullStdin,
                trace: Some(TraceRequest {
                    mode: self.read_patch_mode,
                    sense_impurities: self.read_patch.sense_impurities,
                }),
            })?;
            let t0 = crate::test_run::capture_clock(&self.scratch_dir, host.clock);
            let captured = materialize_read_patch(
                traced.trace,
                self.read_patch_mode,
                &xqua_build::NormalizeConfig {
                    root: &self.worktree,
                    scratch_dir: &self.scratch_dir,
                    home_root: &self.home_root,
                    exclude_under_root: std::slice::from_ref(&self.tmp_dir),
                    record_output_reads: false,
                    allowed_external_ro: &self.read_patch.allowed_external_ro,
                    allowed_rw_dirs: &[&self.scratch_dir, &self.tmp_dir],
                    exempt_home_root: !self.read_patch.sense_impurities,
                    sense_impurities: self.read_patch.sense_impurities,
                    sysfs: xqua_build::SysfsReads::Dropped,
                    pre_output_parent_stats: &BTreeMap::new(),
                    t0,
                    staged_snapshots: None,
                    looks: None,
                    crate_reads: None,
                },
            )?;
            let canon = captured
                .patch
                .as_ref()
                .and_then(|patch| canonical_json(patch).ok())
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .unwrap_or_default();
            (
                traced.outcome.outcome,
                traced.outcome.stdout,
                traced.outcome.stderr,
                captured.status.as_str().to_string(),
                canon,
            )
        };
        Ok(self.unit_from(process, stdout, stderr, &status, canon))
    }

    fn unit_from(
        &self,
        outcome: ProcessOutcome,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        status: &str,
        canon: String,
    ) -> PyUnitReport {
        let stdout = String::from_utf8_lossy(&stdout).into_owned();
        let stderr = String::from_utf8_lossy(&stderr).into_owned();
        let diagnostics = compress_diagnostics(parse_mode_diagnostics(
            self.mode,
            self.test_runner,
            &self.worktree,
            &stdout,
            &stderr,
        ));
        PyUnitReport {
            mode: self.mode,
            exit_code: outcome.exit_code(),
            outcome,
            diagnostics,
            stdout,
            stderr,
            read_patch_status: status.to_string(),
            read_patch_canon: canon,
        }
    }
}

fn parse_mode_diagnostics(
    mode: PyMode,
    test_runner: PyTestRunner,
    worktree: &Path,
    stdout: &str,
    stderr: &str,
) -> Vec<xqua_build::DiagnosticSummary> {
    let root = Path::new(".");
    match mode {
        PyMode::Lint => parse_ruff_json(stdout, root).unwrap_or_default(),
        PyMode::Check => parse_pyright_json(stdout, root).unwrap_or_else(|_| {
            parse_mypy_or_ty_text(if stderr.is_empty() { stdout } else { stderr }, root)
        }),
        PyMode::Test => parse_pytest_failures(test_runner, stdout, stderr)
            .into_iter()
            .map(|diff| {
                let span = diff
                    .panic_location
                    .as_deref()
                    .and_then(|loc| span_from_failure_location(worktree, None, loc));
                crate::diag::test_failure_diagnostic(diff, span)
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// One `xqua fix --eco python` pass: `ruff check` safe fix candidates plus the
/// typecheck guard (explicit `[python].typechecker`, or `auto` when `pyright`,
/// `ty`, or `mypy` is pinned) so a lint fix that breaks typing rolls back.
///
/// Every `PyPrepared` (ranks 21 and 26) drops before this returns. Ruff runs
/// against the read-only worktree and never receives `--fix` or `--unsafe-fixes`.
pub fn fix_pass_py(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &PyRunOptions,
) -> Result<FixPassOutcome> {
    let mut lint = options.clone();
    lint.mode = PyMode::Lint;
    lint.check = false;
    let prepared = prepare_py(host, home, cas, &lint)?;
    let unit = prepared.execute(host)?;
    let worktree = prepared.worktree.clone();
    drop(prepared);
    let parsed = parse_ruff_json_with_fixes(&unit.stdout, &worktree)?;
    let candidates = resolve_raw_fix_candidates(host, &worktree, parsed.fix_candidates);
    let mut diagnostics = compress_diagnostics(parsed.diagnostics);
    let mut outcomes = vec![unit.outcome];
    if !xqua_os::termination_requested()
        && typecheck_guard(host, &worktree, options.typechecker.as_deref())?
    {
        let mut check = options.clone();
        check.mode = PyMode::Check;
        check.check = false;
        let prepared = prepare_py(host, home, cas, &check)?;
        let unit = prepared.execute(host)?;
        drop(prepared);
        diagnostics = merge_reports(diagnostics, unit.diagnostics);
        outcomes.push(unit.outcome);
    }
    Ok(FixPassOutcome::from_tools(
        &outcomes,
        diagnostics,
        candidates,
    ))
}

fn typecheck_guard(host: &Host<'_>, worktree: &Path, typechecker: Option<&str>) -> Result<bool> {
    match typechecker.unwrap_or("auto") {
        "off" => Ok(false),
        "auto" => Ok(
            XquaLock::load(host, &worktree.join("xqua.lock"))?.is_some_and(|lock| {
                lock.python_toolchains.iter().any(|pin| {
                    pin.host == HOST_TRIPLE
                        && [PyToolKind::Pyright, PyToolKind::Ty, PyToolKind::Mypy]
                            .iter()
                            .any(|kind| pin.tool == kind.as_str())
                })
            }),
        ),
        _ => Ok(true),
    }
}

struct NopSink;

impl Sink for NopSink {
    fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
}

/// Materialize the virtual environment and take ranks 21 and 26.
pub fn prepare_py(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &PyRunOptions,
) -> Result<PyPrepared> {
    home.ensure_py_dirs(host)?;
    let worktree = host
        .fs
        .canonicalize(&options.workspace_root)
        .unwrap_or_else(|_| options.workspace_root.clone());
    let manifest = manifest_path(options, &worktree)?;
    let workspace = PyWorkspace::load(host, &manifest)?;
    let lock_path = python_lock_path(&worktree)?;
    let lock = xqua_eco_python::PyLockfile::load(host, &lock_path)?;
    lock.validate_workspace(&workspace)?;
    let xqua_lock = XquaLock::load(host, &worktree.join("xqua.lock"))?.ok_or_else(|| {
        Error::operational(
            "toolchain.not_installed",
            "xqua.lock has no [[toolchain.python]] pins",
        )
    })?;
    let python_pin = pin_for(&xqua_lock, "python")?;
    let python_spec = spec_from_pin(python_pin);
    let python_path = resolve_locked_py_tool(host, home.root(), &python_spec)?;
    let python_hash = hash_tool_binary(host, &python_path)?;
    let marker = marker_env(host, &python_path, python_pin.abi_tag.as_deref());
    let abi = python_pin
        .abi_tag
        .clone()
        .unwrap_or_else(|| "cpython-312".to_string());
    let selected = select_locked_wheels(&lock, &marker)?;
    let pkg_keys: Vec<&str> = selected
        .iter()
        .map(|wheel| wheel.pkg_key.as_str())
        .collect();
    let env_key = py_env_key(&pkg_keys, &abi, HOST_TRIPLE);
    if !is_hex64(&env_key) {
        return Err(Error::invariant("py.materialize", "env key is not 64 hex"));
    }

    let (tool_kind, skip_spawn) = tool_for_mode(options, &xqua_lock)?;
    let (tool_path, tool_hash) = if skip_spawn || tool_kind == PyToolKind::Python {
        (python_path.clone(), python_hash.clone())
    } else {
        let pin = pin_for(&xqua_lock, tool_kind.as_str())?;
        let spec = spec_from_pin(pin);
        let path = resolve_locked_py_tool(host, home.root(), &spec)?;
        let hash = hash_tool_binary(host, &path)?;
        (path, hash)
    };

    let manifest_rel = rel_inside(&worktree, &manifest)?;
    let mut extra_fields: Vec<Vec<u8>> = options
        .extra_args
        .iter()
        .map(|arg| arg.as_bytes().to_vec())
        .collect();
    if options.check {
        extra_fields.push(b"--check".to_vec());
    }
    let extra_refs: Vec<&[u8]> = extra_fields.iter().map(Vec::as_slice).collect();
    let extra_hash = hex_encode(&hash("xqua/py-extra-args/v1", &extra_refs));
    let buildkey = py_build_key(
        options.mode.as_str(),
        &norm_path(&worktree),
        &manifest_rel,
        &env_key,
        &tool_hash,
        &python_hash,
        &extra_hash,
    );
    if !is_hex64(&buildkey) {
        return Err(Error::invariant(
            "py.materialize",
            "build key is not 64 hex",
        ));
    }

    host.barrier()?;
    let env_guard = crate::exec::acquire_checkout_lock(
        host,
        home,
        &py_env_lock_path(home, &env_key),
        LockMode::Exclusive,
    )?;
    for wheel in &selected {
        let store_guard = acquire(host, home, &py_store_lock_path(home, &wheel.pkg_key))?;
        materialize_store_pkg(host, home, wheel)?;
        drop(store_guard);
    }
    let env_dir = py_envs_root(home.root()).join(&env_key);
    materialize_env(
        host, home, &env_dir, &env_key, &selected, &workspace, &worktree,
    )?;

    let build_guard = crate::exec::acquire_checkout_lock(
        host,
        home,
        &py_build_lock_path(home, &buildkey),
        LockMode::Exclusive,
    )?;
    let build_dir = home.path("build/py/dirs").join(&buildkey);
    let scratch_dir = build_dir.join("tmp");
    let tmp_dir = build_dir.join("t");
    host.fs
        .create_dir_all(&scratch_dir)
        .map_err(|err| Error::from_io("py.materialize", err))?;
    let site = env_dir.join("site-packages");
    let argv = if skip_spawn {
        Vec::new()
    } else {
        build_argv(options, tool_kind, &tool_path, &scratch_dir, &worktree)
    };
    let mut env_vars = hermetic_env(
        &scratch_dir,
        &tmp_dir,
        &site,
        &workspace,
        &worktree,
        &tool_path,
    );
    let mut policy = build_sandbox_policy(
        options,
        &worktree,
        &tool_path,
        &env_dir,
        home,
        &selected,
        &scratch_dir,
    )?;
    policy.rw_paths.push(tmp_dir.clone());
    policy.hold_path(&worktree)?;
    crate::plan::apply_capability_profile_to_polyglot(
        options.capability_profile.as_ref(),
        &mut policy,
        &worktree,
        &mut env_vars,
    );
    let mut allowed_external_ro = allowed_ro(&tool_path, &env_dir, home, &selected);
    allowed_external_ro.push(tmp_dir.clone());
    let read_patch = PyReadPatch {
        allowed_external_ro,
        sense_impurities: options.mode.sense_impurities(),
    };
    let action = ActionSpec {
        tool: ToolId {
            invoked: tool_kind.as_str().to_string(),
            tool_path: tool_path.clone(),
            file_hash: tool_hash.clone(),
            version_hash: hex_encode(&hash(
                "xqua/tool-version/v1",
                &[tool_kind.as_str().as_bytes()],
            )),
        },
        argv: argv.clone(),
        cwd: RelPath::parse(".")?,
        inputs: BTreeMap::from([(
            Mount::parse("py_env")?,
            cas.put_tree(
                &canonical_json(&json!({"entries": []}))
                    .map_err(|err| Error::invariant("py.materialize", err.to_string()))?,
            )?,
        )]),
        env: env_vars.clone(),
        host: HOST_TRIPLE.to_string(),
        target: HOST_TRIPLE.to_string(),
        outputs: vec![RelPath::parse("tmp")?],
    };
    let owner = PyOwnerRecord {
        v: 1,
        buildkey: buildkey.clone(),
        env_key: env_key.clone(),
        checkout_id: checkout_id("py", &worktree.to_string_lossy()),
        last_used_ms: host.clock.wall_ms(),
        pkg_keys: selected.iter().map(|wheel| wheel.pkg_key.clone()).collect(),
        root: worktree.to_string_lossy().into_owned(),
    };
    let owner_bytes = canonical_json(&owner)
        .map_err(|err| Error::invariant("py.materialize", err.to_string()))?;
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &py_owner_path(home, &buildkey),
        &owner_bytes,
        FileMode::Private,
    )
    .map_err(|err| Error::from_io("py.materialize", err))?;

    Ok(PyPrepared {
        _build_guard: build_guard,
        _env_guard: env_guard,
        mode: options.mode,
        policy,
        read_patch,
        read_patch_mode: options.read_patch,
        worktree,
        home_root: home.root().to_path_buf(),
        env_key,
        buildkey,
        env_dir,
        scratch_dir,
        tmp_dir,
        tool_path,
        argv,
        env: env_vars,
        action,
        skip_spawn,
        supervisor: options.supervisor.clone(),
        tool_binary_hash: tool_hash,
        python_binary_hash: python_hash,
        manifest_rel,
        sandbox_mode: options.sandbox,
        test_runner: if tool_kind == PyToolKind::Pytest {
            PyTestRunner::Pytest
        } else {
            PyTestRunner::Unittest
        },
        home: home.clone(),
    })
}

/// Prepare and execute one Python action. Drop releases rank 26 before rank 21.
pub fn run_py(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &PyRunOptions,
) -> Result<PyRun> {
    let prepared = prepare_py(host, home, cas, options)?;
    let unit = prepared.execute(host)?;
    if unit.exit_code == 0 {
        let _ = write_replay_stamp(host, home, &prepared, &unit);
    }
    Ok(PyRun {
        mode: prepared.mode(),
        env_key: prepared.env_key().to_string(),
        buildkey: prepared.buildkey().to_string(),
        network: prepared.sandbox_policy().network,
        units: vec![unit],
    })
}

/// `xqua check` for a Python workspace.
pub fn check_py(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &PyRunOptions,
) -> Result<PyRun> {
    run_mode(host, home, cas, options, PyMode::Check)
}

/// `xqua lint` for a Python workspace.
pub fn lint_py(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &PyRunOptions,
) -> Result<PyRun> {
    run_mode(host, home, cas, options, PyMode::Lint)
}

/// `xqua fmt` for a Python workspace.
pub fn fmt_py(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &PyRunOptions,
) -> Result<PyRun> {
    run_mode(host, home, cas, options, PyMode::Fmt)
}

/// `xqua test` for a Python workspace.
pub fn test_py(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &PyRunOptions,
) -> Result<PyRun> {
    run_mode(host, home, cas, options, PyMode::Test)
}

/// `xqua build` for a Python workspace.
pub fn build_py(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &PyRunOptions,
) -> Result<PyRun> {
    run_mode(host, home, cas, options, PyMode::Build)
}

/// `xqua run` for a Python workspace.
pub fn run_py_script(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &PyRunOptions,
) -> Result<PyRun> {
    run_mode(host, home, cas, options, PyMode::Run)
}

fn run_mode(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &PyRunOptions,
    mode: PyMode,
) -> Result<PyRun> {
    let mut options = options.clone();
    options.mode = mode;
    run_py(host, home, cas, &options)
}

/// Fetch locked wheels into `store/pypi`. Rank 15/24/20/29 stay inside `fetch_pypi`.
pub fn fetch_py(
    host: &Host<'_>,
    home: &Home,
    workspace_root: &Path,
    offline: bool,
) -> Result<xqua_fetch::PypiFetchReport> {
    let lock_path = python_lock_path(workspace_root)?;
    let lock = xqua_eco_python::PyLockfile::load(host, &lock_path)?;
    let selected = select_locked_wheels(&lock, &fallback_marker(None)).map_err(|err| {
        // Offline cannot build an sdist. Report a cache miss so callers retry
        // after `xqua fetch` once a wheel exists, instead of a build refusal.
        if offline && err.code == "pypi.sdist_build_unsupported" {
            Error::operational("registry.offline_miss", err.message)
        } else {
            err
        }
    })?;
    let mut requests = Vec::with_capacity(selected.len());
    for wheel in &selected {
        requests.push(PypiWheelRequest {
            name: wheel.name.clone(),
            version: wheel.version.clone(),
            filename: wheel.filename.clone(),
            url: wheel.url.clone(),
            integrity: xqua_eco_python::parse_pypi_integrity(&wheel.integrity)?,
        });
    }
    fetch_pypi(
        host,
        home,
        &requests,
        &PypiFetchOptions {
            offline,
            ..PypiFetchOptions::default()
        },
    )
}

/// BLAKE3(`xqua/py-source/v1`) over the workspace Python inputs.
pub fn py_source_digest(host: &Host<'_>, root: &Path) -> Result<String> {
    let mut rels = Vec::new();
    collect_py_sources(host, root, root, true, &mut rels)?;
    rels.sort();
    let mut chunks = Vec::with_capacity(rels.len());
    for rel in &rels {
        let bytes = host
            .fs
            .read(&root.join(rel))
            .map_err(|err| Error::from_io("py.replay", err))?;
        let mut chunk = Vec::with_capacity(rel.len() + 1 + bytes.len());
        chunk.extend_from_slice(rel.as_bytes());
        chunk.push(0);
        chunk.extend_from_slice(&bytes);
        chunks.push(chunk);
    }
    let fields: Vec<&[u8]> = chunks.iter().map(|chunk| chunk.as_slice()).collect();
    Ok(hex_encode(&hash(DOMAIN_PY_SOURCE, &fields)))
}

/// Replay a stored stamp only when every identity field matches.
///
/// `verified` patches must still be [`ReadPatchVerification::Fresh`]. Test runs
/// whose patch was not verified are never replayed.
pub fn py_stamp_replayable(
    stamp: &PyReplayStamp,
    cas: &Cas<'_>,
    worktree: &Path,
    source_digest: &str,
    expected: &PyReplayStamp,
) -> bool {
    if stamp.exit != 0 {
        return false;
    }
    let same = stamp.tool_binary_hash == expected.tool_binary_hash
        && stamp.python_binary_hash == expected.python_binary_hash
        && stamp.env_key == expected.env_key
        && stamp.mode == expected.mode
        && stamp.sandbox_mode == expected.sandbox_mode
        && stamp.read_patch_mode == expected.read_patch_mode
        && stamp.argv == expected.argv
        && stamp.manifest_rel == expected.manifest_rel
        && stamp.worktree == expected.worktree
        && stamp.source_digest == source_digest;
    if !same {
        return false;
    }
    if stamp.mode == "test" && stamp.read_patch_status != "verified" {
        return false;
    }
    if stamp.read_patch_status == "verified" {
        return verify_stored_read_patch(cas, worktree, &stamp.read_patch_blob);
    }
    true
}

/// Re-check a stored ReadPatch blob. Missing or stale patches are not fresh.
pub fn verify_stored_read_patch(cas: &Cas<'_>, worktree: &Path, blob: &str) -> bool {
    let Ok(key) = BlobKey::parse(blob) else {
        return false;
    };
    let Ok(bytes) = cas.get_blob(&key) else {
        return false;
    };
    let Ok(patch) = serde_json::from_slice::<xqua_build::ReadPatch>(&bytes) else {
        return false;
    };
    matches!(
        xqua_build::verify_read_patch(
            worktree,
            &patch,
            &mut xqua_build::hash_regular_file_blob,
            &mut |path| {
                match xqua_build::hash_dir_listing(path) {
                    Ok(xqua_build::DirDigestResult::Digest(digest)) => Ok(Some(digest)),
                    Ok(xqua_build::DirDigestResult::Truncated) => Ok(None),
                    Err(err) => Err(err),
                }
            },
        ),
        Ok(xqua_build::ReadPatchVerification::Fresh)
    )
}

/// Candidate filenames for a tool on Windows: bare, `.exe`, `.cmd`, `.bat`.
pub fn windows_tool_candidates(name: &str) -> Vec<String> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".exe") || lower.ends_with(".cmd") || lower.ends_with(".bat") {
        vec![name.to_string()]
    } else {
        vec![
            name.to_string(),
            format!("{name}.exe"),
            format!("{name}.cmd"),
            format!("{name}.bat"),
        ]
    }
}

pub(crate) fn py_env_lock_path(home: &Home, env_key: &str) -> PathBuf {
    home.path("build/py/envs/locks")
        .join(format!("{env_key}.lock"))
}

pub(crate) fn py_store_lock_path(home: &Home, pkg_key: &str) -> PathBuf {
    home.path("build/py/store/locks")
        .join(format!("{pkg_key}.lock"))
}

pub(crate) fn py_build_lock_path(home: &Home, buildkey: &str) -> PathBuf {
    home.path("build/py/locks").join(format!("{buildkey}.lock"))
}

pub(crate) fn py_owner_path(home: &Home, buildkey: &str) -> PathBuf {
    home.path("build/py/owners")
        .join(format!("{buildkey}.json"))
}

pub(crate) fn load_py_owners(home: &Home) -> Vec<PyOwnerRecord> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(home.path("build/py/owners")) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".json") {
            continue;
        }
        let Ok(bytes) = std::fs::read(entry.path()) else {
            continue;
        };
        if let Ok(owner) = serde_json::from_slice::<PyOwnerRecord>(&bytes) {
            out.push(owner);
        }
    }
    out.sort_by(|a, b| {
        b.last_used_ms
            .cmp(&a.last_used_ms)
            .then_with(|| a.buildkey.cmp(&b.buildkey))
    });
    out
}

/// Remove `path` without following a directory symlink or NTFS junction.
pub fn remove_path_nofollow(host: &Host<'_>, path: &Path, code: &'static str) -> Result<()> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    if host.fs.is_symlink(path).unwrap_or(false) || is_dir_link(path) {
        return unlink_link(host, path, code);
    }
    match host.fs.metadata(path) {
        Ok(meta) if meta.is_dir => host
            .fs
            .remove_dir_all(path)
            .map_err(|err| Error::from_io(code, err)),
        Ok(_) => host
            .fs
            .remove_file(path)
            .map_err(|err| Error::from_io(code, err)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(Error::from_io(code, err)),
    }
}

fn unlink_link(host: &Host<'_>, path: &Path, code: &'static str) -> Result<()> {
    if is_dir_link(path) {
        return std::fs::remove_dir(path).map_err(|err| Error::from_io(code, err));
    }
    match host.fs.remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if cfg!(windows) && dir_link_remove_denied(&err) => {
            std::fs::remove_dir(path).map_err(|err| Error::from_io(code, err))
        }
        Err(err) => Err(Error::from_io(code, err)),
    }
}

fn is_dir_link(path: &Path) -> bool {
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
    #[cfg(windows)]
    {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        if !meta.file_type().is_symlink() {
            return false;
        }
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
        meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0
    }
}

fn dir_link_remove_denied(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied
        || err.kind() == std::io::ErrorKind::IsADirectory
}

fn write_replay_stamp(
    host: &Host<'_>,
    home: &Home,
    prepared: &PyPrepared,
    unit: &PyUnitReport,
) -> Result<()> {
    let stamp = PyReplayStamp {
        exit: unit.exit_code,
        tool_binary_hash: prepared.tool_binary_hash.clone(),
        python_binary_hash: prepared.python_binary_hash.clone(),
        env_key: prepared.env_key.clone(),
        mode: prepared.mode.as_str().to_string(),
        sandbox_mode: prepared.sandbox_mode.as_str().to_string(),
        read_patch_mode: prepared.read_patch_mode.as_str().to_string(),
        argv: prepared.argv.clone(),
        manifest_rel: prepared.manifest_rel.clone(),
        worktree: norm_path(&prepared.worktree),
        source_digest: py_source_digest(host, &prepared.worktree).unwrap_or_default(),
        read_patch_status: unit.read_patch_status.clone(),
        read_patch_blob: String::new(),
    };
    let bytes =
        canonical_json(&stamp).map_err(|err| Error::invariant("py.replay", err.to_string()))?;
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &home
            .path("build/py/dirs")
            .join(&prepared.buildkey)
            .join(crate::REPLAY_STAMP_FILE),
        &bytes,
        FileMode::Private,
    )
    .map_err(|err| Error::from_io("py.replay", err))?;
    Ok(())
}

fn manifest_path(options: &PyRunOptions, worktree: &Path) -> Result<PathBuf> {
    if let Some(path) = &options.manifest_path {
        return Ok(if path.is_absolute() {
            path.clone()
        } else {
            worktree.join(path)
        });
    }
    let candidate = worktree.join("pyproject.toml");
    if candidate.is_file() {
        Ok(candidate)
    } else {
        Err(Error::operational(
            "eco.not_workspace",
            "no pyproject.toml within the worktree",
        ))
    }
}

fn python_lock_path(worktree: &Path) -> Result<PathBuf> {
    let uv = worktree.join("uv.lock");
    let pylock = worktree.join("pylock.toml");
    if uv.is_file() {
        return Ok(uv);
    }
    if pylock.is_file() {
        return Ok(pylock);
    }
    for name in ["poetry.lock", "Pipfile.lock", "pdm.lock"] {
        if worktree.join(name).is_file() {
            return Err(Error::operational(
                "pypi.lockfile_unsupported",
                format!("{name} is not a supported Python lockfile"),
            ));
        }
    }
    Err(Error::operational(
        "pypi.lock_invalid",
        "uv.lock or pylock.toml is required",
    ))
}

fn pin_for<'a>(lock: &'a XquaLock, tool: &str) -> Result<&'a PythonToolchainPin> {
    lock.python_toolchains
        .iter()
        .find(|pin| pin.tool == tool && pin.host == HOST_TRIPLE)
        .ok_or_else(|| {
            Error::operational(
                "toolchain.not_installed",
                format!("{tool} has no [[toolchain.python]] pin for host {HOST_TRIPLE}"),
            )
        })
}

fn spec_from_pin(pin: &PythonToolchainPin) -> PyToolchainSpec {
    PyToolchainSpec {
        tool: pin.tool.clone(),
        host: pin.host.clone(),
        version: pin.version.clone(),
        source: pin.source.clone(),
        binary_hash: pin.binary_hash.clone(),
        abi_tag: pin.abi_tag.clone(),
        pypi_package: pin.pypi_package.clone(),
        integrity: pin.integrity.clone(),
        registry: pin.registry.clone(),
    }
}

fn tool_for_mode(options: &PyRunOptions, lock: &XquaLock) -> Result<(PyToolKind, bool)> {
    let pinned = |kind: PyToolKind| {
        lock.python_toolchains
            .iter()
            .any(|pin| pin.tool == kind.as_str() && pin.host == HOST_TRIPLE)
    };
    match options.mode {
        PyMode::Check => match options.typechecker.as_deref().unwrap_or("auto") {
            "off" => Ok((PyToolKind::Python, true)),
            "pyright" => Ok((PyToolKind::Pyright, false)),
            "ty" => Ok((PyToolKind::Ty, false)),
            "mypy" => Ok((PyToolKind::Mypy, false)),
            "auto" => {
                for kind in [PyToolKind::Pyright, PyToolKind::Ty, PyToolKind::Mypy] {
                    if pinned(kind) {
                        return Ok((kind, false));
                    }
                }
                Err(Error::operational(
                    "toolchain.not_installed",
                    "no pyright, ty, or mypy pin for python check",
                ))
            }
            other => Err(Error::usage(
                "eco.unsupported_flag",
                format!("unknown python typechecker {other}"),
            )),
        },
        PyMode::Lint | PyMode::Fmt => Ok((PyToolKind::Ruff, false)),
        PyMode::Test => {
            let runner = options.test_runner.as_deref().unwrap_or("auto");
            if runner == "pytest" || (runner == "auto" && pinned(PyToolKind::Pytest)) {
                Ok((PyToolKind::Pytest, false))
            } else if runner == "auto" || runner == "unittest" {
                Ok((PyToolKind::Python, false))
            } else {
                Err(Error::usage(
                    "eco.unsupported_flag",
                    format!("unknown python test runner {runner}"),
                ))
            }
        }
        PyMode::Build | PyMode::Run => Ok((PyToolKind::Python, false)),
    }
}

fn select_locked_wheels(
    lock: &xqua_eco_python::PyLockfile,
    env: &PyMarkerEnv,
) -> Result<Vec<SelectedWheel>> {
    let mut out = Vec::new();
    for entry in lock.entries.values() {
        if entry.wheels.is_empty() && entry.sdists.is_empty() {
            continue;
        }
        let Some(wheel) = select_wheel_for_target(entry, env)? else {
            continue;
        };
        out.push(selected_from(entry.name.as_str(), &entry.version, &wheel));
    }
    out.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then(a.version.cmp(&b.version))
            .then(a.filename.cmp(&b.filename))
    });
    Ok(out)
}

fn selected_from(name: &str, version: &str, wheel: &PyWheel) -> SelectedWheel {
    SelectedWheel {
        name: name.to_string(),
        version: version.to_string(),
        filename: wheel.filename.clone(),
        url: wheel.url.clone(),
        integrity: wheel.integrity.as_tagged(),
        pkg_key: pypi_package_key(name, version, &wheel.filename, wheel.integrity.sha256()),
    }
}

fn marker_env(_host: &Host<'_>, python: &Path, abi_tag: Option<&str>) -> PyMarkerEnv {
    match RealPyProbe.python_probe(python) {
        Ok(info) => marker_from_probe(&info).unwrap_or_else(|| fallback_marker(abi_tag)),
        Err(_) => fallback_marker(abi_tag),
    }
}

fn marker_from_probe(info: &PyProbeInfo) -> Option<PyMarkerEnv> {
    let python_version = {
        let mut parts = info.version.split('.');
        match (parts.next(), parts.next()) {
            (Some(major), Some(minor)) => format!("{major}.{minor}"),
            _ => return None,
        }
    };
    let os_name = if info.sys_platform == "win32" {
        "nt"
    } else {
        "posix"
    };
    Some(PyMarkerEnv {
        sys_platform: info.sys_platform.clone(),
        os_name: os_name.to_string(),
        platform_machine: info.machine.clone(),
        python_version: python_version.clone(),
        python_full_version: info.version.clone(),
        implementation_name: if info.cache_tag.starts_with("pypy") {
            "pypy".to_string()
        } else {
            "cpython".to_string()
        },
        libc_name: info.libc_name.clone(),
        libc_version: info.libc_version.clone(),
        macos_version: if info.mac_ver.is_empty() {
            "0.0".to_string()
        } else {
            info.mac_ver.clone()
        },
    })
}

fn fallback_marker(abi_tag: Option<&str>) -> PyMarkerEnv {
    let digits: String = abi_tag
        .unwrap_or("cpython-312")
        .chars()
        .filter(|ch| ch.is_ascii_digit())
        .collect();
    let python_version = if digits.len() >= 2 {
        format!("{}.{}", &digits[..1], &digits[1..])
    } else {
        "3.12".to_string()
    };
    let (sys_platform, os_name) = if cfg!(windows) {
        ("win32", "nt")
    } else if cfg!(target_os = "macos") {
        ("darwin", "posix")
    } else {
        ("linux", "posix")
    };
    PyMarkerEnv {
        sys_platform: sys_platform.to_string(),
        os_name: os_name.to_string(),
        platform_machine: std::env::consts::ARCH.to_string(),
        python_full_version: format!("{python_version}.0"),
        python_version,
        implementation_name: "cpython".to_string(),
        libc_name: if cfg!(target_env = "musl") {
            "musl".to_string()
        } else {
            "glibc".to_string()
        },
        libc_version: "2.31".to_string(),
        macos_version: "14.0".to_string(),
    }
}

fn materialize_store_pkg(host: &Host<'_>, home: &Home, wheel: &SelectedWheel) -> Result<()> {
    let record_path = xqua_fetch::pypi_record_path(home, &wheel.pkg_key);
    let bytes = host.fs.read(&record_path).map_err(|_| {
        Error::operational(
            "registry.offline_miss",
            format!(
                "{} {} is not fetched; run `xqua fetch`",
                wheel.name, wheel.version
            ),
        )
    })?;
    let record: PypiPackageRecord = serde_json::from_slice(&bytes).map_err(|err| {
        Error::operational(
            "registry.offline_miss",
            format!("pypi record {}: {err}", wheel.pkg_key),
        )
    })?;
    let src = home.root().join(&record.store_rel);
    let dest = py_store_root(home.root()).join(&wheel.pkg_key);
    if host.fs.metadata(&dest.join(".complete")).is_ok() {
        return Ok(());
    }
    if std::fs::symlink_metadata(&dest).is_ok() {
        remove_path_nofollow(host, &dest, "py.materialize")?;
    }
    copy_tree(host, &src, &dest)?;
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &dest.join(".complete"),
        b"ok",
        FileMode::Private,
    )
    .map_err(|err| Error::from_io("py.materialize", err))?;
    Ok(())
}

fn materialize_env(
    host: &Host<'_>,
    home: &Home,
    env_dir: &Path,
    env_key: &str,
    wheels: &[SelectedWheel],
    workspace: &PyWorkspace,
    worktree: &Path,
) -> Result<()> {
    if host.fs.metadata(&env_dir.join(".complete")).is_ok() {
        return Ok(());
    }
    if std::fs::symlink_metadata(env_dir).is_ok() {
        let trash = home.path("build/py/trash").join(format!(
            "{env_key}-{}",
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        host.fs
            .create_dir_all(&home.path("build/py/trash"))
            .map_err(|err| Error::from_io("py.materialize", err))?;
        host.fs
            .rename(env_dir, &trash)
            .map_err(|err| Error::from_io("py.materialize", err))?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = home
        .path("build/py/envs")
        .join(format!(".tmp-{env_key}-{}-{seq}", std::process::id()));
    let site = tmp.join("site-packages");
    host.fs
        .create_dir_all(&site)
        .map_err(|err| Error::from_io("py.materialize", err))?;
    for wheel in wheels {
        let src = py_store_root(home.root()).join(&wheel.pkg_key);
        link_site_tree(host, &src, &site)?;
    }
    write_pth(host, home, &site, workspace, worktree)?;
    let _ = sync_dir_path(&site);
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &tmp.join(".complete"),
        b"ok",
        FileMode::Private,
    )
    .map_err(|err| Error::from_io("py.materialize", err))?;
    host.fs
        .rename(&tmp, env_dir)
        .map_err(|err| Error::from_io("py.materialize", err))?;
    Ok(())
}

fn link_site_tree(host: &Host<'_>, src: &Path, site: &Path) -> Result<()> {
    let mut stack = vec![src.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = host
            .fs
            .read_dir(&dir)
            .map_err(|err| Error::from_io("py.materialize", err))?;
        for entry in entries {
            if entry.name == ".complete" {
                continue;
            }
            let path = dir.join(&entry.name);
            let rel = path.strip_prefix(src).unwrap_or(&path);
            let dest = site.join(rel);
            if entry.is_dir && !host.fs.is_symlink(&path).unwrap_or(false) {
                host.fs
                    .create_dir_all(&dest)
                    .map_err(|err| Error::from_io("py.materialize", err))?;
                stack.push(path);
                continue;
            }
            if let Some(parent) = dest.parent() {
                host.fs
                    .create_dir_all(parent)
                    .map_err(|err| Error::from_io("py.materialize", err))?;
            }
            if host.fs.metadata(&dest).is_ok() {
                let old = host.fs.read(&dest).unwrap_or_default();
                let new = host.fs.read(&path).unwrap_or_default();
                if old != new {
                    return Err(Error::operational(
                        "py.env_conflict",
                        format!(
                            "wheels disagree on {}",
                            rel.to_string_lossy().replace('\\', "/")
                        ),
                    ));
                }
                continue;
            }
            share_file(host.fs, &path, &dest, Sharing::Hardlink)
                .map_err(|err| Error::from_io("py.materialize", err))?;
        }
    }
    Ok(())
}

fn copy_tree(host: &Host<'_>, src: &Path, dest: &Path) -> Result<()> {
    host.fs
        .create_dir_all(dest)
        .map_err(|err| Error::from_io("py.materialize", err))?;
    link_site_tree(host, src, dest)
}

fn write_pth(
    host: &Host<'_>,
    home: &Home,
    site: &Path,
    workspace: &PyWorkspace,
    worktree: &Path,
) -> Result<()> {
    let mut lines = Vec::new();
    for root in editable_roots(workspace, worktree) {
        lines.push(norm_path(&root));
    }
    lines.sort();
    lines.dedup();
    let mut body = lines.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &site.join("_xqua_editable.pth"),
        body.as_bytes(),
        FileMode::Private,
    )
    .map_err(|err| Error::from_io("py.materialize", err))?;
    Ok(())
}

fn push_editable(roots: &mut Vec<PathBuf>, dir: &Path, import_name: &str) {
    let src = dir.join("src").join(import_name);
    if dir.join("src").is_dir() && (src.join("__init__.py").is_file() || !src.exists()) {
        roots.push(dir.join("src"));
        return;
    }
    if src.is_dir() {
        roots.push(dir.join("src"));
    } else {
        roots.push(dir.to_path_buf());
    }
}

fn editable_roots(workspace: &PyWorkspace, worktree: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(name) = &workspace.root_manifest.name {
        push_editable(&mut roots, worktree, &name.as_str().replace('-', "_"));
    } else {
        roots.push(worktree.to_path_buf());
    }
    for member in &workspace.members {
        let Some(dir) = member.path.parent() else {
            continue;
        };
        let import_name = member
            .name
            .as_ref()
            .map(|name| name.as_str().replace('-', "_"))
            .unwrap_or_default();
        push_editable(&mut roots, dir, &import_name);
    }
    roots
}

fn hermetic_env(
    scratch: &Path,
    tmp: &Path,
    site: &Path,
    workspace: &PyWorkspace,
    worktree: &Path,
    tool: &Path,
) -> BTreeMap<String, String> {
    let mut parts = vec![norm_path(site)];
    for root in editable_roots(workspace, worktree) {
        parts.push(norm_path(&root));
    }
    let pythonpath = parts.join(if cfg!(windows) { ";" } else { ":" });
    let scratch_s = norm_path(scratch);
    let mut env = BTreeMap::new();
    env.insert("PYTHONNOUSERSITE".to_string(), "1".to_string());
    env.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
    env.insert("PYTHONHASHSEED".to_string(), "0".to_string());
    env.insert("PIP_DISABLE_PIP_VERSION_CHECK".to_string(), "1".to_string());
    env.insert("UV_NO_SYNC".to_string(), "1".to_string());
    env.insert("UV_OFFLINE".to_string(), "1".to_string());
    env.insert("PYTHONPATH".to_string(), pythonpath);
    env.insert("RUFF_CACHE_DIR".to_string(), format!("{scratch_s}/ruff"));
    env.insert("MYPY_CACHE_DIR".to_string(), format!("{scratch_s}/mypy"));
    env.insert("PYTHONPYCACHEPREFIX".to_string(), scratch_s);
    let tmp_s = norm_path(tmp);
    env.insert("TMPDIR".to_string(), tmp_s.clone());
    env.insert("TEMP".to_string(), tmp_s.clone());
    env.insert("TMP".to_string(), tmp_s);
    // EnvSpec::Exact does not inherit the parent PATH. Windows needs
    // SystemRoot plus System32 so cmd.exe shims resolve, and the tool
    // directory so a bare tool name next to the pinned binary resolves.
    #[cfg(windows)]
    {
        if let Some(root) = std::env::var_os("SystemRoot") {
            let root = root.to_string_lossy().into_owned();
            env.insert("SystemRoot".to_string(), root.clone());
            let mut path = format!("{root}\\System32");
            if let Some(dir) = tool.parent() {
                let dir = dir.to_string_lossy();
                if !dir.is_empty() {
                    path.push(';');
                    path.push_str(&dir);
                }
            }
            env.insert("PATH".to_string(), path);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = tool;
    }
    env
}

fn build_argv(
    options: &PyRunOptions,
    kind: PyToolKind,
    tool: &Path,
    scratch: &Path,
    worktree: &Path,
) -> Vec<String> {
    let bin = tool.to_string_lossy().into_owned();
    let mut argv = vec![bin];
    match (options.mode, kind) {
        (PyMode::Check, PyToolKind::Pyright) => {
            argv.push("--outputjson".to_string());
            argv.push(norm_path(worktree));
        }
        (PyMode::Check, PyToolKind::Mypy | PyToolKind::Ty) => {
            argv.push(norm_path(worktree));
        }
        (PyMode::Lint, _) => {
            argv.push("check".to_string());
            argv.push("--output-format".to_string());
            argv.push("json".to_string());
            argv.push(norm_path(worktree));
        }
        (PyMode::Fmt, _) => {
            argv.push("format".to_string());
            if options.check {
                argv.push("--check".to_string());
            }
            argv.push(norm_path(worktree));
        }
        (PyMode::Test, PyToolKind::Pytest) => {
            argv.push("-p".to_string());
            argv.push("no:cacheprovider".to_string());
            argv.push("-o".to_string());
            argv.push(format!("cache_dir={}", norm_path(&scratch.join("pytest"))));
            argv.push(norm_path(worktree));
        }
        (PyMode::Test, _) => {
            argv.push("-m".to_string());
            argv.push("unittest".to_string());
            argv.push("discover".to_string());
            argv.push(norm_path(worktree));
        }
        (PyMode::Build, _) => {
            argv.push("-m".to_string());
            argv.push("compileall".to_string());
            argv.push("-q".to_string());
            argv.push(norm_path(worktree));
        }
        (PyMode::Run, _) => {
            argv.extend(options.extra_args.iter().cloned());
        }
        _ => {}
    }
    argv
}

fn build_sandbox_policy(
    options: &PyRunOptions,
    worktree: &Path,
    tool_path: &Path,
    env_dir: &Path,
    home: &Home,
    wheels: &[SelectedWheel],
    scratch: &Path,
) -> Result<SandboxPolicy> {
    let mut ro_paths = vec![worktree.to_path_buf(), env_dir.to_path_buf()];
    if let Some(root) = toolchain_root(tool_path) {
        if root.ends_with("toolchains/python") || root.ends_with(py_store_root(home.root())) {
            return Err(Error::invariant(
                "py.sandbox_wide_mount",
                "sandbox refused a broad python toolchain or store root",
            ));
        }
        ro_paths.push(root);
    }
    let store_root = py_store_root(home.root());
    for wheel in wheels {
        let pkg = store_root.join(&wheel.pkg_key);
        if pkg == store_root || pkg.ends_with("build/py/store") {
            return Err(Error::invariant(
                "py.sandbox_wide_mount",
                "refusing to mount build/py/store",
            ));
        }
        ro_paths.push(pkg);
    }
    if ro_paths.iter().any(|path| {
        path == &store_root
            || path.ends_with("toolchains/python")
            || path.ends_with("build/py/store")
    }) {
        return Err(Error::invariant(
            "py.sandbox_wide_mount",
            "sandbox ro_paths includes a broad python root",
        ));
    }
    Ok(SandboxPolicy {
        mode: options.sandbox,
        ro_paths,
        rw_paths: vec![scratch.to_path_buf()],
        optional_ro_paths: system_optional_ro(false),
        deny_ro_paths: Vec::new(),
        ro_override_paths: Vec::new(),
        rw_files: vec![dev_null()],
        network: false,
        own_loopback: true,
        own_pty: options.mode == PyMode::Test,
        held_dirs: Vec::new(),
    })
}

fn allowed_ro(
    tool_path: &Path,
    env_dir: &Path,
    home: &Home,
    wheels: &[SelectedWheel],
) -> Vec<PathBuf> {
    let mut allowed = Vec::new();
    if let Some(root) = toolchain_root(tool_path) {
        allowed.push(root);
    }
    allowed.push(env_dir.to_path_buf());
    let store_root = py_store_root(home.root());
    for wheel in wheels {
        let pkg = store_root.join(&wheel.pkg_key);
        if pkg != store_root {
            allowed.push(pkg);
        }
    }
    allowed
}

fn acquire(host: &Host<'_>, home: &Home, path: &Path) -> Result<Box<dyn LockHandle>> {
    let home = home.renew_lock_deadline(host.clock.mono_ns());
    lock_with(
        host.fs,
        path,
        LockMode::Exclusive,
        home.lock_deadline_ns(),
        host.clock,
    )
}

fn rel_inside(worktree: &Path, path: &Path) -> Result<String> {
    let rel = path.strip_prefix(worktree).unwrap_or(path);
    Ok(norm_path(rel))
}

fn norm_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn collect_py_sources(
    host: &Host<'_>,
    root: &Path,
    dir: &Path,
    at_root: bool,
    out: &mut Vec<String>,
) -> Result<()> {
    let entries = host
        .fs
        .read_dir(dir)
        .map_err(|err| Error::from_io("py.replay", err))?;
    for entry in entries {
        if skip_source_dir(&entry.name, at_root) {
            continue;
        }
        let path = dir.join(&entry.name);
        if host.fs.is_symlink(&path).unwrap_or(false) {
            continue;
        }
        if entry.is_dir {
            collect_py_sources(host, root, &path, false, out)?;
            continue;
        }
        if is_py_source_name(&entry.name) {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
    Ok(())
}

fn skip_source_dir(name: &str, at_root: bool) -> bool {
    matches!(
        name,
        ".venv"
            | "venv"
            | "__pycache__"
            | ".git"
            | "node_modules"
            | "target"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
    ) || (at_root && matches!(name, "dist" | "build"))
}

fn is_py_source_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".py")
        || lower.ends_with(".pyi")
        || matches!(
            name,
            "pyproject.toml"
                | "uv.lock"
                | "pylock.toml"
                | "setup.cfg"
                | "tox.ini"
                | "xqua.toml"
                | "ruff.toml"
                | ".ruff.toml"
                | "pyrightconfig.json"
                | "mypy.ini"
                | "pytest.ini"
        )
}

#[cfg(test)]
mod tests {
    use xqua_home::MapEnv;
    use xqua_os::try_lock_with;

    use super::*;

    #[test]
    fn py_build_key_is_64_hex() {
        let key = py_build_key(
            "check",
            "/ws",
            "pyproject.toml",
            &"ab".repeat(32),
            "t",
            "p",
            "e",
        );
        assert!(is_hex64(&key));
        assert_ne!(
            key,
            py_build_key(
                "test",
                "/ws",
                "pyproject.toml",
                &"ab".repeat(32),
                "t",
                "p",
                "e"
            )
        );
    }

    #[test]
    fn windows_tool_lookup_adds_script_suffixes() {
        assert_eq!(
            windows_tool_candidates("ruff"),
            vec!["ruff", "ruff.exe", "ruff.cmd", "ruff.bat"]
        );
        assert_eq!(windows_tool_candidates("ruff.exe"), vec!["ruff.exe"]);
    }

    #[test]
    fn source_digest_skips_caches_and_root_build_only() {
        let root = xqua_test_support::scratch("py-digest");
        let host = Host::real();
        std::fs::create_dir_all(root.join("src/pkg/build")).unwrap();
        std::fs::create_dir_all(root.join("build")).unwrap();
        std::fs::create_dir_all(root.join("__pycache__")).unwrap();
        std::fs::write(root.join("src/pkg/build/keep.py"), b"x = 1\n").unwrap();
        std::fs::write(root.join("build/skip.py"), b"x = 2\n").unwrap();
        std::fs::write(root.join("__pycache__/skip.py"), b"x = 3\n").unwrap();
        std::fs::write(root.join("app.py"), b"x = 4\n").unwrap();
        let digest = py_source_digest(&host, &root).expect("digest");
        assert!(is_hex64(&digest));
        std::fs::write(root.join("build/skip.py"), b"changed\n").unwrap();
        assert_eq!(py_source_digest(&host, &root).expect("stable"), digest);
        std::fs::write(root.join("src/pkg/build/keep.py"), b"x = 9\n").unwrap();
        assert_ne!(py_source_digest(&host, &root).expect("changed"), digest);
    }

    #[test]
    fn replay_rejects_unverified_tests_and_bad_blobs() {
        let home_dir = xqua_test_support::scratch("py-replay-home");
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let cas = Cas::new(&home, &host);
        let work = xqua_test_support::scratch("py-replay-ws");
        let mut stamp = PyReplayStamp {
            exit: 0,
            tool_binary_hash: "aa".repeat(32),
            python_binary_hash: "bb".repeat(32),
            env_key: "cc".repeat(32),
            mode: "test".to_string(),
            sandbox_mode: "off".to_string(),
            read_patch_mode: "off".to_string(),
            argv: vec!["pytest".to_string()],
            manifest_rel: "pyproject.toml".to_string(),
            worktree: norm_path(&work),
            source_digest: "dd".repeat(32),
            read_patch_status: "off".to_string(),
            read_patch_blob: String::new(),
        };
        let expected = stamp.clone();
        assert!(!py_stamp_replayable(
            &stamp,
            &cas,
            &work,
            &stamp.source_digest,
            &expected
        ));
        stamp.mode = "check".to_string();
        let mut expected = stamp.clone();
        assert!(py_stamp_replayable(
            &stamp,
            &cas,
            &work,
            &stamp.source_digest,
            &expected
        ));
        expected.source_digest = "ee".repeat(32);
        assert!(!py_stamp_replayable(
            &stamp,
            &cas,
            &work,
            &expected.source_digest,
            &expected
        ));
        assert!(!verify_stored_read_patch(&cas, &work, "not-a-blob"));
    }

    #[test]
    fn prepare_lock_order_is_21_then_23_then_26() {
        let home_dir = xqua_test_support::scratch("py-lock-home");
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        home.ensure_py_dirs(&host).expect("py dirs");
        let ws = xqua_test_support::scratch("py-lock-ws");
        let sha = "ab".repeat(32);
        std::fs::write(
            ws.join("pyproject.toml"),
            "[project]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\"leftpad\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("uv.lock"),
            format!(
                "version = 1\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nsource = {{ editable = \".\" }}\n\n[[package]]\nname = \"leftpad\"\nversion = \"1.0.0\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\nwheels = [{{ url = \"https://files.pythonhosted.org/packages/ab/leftpad-1.0.0-py3-none-any.whl\", hash = \"sha256:{sha}\" }}]\n"
            ),
        )
        .unwrap();
        let script = "#!/bin/sh\nexit 0\n";
        let script_path = ws.join("tool.sh");
        std::fs::write(&script_path, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&script_path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script_path, perms).unwrap();
        }
        let binary_hash = hash_tool_binary(&host, &script_path).expect("hash");
        let mut lock = XquaLock::parse(b"version = 1\n", Path::new("xqua.lock")).expect("lock");
        for tool in ["python", "ruff"] {
            let spec = PyToolchainSpec {
                tool: tool.to_string(),
                host: HOST_TRIPLE.to_string(),
                version: "1.0.0".to_string(),
                source: "path".to_string(),
                binary_hash: binary_hash.clone(),
                abi_tag: Some("cpython-312".to_string()),
                pypi_package: None,
                integrity: None,
                registry: None,
            };
            let dir = xqua_eco_python::py_toolchain_dir(home.root(), &spec);
            std::fs::create_dir_all(&dir).unwrap();
            let dest = dir.join(tool);
            std::fs::copy(&script_path, &dest).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = std::fs::metadata(&dest).unwrap().permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(&dest, perms).unwrap();
            }
            lock.upsert_python(PythonToolchainPin {
                tool: tool.to_string(),
                host: HOST_TRIPLE.to_string(),
                version: "1.0.0".to_string(),
                source: "path".to_string(),
                binary_hash: binary_hash.clone(),
                abi_tag: Some("cpython-312".to_string()),
                pypi_package: None,
                integrity: None,
                registry: None,
            });
        }
        std::fs::write(ws.join("xqua.lock"), lock.render()).unwrap();
        let integrity = xqua_eco_python::parse_pypi_integrity(&format!("sha256:{sha}")).unwrap();
        let pkg_key = pypi_package_key(
            "leftpad",
            "1.0.0",
            "leftpad-1.0.0-py3-none-any.whl",
            integrity.sha256(),
        );
        let store = home.root().join("store/pypi/leftpad/1.0.0").join(&pkg_key);
        std::fs::create_dir_all(store.join("leftpad")).unwrap();
        std::fs::write(
            store.join("leftpad/__init__.py"),
            b"def pad():\n    return 1\n",
        )
        .unwrap();
        let record = PypiPackageRecord {
            v: 1,
            pkg_key: pkg_key.clone(),
            name: "leftpad".to_string(),
            version: "1.0.0".to_string(),
            filename: "leftpad-1.0.0-py3-none-any.whl".to_string(),
            integrity: format!("sha256:{sha}"),
            store_rel: format!("store/pypi/leftpad/1.0.0/{pkg_key}"),
        };
        let record_path = xqua_fetch::pypi_record_path(&home, &pkg_key);
        std::fs::create_dir_all(record_path.parent().unwrap()).unwrap();
        std::fs::write(record_path, serde_json::to_vec(&record).unwrap()).unwrap();

        let mut options = PyRunOptions::new(PyMode::Lint, &ws);
        options.sandbox = SandboxMode::Off;
        let cas = Cas::new(&home, &host);
        let prepared = prepare_py(&host, &home, &cas, &options).expect("prepare");
        assert!(is_hex64(prepared.buildkey()));
        assert!(is_hex64(prepared.env_key()));
        assert!(!prepared.sandbox_policy().network);
        assert!(
            prepared
                .env_dir()
                .join("site-packages/leftpad/__init__.py")
                .is_file()
        );
        assert!(
            prepared
                .env_dir()
                .join("site-packages/_xqua_editable.pth")
                .is_file()
        );
        let store_lock = py_store_lock_path(&home, &pkg_key);
        let err = try_lock_with(host.fs, &store_lock, LockMode::Exclusive)
            .err()
            .expect("rank 26 still held");
        assert_eq!(err.code, "lock.order");
        let env_key = prepared.env_key().to_string();
        drop(prepared);
        let env_lock = py_env_lock_path(&home, &env_key);
        let low = lock_with(
            host.fs,
            &env_lock,
            LockMode::Exclusive,
            home.lock_deadline_ns(),
            host.clock,
        )
        .expect("rank 21 after drop");
        let high = lock_with(
            host.fs,
            &store_lock,
            LockMode::Exclusive,
            home.lock_deadline_ns(),
            host.clock,
        )
        .expect("rank 23 after rank 21");
        drop(high);
        drop(low);
    }

    #[test]
    fn fmt_check_argv_includes_check_and_write_mode_does_not() {
        let scratch = Path::new("/tmp/scratch");
        let tool = Path::new("/tools/ruff");
        let work = Path::new("/ws");
        let mut check = PyRunOptions::new(PyMode::Fmt, work);
        check.check = true;
        let argv = build_argv(&check, PyToolKind::Ruff, tool, scratch, work);
        assert_eq!(argv.get(1).map(String::as_str), Some("format"));
        assert!(argv.iter().any(|arg| arg == "--check"));
        let write = PyRunOptions::new(PyMode::Fmt, work);
        let argv = build_argv(&write, PyToolKind::Ruff, tool, scratch, work);
        assert!(!argv.iter().any(|arg| arg == "--check"));
    }

    #[test]
    fn remove_missing_path_is_ok() {
        let host = Host::real();
        let missing = xqua_test_support::scratch("py-rm").join("nope");
        remove_path_nofollow(&host, &missing, "py.materialize").expect("missing");
    }
}
