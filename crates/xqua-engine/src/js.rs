//! Virtual `node_modules`, shadow workspaces, and JS/TS check, build, test, and lint.
//!
//! The live worktree is never given a `node_modules` directory. External packages
//! are unpacked under `<home>/build/js/store/<pkg_key>` and linked from
//! `<home>/build/js/nm/<nm_key>`. Runs execute in `<home>/build/js/dirs/<buildkey>/ws`.
//!
//! Lock acquisition is ascending: rank 21 (`build/js/nm/locks`), then rank 23
//! (`build/js/store/locks`, dropped before the next package), then rank 26
//! (`build/js/locks`). [`JsPrepared`] declares the rank-26 guard before the
//! rank-21 guard so Rust drops 26 and then 21.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::{Path, PathBuf},
    process::ExitStatus,
    thread,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use xqua_build::{
    ActionSpec, DiagnosticSummary, DiagnosticsReport, JsLintTool, JsTestRunner, Mount,
    ProcessOutcome, RelPath, ToolId, compress_diagnostics, materialize_read_patch,
    parse_js_lint_json_with_fixes, parse_js_test_failures, parse_tsc_diagnostics_with_shadow,
    span_from_failure_location,
};
use xqua_cas::{
    BlobKey, Cas, TreeHash,
    hash::{canonical_json, checkout_id, hash, hex_encode, is_hex64},
};
use xqua_eco_js::{
    JsToolKind, JsToolchainSpec, JsWorkspace, PackageLock, discover_workspace, js_build_key,
    nm_tree_key, resolve_locked_js_tool,
};
use xqua_eco_rust::{HOST_TRIPLE, XquaLock, xqua_lock::JsToolchainPin};
use xqua_fetch::{npm_package_record_key, read_npm_record};
use xqua_home::Home;
use xqua_os::{
    Error, FileMode, FileStat, Host, LockHandle, LockMode, ReadPatchMode, Result, SandboxMode,
    SandboxPolicy, Sharing, SupervisedCommand, SupervisedStdio, TraceHandle, TraceRequest,
    atomic_write, dev_null, js_nm_root, js_store_root, lock_with, share_file, system_optional_ro,
    toolchain_root,
};

use crate::{
    diag::{FixCandidate, test_failure_diagnostic},
    fix::{
        FixPassOutcome, FixScope, invalid_placeholder, is_valid_rel_posix, merge_reports,
        minimal_edit, protected_placeholder, resolve_raw_fix_candidates,
    },
    test_run::capture_clock,
};

/// Largest source file the lint fix-stage copies.
const MAX_FIX_STAGE_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Source bytes the lint fix-stage copies per pass.
const MAX_FIX_STAGE_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
const JS_SOURCE_EXTS: [&str; 8] = ["js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts"];
const FILE_RO: u32 = 0o444;
const FILE_EXEC: u32 = 0o555;
const DIR_MODE: u32 = 0o555;
const LAYOUT_DIR: u32 = 0o755;
const OUTPUT_CAP: usize = 4 * 1024 * 1024;

/// JS engine phase. `Test` is the only mode that senses ReadPatch impurities.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsMode {
    Check,
    Build,
    Test,
    Lint,
}

impl JsMode {
    /// Stable CLI spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            JsMode::Check => "check",
            JsMode::Build => "build",
            JsMode::Test => "test",
            JsMode::Lint => "lint",
        }
    }

    /// `false` for check, build, and lint. `true` for test.
    pub fn sense_impurities(self) -> bool {
        matches!(self, JsMode::Test)
    }

    fn tool_kind(
        self,
        test_runner: Option<JsTestRunner>,
        lint_tool: Option<JsLintTool>,
    ) -> JsToolKind {
        match self {
            JsMode::Check | JsMode::Build => JsToolKind::Tsgo,
            JsMode::Test => match test_runner.unwrap_or(JsTestRunner::Node) {
                JsTestRunner::Node | JsTestRunner::Vitest => JsToolKind::Node,
                JsTestRunner::Bun => JsToolKind::Bun,
                JsTestRunner::Deno => JsToolKind::Deno,
            },
            JsMode::Lint => match lint_tool.unwrap_or(JsLintTool::Oxlint) {
                JsLintTool::Oxlint => JsToolKind::Oxlint,
                JsLintTool::Biome => JsToolKind::Biome,
                JsLintTool::Eslint => JsToolKind::Eslint,
            },
        }
    }
}

/// Inputs for [`prepare_js`] and [`run_js`].
#[derive(Clone, Debug)]
pub struct JsRunOptions {
    pub mode: JsMode,
    pub workspace_root: PathBuf,
    pub ceiling: Option<PathBuf>,
    pub manifest_path: Option<PathBuf>,
    pub sandbox: SandboxMode,
    pub tsconfig: Option<PathBuf>,
    pub test_runner: Option<JsTestRunner>,
    pub lint_tool: Option<JsLintTool>,
    pub read_patch: ReadPatchMode,
    /// `xqua` or `xquad` binary. When set, the child is spawned behind
    /// [`SupervisedCommand`]. When absent, the child is still a process tree
    /// via `spawn_direct` (no death-pipe supervisor).
    pub supervisor: Option<PathBuf>,
    pub extra_args: Vec<String>,
    pub capability_profile: Option<crate::RuntimeCapabilityProfile>,
}

impl JsRunOptions {
    /// Check, build, test, or lint `workspace_root` with sandbox `auto` and
    /// ReadPatch off. Callers that gate evidence set `read_patch` and `supervisor`.
    pub fn new(mode: JsMode, workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            mode,
            workspace_root: workspace_root.into(),
            ceiling: None,
            manifest_path: None,
            sandbox: SandboxMode::Auto,
            tsconfig: None,
            test_runner: None,
            lint_tool: None,
            read_patch: ReadPatchMode::Off,
            supervisor: None,
            extra_args: Vec::new(),
            capability_profile: None,
        }
    }
}

/// Narrowed ReadPatch inputs for one JS action.
///
/// `allowed_external_ro` is the tool entry root, the shadow workspace, the
/// exact `build/js/nm/<nm_key>` directory, and each pinned `build/js/store/<pkg_key>`.
/// It never lists `toolchains/js` or `build/js/store` as a whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsReadPatch {
    pub allowed_external_ro: Vec<PathBuf>,
    pub sense_impurities: bool,
}

/// Owner record at `build/js/owners/<buildkey>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsOwnerRecord {
    pub v: u32,
    pub buildkey: String,
    pub checkout_id: String,
    pub last_used_ms: u64,
    pub nm_key: String,
    pub pkg_keys: Vec<String>,
    pub root: String,
}

/// One JS unit inside a [`JsRun`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsUnitReport {
    pub mode: JsMode,
    pub exit_code: i32,
    pub outcome: ProcessOutcome,
    pub diagnostics: DiagnosticsReport,
    pub stdout: String,
    pub stderr: String,
    pub read_patch_status: String,
    /// Canonical JSON of the captured [`xqua_build::ReadPatch`], empty when absent.
    pub read_patch_canon: String,
    pub outside_root: bool,
    pub nondet_probes: bool,
    pub network_attempts: bool,
}

/// Result of [`run_js`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsRun {
    pub mode: JsMode,
    pub nm_key: String,
    pub buildkey: String,
    pub network: bool,
    pub sense_impurities: bool,
    pub units: Vec<JsUnitReport>,
}

/// Prepared JS action. Rank 26 is declared before rank 21 so drop releases 26 first.
pub struct JsPrepared {
    _build_guard: Box<dyn LockHandle>,
    _nm_guard: Box<dyn LockHandle>,
    mode: JsMode,
    policy: SandboxPolicy,
    read_patch: JsReadPatch,
    read_patch_mode: ReadPatchMode,
    shadow_ws: PathBuf,
    out_dir: PathBuf,
    scratch_dir: PathBuf,
    worktree: PathBuf,
    home_root: PathBuf,
    nm_key: String,
    buildkey: String,
    nm_dir: PathBuf,
    tool_path: PathBuf,
    argv: Vec<String>,
    env: BTreeMap<String, String>,
    action: ActionSpec,
    lint_tool: Option<JsLintTool>,
    test_runner: Option<JsTestRunner>,
    supervisor: Option<PathBuf>,
}

impl JsPrepared {
    pub fn mode(&self) -> JsMode {
        self.mode
    }

    pub fn nm_key(&self) -> &str {
        &self.nm_key
    }

    pub fn buildkey(&self) -> &str {
        &self.buildkey
    }

    pub fn shadow_ws(&self) -> &Path {
        &self.shadow_ws
    }

    pub fn nm_dir(&self) -> &Path {
        &self.nm_dir
    }

    pub fn worktree(&self) -> &Path {
        &self.worktree
    }

    pub fn sandbox_policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    pub fn read_patch(&self) -> &JsReadPatch {
        &self.read_patch
    }

    pub fn sense_impurities(&self) -> bool {
        self.read_patch.sense_impurities
    }

    pub fn action_spec(&self) -> &ActionSpec {
        &self.action
    }

    /// Run the prepared tool. Locks stay held until `self` drops.
    pub fn execute(&self, host: &Host<'_>) -> Result<JsUnitReport> {
        host.barrier()?;
        // Reads in the temp directory are not recorded. The build lock keeps
        // other runs out of it.
        xqua_build::renew_dir(host.fs, &self.scratch_dir)
            .map_err(|e| Error::from_io("js.materialize", e))?;
        let t0 = capture_clock(&self.scratch_dir, host.clock);
        if self.read_patch_mode == ReadPatchMode::Require && self.supervisor.is_none() {
            return Err(Error::operational(
                "readpatch.unsupported",
                "read-patch require needs a supervisor binary",
            ));
        }
        let trace = (self.read_patch_mode != ReadPatchMode::Off && self.supervisor.is_some())
            .then_some(TraceRequest {
                mode: self.read_patch_mode,
                sense_impurities: self.read_patch.sense_impurities,
            });
        let (mut tree, trace_handle) = spawn_js_tool(
            self,
            &self.argv,
            &self.shadow_ws,
            &self.policy,
            trace.as_ref(),
        )?;
        let stdout_pipe = tree.take_stdout();
        let stderr_pipe = tree.take_stderr();
        let stdout_thread = stdout_pipe.map(read_pipe);
        let stderr_thread = stderr_pipe.map(read_pipe);
        let trace_thread = thread::spawn(move || trace_handle.collect());
        let status = tree
            .wait()
            .map_err(|e| Error::operational("run.wait", e.to_string()))?;
        drop(tree);
        let stdout = join_pipe(stdout_thread);
        let stderr = join_pipe(stderr_thread);
        let trace_outcome =
            trace_thread
                .join()
                .unwrap_or_else(|_| xqua_os::TraceOutcome::Aborted {
                    reason: "trace reader thread panicked".to_string(),
                });
        let parents: BTreeMap<String, Option<FileStat>> = BTreeMap::new();
        let exclude = Vec::<PathBuf>::new();
        let allowed_rw: [&Path; 2] = [&self.scratch_dir, &self.out_dir];
        let norm = xqua_build::NormalizeConfig {
            root: &self.worktree,
            scratch_dir: &self.scratch_dir,
            home_root: &self.home_root,
            exclude_under_root: &exclude,
            record_output_reads: false,
            allowed_external_ro: &self.read_patch.allowed_external_ro,
            allowed_rw_dirs: &allowed_rw,
            exempt_home_root: !self.read_patch.sense_impurities,
            sense_impurities: self.read_patch.sense_impurities,
            sysfs: xqua_build::SysfsReads::Dropped,
            pre_output_parent_stats: &parents,
            t0,
            staged_snapshots: None,
            looks: None,
            crate_reads: None,
        };
        let captured = materialize_read_patch(trace_outcome, self.read_patch_mode, &norm)?;
        if self.read_patch_mode == ReadPatchMode::Require
            && captured.status == xqua_os::ReadPatchStatus::Untraced
        {
            return Err(Error::operational(
                "readpatch.unsupported",
                if captured.detail.is_empty() {
                    "read-patch require was not traced".to_string()
                } else {
                    captured.detail.clone()
                },
            ));
        }
        let read_patch_canon = match captured
            .patch
            .as_ref()
            .and_then(|patch| canonical_json(patch).ok())
        {
            Some(bytes) => String::from_utf8(bytes).unwrap_or_default(),
            None => String::new(),
        };
        let outside_root = captured.patch.as_ref().is_some_and(|p| p.outside_root);
        let nondet_probes = captured.patch.as_ref().is_some_and(|p| p.nondet_probes);
        let network_attempts = captured.patch.as_ref().is_some_and(|p| p.network_attempts);
        let outcome = exit_outcome(&status);
        let exit_code = outcome.exit_code();
        let diagnostics = compress_diagnostics(parse_tool_diagnostics(
            self.mode,
            self.lint_tool,
            self.test_runner,
            &self.worktree,
            &self.shadow_ws,
            &stdout,
            &stderr,
        )?);
        Ok(JsUnitReport {
            mode: self.mode,
            exit_code,
            outcome,
            diagnostics,
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            read_patch_status: captured.status.as_str().to_string(),
            read_patch_canon,
            outside_root,
            nondet_probes,
            network_attempts,
        })
    }
}

/// Deterministic 64-hex virtual `node_modules` key.
///
/// Folds lock bytes, workspace member directories, npm OS/CPU names, and the
/// sorted `(link path, target)` pairs. Pair order does not change the key.
pub fn js_nm_key(
    lock_bytes: &[u8],
    member_dirs: &[&str],
    os_name: &str,
    arch_name: &str,
    links: &[(&str, &str)],
) -> String {
    let lock_hex = hex_encode(&hash("xqua/js-lock-bytes/v1", &[lock_bytes]));
    let mut pairs: Vec<(String, String)> = Vec::new();
    pairs.push(("\u{0}arch".to_string(), arch_name.to_string()));
    pairs.push(("\u{0}lock".to_string(), lock_hex));
    pairs.push(("\u{0}os".to_string(), os_name.to_string()));
    let mut members: Vec<&str> = member_dirs.to_vec();
    members.sort_unstable();
    for dir in members {
        pairs.push((format!("\u{0}member:{dir}"), dir.to_string()));
    }
    for (link, target) in links {
        pairs.push(((*link).to_string(), (*target).to_string()));
    }
    let refs: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    nm_tree_key(&refs)
}

/// First 16 hex characters of a 64-hex content key, used as the lock file stem.
pub(crate) fn js_lock_stem(key: &str) -> &str {
    let n = key.len().min(16);
    &key[..n]
}

pub(crate) fn js_nm_lock_path(home: &Home, nm_key: &str) -> PathBuf {
    home.path("build/js/nm/locks")
        .join(format!("{}.lock", js_lock_stem(nm_key)))
}

pub(crate) fn js_store_lock_path(home: &Home, pkg_key: &str) -> PathBuf {
    home.path("build/js/store/locks")
        .join(format!("{}.lock", js_lock_stem(pkg_key)))
}

pub(crate) fn js_build_lock_path(home: &Home, buildkey: &str) -> PathBuf {
    home.path("build/js/locks")
        .join(format!("{}.lock", js_lock_stem(buildkey)))
}

pub(crate) fn js_owner_path(home: &Home, buildkey: &str) -> PathBuf {
    home.path("build/js/owners")
        .join(format!("{buildkey}.json"))
}

pub(crate) fn load_js_owners(home: &Home) -> Vec<JsOwnerRecord> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(home.path("build/js/owners")) else {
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
        if let Ok(owner) = serde_json::from_slice::<JsOwnerRecord>(&bytes) {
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

/// Materialize the virtual store and shadow workspace and take ranks 21 and 26.
pub fn prepare_js(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &JsRunOptions,
) -> Result<JsPrepared> {
    home.ensure_js_dirs(host)?;
    let detected = discover_workspace(
        host,
        &options.workspace_root,
        options.ceiling.as_deref(),
        options.manifest_path.as_deref(),
    )?;
    if detected.js_manifest.is_none() {
        return Err(Error::operational(
            "eco.not_workspace",
            "no package.json or tsconfig.json within the worktree ceiling",
        ));
    }
    xqua_eco_js::check_js_lock_supported(&detected)?;
    let lock_path = detected.js_lock.as_deref().ok_or_else(|| {
        Error::operational(
            "js.lock_invalid",
            "package-lock.json, pnpm-lock.yaml, bun.lock, yarn.lock, or deno.lock is required to materialize node_modules",
        )
    })?;
    let lock_bytes = host
        .fs
        .read(lock_path)
        .map_err(|e| Error::from_io("js.lock_invalid", e))?;
    let package_lock = PackageLock::parse(&lock_bytes, lock_path)?;
    let js_dir = detected
        .js_manifest
        .as_ref()
        .and_then(|path| path.parent())
        .unwrap_or(detected.root.as_path());
    let worktree = host
        .fs
        .canonicalize(js_dir)
        .unwrap_or_else(|_| js_dir.to_path_buf());
    let workspace = JsWorkspace::load_with_ceiling(host, &worktree, options.ceiling.as_deref())?;
    package_lock.validate_workspace(&workspace)?;

    let config = home.config(host)?;
    let registry = config.registry_npm.default_url.clone();
    let mut links: BTreeMap<String, String> = BTreeMap::new();
    let mut pkg_keys: BTreeSet<String> = BTreeSet::new();
    let mut bins: Vec<(String, String, String)> = Vec::new();
    for pkg in package_lock.packages.values() {
        if pkg.install_path.is_empty() {
            continue;
        }
        if pkg.link {
            let resolved = pkg.resolved.clone().ok_or_else(|| {
                Error::operational(
                    "js.lock_invalid",
                    format!("{} is a link without resolved", pkg.install_path),
                )
            })?;
            links.insert(pkg.install_path.clone(), format!("ws:{resolved}"));
            push_bins(&pkg.install_path, &pkg.bin, &mut bins);
            continue;
        }
        if !pkg.is_external_tarball() || !package_matches_host(pkg) {
            continue;
        }
        let pkg_key = npm_package_record_key(&registry, pkg)?;
        let integrity = pkg.integrity.as_ref().map(|i| i.raw.as_str()).unwrap_or("");
        let record = read_npm_record(
            host,
            home,
            cas,
            &pkg_key,
            &pkg.name,
            &pkg.version,
            integrity,
        )?
        .ok_or_else(|| {
            Error::operational(
                "registry.offline_miss",
                format!(
                    "{} {} is not fetched; run `xqua fetch`",
                    pkg.name, pkg.version
                ),
            )
        })?;
        if record.tree_hash.len() != 64 {
            return Err(Error::operational(
                "registry.offline_miss",
                format!("{} {} record is missing a tree hash", pkg.name, pkg.version),
            ));
        }
        links.insert(pkg.install_path.clone(), pkg_key.clone());
        pkg_keys.insert(pkg_key);
        push_bins(&pkg.install_path, &pkg.bin, &mut bins);
    }

    let member_dirs: Vec<&str> = workspace.members.keys().map(String::as_str).collect();
    let link_pairs: Vec<(&str, &str)> = links
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let nm_key = js_nm_key(
        &lock_bytes,
        &member_dirs,
        npm_os_name(),
        npm_cpu_name(),
        &link_pairs,
    );
    if !is_hex64(&nm_key) {
        return Err(Error::invariant("js.materialize", "nm key is not 64 hex"));
    }

    let kind = options
        .mode
        .tool_kind(options.test_runner, options.lint_tool);
    let tool_path = resolve_tool(host, home, &worktree, kind)?;
    let tsconfig_rel = resolve_tsconfig_rel(host, &worktree, options, &detected.tsconfigs)?;
    let buildkey = js_build_key(&[
        nm_key.as_bytes(),
        options.mode.as_str().as_bytes(),
        worktree.to_string_lossy().as_bytes(),
        kind.as_str().as_bytes(),
        tsconfig_rel.as_bytes(),
    ]);
    let descriptor = canonical_json(&json!({
        "arch": npm_cpu_name(),
        "links": links,
        "nm_key": nm_key,
        "os": npm_os_name(),
    }))
    .map_err(|e| Error::invariant("js.materialize", e.to_string()))?;
    let layout_blob = cas.put_blob(&descriptor)?;
    let layout_manifest = canonical_json(&json!({
        "entries": [{
            "path": "layout.json",
            "kind": "file",
            "blob": layout_blob.as_str(),
            "exec": false
        }]
    }))
    .map_err(|e| Error::invariant("js.materialize", e.to_string()))?;
    let nm_tree = cas.put_tree(&layout_manifest)?;

    let home = home.renew_lock_deadline(host.clock.mono_ns());
    host.barrier()?;
    let nm_guard = crate::exec::acquire_checkout_lock(
        host,
        &home,
        &js_nm_lock_path(&home, &nm_key),
        LockMode::Exclusive,
    )?;
    let mut pkg_list: Vec<String> = pkg_keys.iter().cloned().collect();
    pkg_list.sort();
    for pkg_key in &pkg_list {
        let store_guard = acquire(host, &home, &js_store_lock_path(&home, pkg_key))?;
        materialize_store_pkg(host, &home, cas, &package_lock, &registry, pkg_key)?;
        drop(store_guard);
    }
    let nm_dir = js_nm_root(home.root()).join(&nm_key);
    materialize_nm_links(host, &home, &worktree, &nm_dir, &links)?;
    materialize_bins(host, &nm_dir, &bins)?;

    let build_guard = crate::exec::acquire_checkout_lock(
        host,
        &home,
        &js_build_lock_path(&home, &buildkey),
        LockMode::Exclusive,
    )?;
    let build_dir = home.path("build/js/dirs").join(&buildkey);
    let shadow_ws = build_dir.join("ws");
    let out_dir = build_dir.join("out");
    let scratch_dir = build_dir.join("tmp");
    for dir in [&build_dir, &shadow_ws, &out_dir, &scratch_dir] {
        host.fs
            .create_dir_all(dir)
            .map_err(|e| Error::from_io("js.materialize", e))?;
        host.fs
            .set_file_mode(dir, LAYOUT_DIR)
            .map_err(|e| Error::from_io("js.materialize", e))?;
    }
    materialize_shadow(host, &worktree, &shadow_ws, &nm_dir)?;

    let emit_into_worktree = options.mode == JsMode::Build
        && tsconfig_emits_into_worktree(host, &worktree, options, &tsconfig_rel)?;
    let sandbox_inputs = SandboxInputs {
        options,
        worktree: &worktree,
        tool_path: &tool_path,
        shadow_ws: &shadow_ws,
        nm_dir: &nm_dir,
        home: &home,
        pkg_keys: &pkg_list,
        out_dir: &out_dir,
        scratch_dir: &scratch_dir,
        emit_into_worktree,
    };
    let mut policy = build_sandbox_policy(&sandbox_inputs)?;
    policy.hold_path(&worktree)?;
    let allowed_external_ro = build_allowed_external_ro(&sandbox_inputs);
    let read_patch = JsReadPatch {
        allowed_external_ro,
        sense_impurities: options.mode.sense_impurities(),
    };
    let argv = build_argv(
        options,
        &tool_path,
        &tsconfig_rel,
        &out_dir,
        emit_into_worktree,
    );
    let mut env = hermetic_env(&scratch_dir);
    crate::plan::apply_capability_profile_to_polyglot(
        options.capability_profile.as_ref(),
        &mut policy,
        &worktree,
        &mut env,
    );
    let version_hash = hex_encode(&hash("xqua/tool-version/v1", &[kind.as_str().as_bytes()]));
    let file_hash = hex_encode(&hash(
        xqua_cas::hash::DOMAIN_TOOL,
        &[&host
            .fs
            .read(&tool_path)
            .map_err(|e| Error::from_io("toolchain.probe", e))?],
    ));
    let action = ActionSpec {
        tool: ToolId {
            invoked: kind.as_str().to_string(),
            tool_path: tool_path.clone(),
            file_hash,
            version_hash,
        },
        argv: argv.clone(),
        cwd: RelPath::parse(".")?,
        inputs: BTreeMap::from([(Mount::parse("js_nm")?, nm_tree)]),
        env: env.clone(),
        host: HOST_TRIPLE.to_string(),
        target: HOST_TRIPLE.to_string(),
        outputs: vec![RelPath::parse("out")?],
    };
    let owner = JsOwnerRecord {
        v: 1,
        buildkey: buildkey.clone(),
        checkout_id: checkout_id("js", &worktree.to_string_lossy()),
        last_used_ms: host.clock.wall_ms(),
        nm_key: nm_key.clone(),
        pkg_keys: pkg_list,
        root: worktree.to_string_lossy().into_owned(),
    };
    let owner_bytes =
        canonical_json(&owner).map_err(|e| Error::invariant("js.materialize", e.to_string()))?;
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &js_owner_path(&home, &buildkey),
        &owner_bytes,
        FileMode::Private,
    )
    .map_err(|e| Error::from_io("js.materialize", e))?;

    Ok(JsPrepared {
        _build_guard: build_guard,
        _nm_guard: nm_guard,
        mode: options.mode,
        policy,
        read_patch,
        read_patch_mode: options.read_patch,
        shadow_ws,
        out_dir,
        scratch_dir,
        worktree,
        home_root: home.root().to_path_buf(),
        nm_key,
        buildkey,
        nm_dir,
        tool_path,
        argv,
        env,
        action,
        lint_tool: options.lint_tool,
        test_runner: options.test_runner,
        supervisor: options.supervisor.clone(),
    })
}

/// Prepare and execute one JS action. `JsPrepared` drops after the child exits,
/// releasing rank 26 before rank 21.
pub fn run_js(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &JsRunOptions,
) -> Result<JsRun> {
    let prepared = prepare_js(host, home, cas, options)?;
    let unit = prepared.execute(host)?;
    Ok(JsRun {
        mode: prepared.mode(),
        nm_key: prepared.nm_key().to_string(),
        buildkey: prepared.buildkey().to_string(),
        network: prepared.sandbox_policy().network,
        sense_impurities: prepared.sense_impurities(),
        units: vec![unit],
    })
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

fn resolve_tool(
    host: &Host<'_>,
    home: &Home,
    worktree: &Path,
    kind: JsToolKind,
) -> Result<PathBuf> {
    let lock_path = worktree.join("xqua.lock");
    let parsed = XquaLock::load(host, &lock_path)?;
    let Some(lock) = parsed else {
        return Err(Error::operational(
            "toolchain.not_installed",
            format!(
                "{} is not pinned in xqua.lock (run `xqua toolchain resolve --js`)",
                kind.as_str()
            ),
        ));
    };
    let pin = lock
        .js_toolchains
        .iter()
        .find(|pin| pin.tool == kind.as_str() && pin.host == HOST_TRIPLE)
        .ok_or_else(|| {
            Error::operational(
                "toolchain.not_installed",
                format!(
                    "{} has no [[toolchain.js]] pin for host {HOST_TRIPLE}",
                    kind.as_str()
                ),
            )
        })?;
    resolve_locked_js_tool(host, home.root(), &spec_from_pin(pin))
}

fn spec_from_pin(pin: &JsToolchainPin) -> JsToolchainSpec {
    JsToolchainSpec {
        tool: pin.tool.clone(),
        host: pin.host.clone(),
        version: pin.version.clone(),
        source: pin.source.clone(),
        binary_hash: pin.binary_hash.clone(),
        npm_package: pin.npm_package.clone(),
        integrity: pin.integrity.clone(),
        registry: pin.registry.clone(),
    }
}

fn resolve_tsconfig_rel(
    host: &Host<'_>,
    worktree: &Path,
    options: &JsRunOptions,
    discovered: &[PathBuf],
) -> Result<String> {
    if let Some(explicit) = &options.tsconfig {
        return rel_inside(host, worktree, explicit);
    }
    if let Some(first) = discovered.first() {
        return rel_inside(host, worktree, first);
    }
    Ok(String::new())
}

fn rel_inside(host: &Host<'_>, worktree: &Path, path: &Path) -> Result<String> {
    let canon_wt = host
        .fs
        .canonicalize(worktree)
        .unwrap_or_else(|_| worktree.to_path_buf());
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        worktree.join(path)
    };
    let canon = host.fs.canonicalize(&abs).unwrap_or(abs);
    if !canon.starts_with(&canon_wt) {
        return Err(Error::operational(
            "conformance.external_path_dependency",
            format!(
                "tsconfig {} escapes the worktree {}",
                canon.display(),
                canon_wt.display()
            ),
        ));
    }
    let rel = canon.strip_prefix(&canon_wt).unwrap_or(&canon);
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let std::path::Component::Normal(seg) = comp {
            parts.push(seg.to_string_lossy().into_owned());
        }
    }
    Ok(parts.join("/"))
}

fn tsconfig_emits_into_worktree(
    host: &Host<'_>,
    worktree: &Path,
    options: &JsRunOptions,
    tsconfig_rel: &str,
) -> Result<bool> {
    if options.mode != JsMode::Build || tsconfig_rel.is_empty() {
        return Ok(false);
    }
    let path = worktree.join(tsconfig_rel);
    if host.fs.metadata(&path).is_err() {
        return Ok(false);
    }
    let cfg = xqua_eco_js::TsConfig::load(host, worktree, &path, Some(worktree))?;
    let Some(out_dir) = cfg.out_dir.as_deref() else {
        return Ok(false);
    };
    let abs = worktree.join(out_dir);
    let canon_wt = host
        .fs
        .canonicalize(worktree)
        .unwrap_or_else(|_| worktree.to_path_buf());
    let canon = host.fs.canonicalize(&abs).unwrap_or(abs);
    Ok(canon.starts_with(&canon_wt))
}

fn materialize_store_pkg(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    package_lock: &PackageLock,
    registry: &str,
    pkg_key: &str,
) -> Result<()> {
    let pkg = package_lock
        .packages
        .values()
        .find(|pkg| {
            pkg.is_external_tarball()
                && npm_package_record_key(registry, pkg).ok().as_deref() == Some(pkg_key)
        })
        .ok_or_else(|| {
            Error::operational(
                "registry.offline_miss",
                format!("store package {pkg_key} is not in the JS lockfile"),
            )
        })?;
    let integrity = pkg.integrity.as_ref().map(|i| i.raw.as_str()).unwrap_or("");
    let record = read_npm_record(host, home, cas, pkg_key, &pkg.name, &pkg.version, integrity)?
        .ok_or_else(|| {
            Error::operational(
                "registry.offline_miss",
                format!(
                    "{} {} is not fetched; run `xqua fetch`",
                    pkg.name, pkg.version
                ),
            )
        })?;
    let dest = js_store_root(home.root()).join(pkg_key);
    let stamp = js_store_root(home.root()).join(format!("{pkg_key}.stamp"));
    if host.fs.metadata(&dest).is_ok_and(|m| m.is_dir)
        && host
            .fs
            .read(&stamp)
            .ok()
            .is_some_and(|bytes| bytes.trim_ascii() == record.tree_hash.as_bytes())
    {
        return Ok(());
    }
    host.barrier()?;
    if std::fs::symlink_metadata(&dest).is_ok() {
        remove_path_nofollow(host, &dest, "js.materialize")?;
    }
    host.fs
        .create_dir_all(&dest)
        .map_err(|e| Error::from_io("js.materialize", e))?;
    let tree = TreeHash::parse(record.tree_hash.clone())?;
    let manifest = cas.get_tree(&tree)?;
    let value: Value = serde_json::from_slice(&manifest)
        .map_err(|e| Error::invariant("cas.corrupt", format!("tree {}: {e}", tree)))?;
    let entries = value
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invariant("cas.corrupt", format!("tree {tree} has no entries")))?;
    let mut dirs = BTreeSet::new();
    dirs.insert(dest.clone());
    for entry in entries {
        let path = entry.get("path").and_then(Value::as_str).unwrap_or("");
        let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind != "file" {
            return Err(Error::invariant(
                "cas.corrupt",
                format!("tree {tree} has an unusable entry {path:?}"),
            ));
        }
        let rel = safe_rel(path)?;
        let blob = entry.get("blob").and_then(Value::as_str).unwrap_or("");
        let bytes = cas.get_blob(&BlobKey::parse(blob.to_string())?)?;
        let file_dest = dest.join(&rel);
        if let Some(parent) = file_dest.parent() {
            host.fs
                .create_dir_all(parent)
                .map_err(|e| Error::from_io("js.materialize", e))?;
            let mut current = parent.to_path_buf();
            while current.starts_with(&dest) {
                dirs.insert(current.clone());
                if !current.pop() {
                    break;
                }
            }
        }
        let exec = entry.get("exec").and_then(Value::as_bool).unwrap_or(false);
        place_cas_file(
            host,
            home,
            blob,
            &bytes,
            &file_dest,
            if exec { FILE_EXEC } else { FILE_RO },
        )?;
    }
    let mut ordered: Vec<PathBuf> = dirs.into_iter().collect();
    ordered.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
    for dir in ordered {
        host.fs
            .set_file_mode(&dir, DIR_MODE)
            .map_err(|e| Error::from_io("js.materialize", e))?;
    }
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &stamp,
        format!("{}\n", record.tree_hash).as_bytes(),
        FileMode::ReadOnly,
    )
    .map_err(|e| Error::from_io("js.materialize", e))?;
    Ok(())
}

fn place_cas_file(
    host: &Host<'_>,
    home: &Home,
    blob_key: &str,
    bytes: &[u8],
    dest: &Path,
    mode: u32,
) -> Result<()> {
    if let Some(parent) = dest.parent() {
        host.fs
            .create_dir_all(parent)
            .map_err(|e| Error::from_io("js.materialize", e))?;
    }
    if std::fs::symlink_metadata(dest).is_ok() {
        remove_path_nofollow(host, dest, "js.materialize")?;
    }
    let src = cas_blob_path(home, blob_key);
    if blob_key.len() >= 4 && host.fs.metadata(&src).is_ok() {
        let level = share_file(host.fs, &src, dest, Sharing::Reflink)
            .map_err(|e| Error::from_io("js.materialize", e))?;
        if level == Sharing::Hardlink {
            host.fs
                .remove_file(dest)
                .map_err(|e| Error::from_io("js.materialize", e))?;
            host.fs
                .write_new(dest, bytes, FileMode::ReadOnly)
                .map_err(|e| Error::from_io("js.materialize", e))?;
        }
    } else {
        host.fs
            .write_new(dest, bytes, FileMode::ReadOnly)
            .map_err(|e| Error::from_io("js.materialize", e))?;
    }
    host.fs
        .set_file_mode(dest, mode)
        .map_err(|e| Error::from_io("js.materialize", e))?;
    Ok(())
}

fn cas_blob_path(home: &Home, key: &str) -> PathBuf {
    home.path("cas/blobs")
        .join(&key[..2])
        .join(&key[2..4])
        .join(key)
}

fn materialize_nm_links(
    host: &Host<'_>,
    home: &Home,
    worktree: &Path,
    nm_dir: &Path,
    links: &BTreeMap<String, String>,
) -> Result<()> {
    ensure_under(home.root(), nm_dir)?;
    host.fs
        .create_dir_all(nm_dir)
        .map_err(|e| Error::from_io("js.materialize", e))?;
    for (install_path, target) in links {
        let dst = nm_dir.join(install_path);
        ensure_under(nm_dir, &dst)?;
        if let Some(parent) = dst.parent() {
            host.fs
                .create_dir_all(parent)
                .map_err(|e| Error::from_io("js.materialize", e))?;
        }
        let src = if let Some(rel) = target.strip_prefix("ws:") {
            member_target(host, worktree, rel)?
        } else {
            let store = js_store_root(home.root()).join(target);
            ensure_under(&js_store_root(home.root()), &store)?;
            store
        };
        replace_dir_link(host, &src, &dst)?;
    }
    Ok(())
}

fn member_target(host: &Host<'_>, worktree: &Path, rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || Path::new(rel).is_absolute() || rel.split(['/', '\\']).any(|s| s == "..") {
        return Err(Error::operational(
            "conformance.external_path_dependency",
            format!("workspace link {rel:?} escapes the worktree"),
        ));
    }
    let joined = worktree.join(rel);
    let canon_wt = host
        .fs
        .canonicalize(worktree)
        .unwrap_or_else(|_| worktree.to_path_buf());
    let canon = host.fs.canonicalize(&joined).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::operational(
                "js.lock_invalid",
                format!("workspace link target {} does not exist", joined.display()),
            )
        } else {
            Error::from_io("js.materialize", e)
        }
    })?;
    if !canon.starts_with(&canon_wt) {
        return Err(Error::operational(
            "conformance.external_path_dependency",
            format!(
                "workspace link {} escapes the worktree {}",
                canon.display(),
                canon_wt.display()
            ),
        ));
    }
    Ok(canon)
}

fn materialize_bins(
    host: &Host<'_>,
    nm_dir: &Path,
    bins: &[(String, String, String)],
) -> Result<()> {
    for (install_path, name, bin_path) in bins {
        let Some(bin_dir_rel) = bin_dir_rel(install_path) else {
            continue;
        };
        let rel_target = bin_rel(install_path, bin_path)?;
        let bin_dir = nm_dir.join(&bin_dir_rel);
        ensure_under(nm_dir, &bin_dir)?;
        host.fs
            .create_dir_all(&bin_dir)
            .map_err(|e| Error::from_io("js.materialize", e))?;
        host.fs
            .set_file_mode(&bin_dir, LAYOUT_DIR)
            .map_err(|e| Error::from_io("js.materialize", e))?;
        write_shim(host, &bin_dir.join(name), &rel_target)?;
    }
    Ok(())
}

fn materialize_shadow(
    host: &Host<'_>,
    worktree: &Path,
    shadow_ws: &Path,
    nm_dir: &Path,
) -> Result<()> {
    let entries = host
        .fs
        .read_dir(worktree)
        .map_err(|e| Error::from_io("js.materialize", e))?;
    for entry in entries {
        if entry.name == "node_modules" {
            continue;
        }
        let src = worktree.join(&entry.name);
        let dst = shadow_ws.join(&entry.name);
        if host.fs.is_symlink(&src).unwrap_or(false) || !entry.is_dir {
            replace_file_link(host, &src, &dst)?;
        } else {
            replace_dir_link(host, &src, &dst)?;
        }
    }
    let nm_target = nm_dir.join("node_modules");
    host.fs
        .create_dir_all(&nm_target)
        .map_err(|e| Error::from_io("js.materialize", e))?;
    replace_dir_link(host, &nm_target, &shadow_ws.join("node_modules"))?;
    Ok(())
}

fn replace_dir_link(host: &Host<'_>, src: &Path, dst: &Path) -> Result<()> {
    clear_link_dest(host, dst)?;
    host.fs
        .create_dir_link(src, dst)
        .map_err(|e| Error::from_io("js.materialize", e))?;
    Ok(())
}

fn replace_file_link(host: &Host<'_>, src: &Path, dst: &Path) -> Result<()> {
    clear_link_dest(host, dst)?;
    host.fs
        .create_symlink(src, dst)
        .map_err(|e| Error::from_io("js.materialize", e))?;
    Ok(())
}

fn clear_link_dest(host: &Host<'_>, dst: &Path) -> Result<()> {
    remove_path_nofollow(host, dst, "js.materialize")
}

/// Remove `path` without walking a directory symlink or NTFS junction.
///
/// `remove_file` on a Windows directory link returns `ERROR_ACCESS_DENIED`
/// (os error 5). `std::fs::remove_dir` unlinks that reparse point and leaves
/// the target directory in place. `remove_dir_all` is only used for a real
/// directory that is not a link.
pub(crate) fn remove_path_nofollow(host: &Host<'_>, path: &Path, code: &'static str) -> Result<()> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    if host.fs.is_symlink(path).unwrap_or(false) || is_dir_link(path) {
        return unlink_link(host, path, code);
    }
    match host.fs.metadata(path) {
        Ok(meta) if meta.is_dir => {
            if is_dir_link(path) {
                return unlink_link(host, path, code);
            }
            host.fs
                .remove_dir_all(path)
                .map_err(|e| Error::from_io(code, e))
        }
        Ok(_) => host
            .fs
            .remove_file(path)
            .map_err(|e| Error::from_io(code, e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::from_io(code, e)),
    }
}

fn unlink_link(host: &Host<'_>, path: &Path, code: &'static str) -> Result<()> {
    if is_dir_link(path) {
        return std::fs::remove_dir(path).map_err(|e| Error::from_io(code, e));
    }
    match host.fs.remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if cfg!(windows) && dir_link_remove_denied(&e) => {
            std::fs::remove_dir(path).map_err(|e| Error::from_io(code, e))
        }
        Err(e) => Err(Error::from_io(code, e)),
    }
}

/// True for a directory symlink or NTFS junction. False for a real directory
/// and for a file symlink. Unix directory symlinks are unlinked with
/// `remove_file`, so this stays false there.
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
        let reparse = meta.file_type().is_symlink()
            || xqua_os::file_stat(path)
                .ok()
                .flatten()
                .is_some_and(|stat| stat.is_symlink);
        if !reparse {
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
        || err.raw_os_error() == Some(5)
}

fn write_shim(host: &Host<'_>, path: &Path, rel_target: &str) -> Result<()> {
    if std::fs::symlink_metadata(path).is_ok() {
        remove_path_nofollow(host, path, "js.materialize")?;
    }
    #[cfg(unix)]
    let bytes = format!(
        "#!/bin/sh\n# xqua js bin shim\ndir=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\nexec \"$dir/{rel_target}\" \"$@\"\n"
    );
    #[cfg(not(unix))]
    let bytes = windows_cmd(rel_target);
    host.fs
        .write_new(path, bytes.as_bytes(), FileMode::Private)
        .map_err(|e| Error::from_io("js.materialize", e))?;
    host.fs
        .set_file_mode(path, FILE_EXEC)
        .map_err(|e| Error::from_io("js.materialize", e))?;
    #[cfg(windows)]
    {
        let cmd = path.with_extension("cmd");
        let ps1 = path.with_extension("ps1");
        remove_path_nofollow(host, &cmd, "js.materialize")?;
        remove_path_nofollow(host, &ps1, "js.materialize")?;
        host.fs
            .write_new(&cmd, windows_cmd(rel_target).as_bytes(), FileMode::Private)
            .map_err(|e| Error::from_io("js.materialize", e))?;
        host.fs
            .write_new(&ps1, windows_ps1(rel_target).as_bytes(), FileMode::Private)
            .map_err(|e| Error::from_io("js.materialize", e))?;
        host.fs
            .set_file_mode(&cmd, FILE_EXEC)
            .map_err(|e| Error::from_io("js.materialize", e))?;
        host.fs
            .set_file_mode(&ps1, FILE_EXEC)
            .map_err(|e| Error::from_io("js.materialize", e))?;
    }
    Ok(())
}

#[cfg(windows)]
fn windows_cmd(rel_target: &str) -> String {
    let win = rel_target.replace('/', "\\");
    format!("@ECHO off\r\n\"%~dp0\\{win}\" %*\r\n")
}

#[cfg(windows)]
fn windows_ps1(rel_target: &str) -> String {
    let win = rel_target.replace('/', "\\");
    format!("& \"$PSScriptRoot\\{win}\" @args\r\n")
}

struct SandboxInputs<'a> {
    options: &'a JsRunOptions,
    worktree: &'a Path,
    tool_path: &'a Path,
    shadow_ws: &'a Path,
    nm_dir: &'a Path,
    home: &'a Home,
    pkg_keys: &'a [String],
    out_dir: &'a Path,
    scratch_dir: &'a Path,
    emit_into_worktree: bool,
}

fn build_sandbox_policy(inputs: &SandboxInputs<'_>) -> Result<SandboxPolicy> {
    let SandboxInputs {
        options,
        worktree,
        tool_path,
        shadow_ws,
        nm_dir,
        home,
        pkg_keys,
        out_dir,
        scratch_dir,
        emit_into_worktree,
    } = inputs;
    let mut ro_paths = Vec::new();
    if !emit_into_worktree {
        ro_paths.push(worktree.to_path_buf());
    }
    if let Some(root) = toolchain_root(tool_path) {
        if root.ends_with("toolchains/js") || root.ends_with(js_store_root(home.root())) {
            return Err(Error::invariant(
                "js.materialize",
                "sandbox ro_paths refused a broad toolchain or store root",
            ));
        }
        ro_paths.push(root);
    }
    ro_paths.push(shadow_ws.to_path_buf());
    ro_paths.push(nm_dir.to_path_buf());
    let store_root = js_store_root(home.root());
    for key in *pkg_keys {
        let pkg = store_root.join(key);
        if pkg == store_root {
            return Err(Error::invariant(
                "js.materialize",
                "refusing to mount build/js/store",
            ));
        }
        ro_paths.push(pkg);
    }
    if ro_paths
        .iter()
        .any(|p| p == &store_root || p.ends_with("toolchains/js"))
    {
        return Err(Error::invariant(
            "js.materialize",
            "sandbox ro_paths includes a broad js root",
        ));
    }
    let mut rw_paths = vec![out_dir.to_path_buf(), scratch_dir.to_path_buf()];
    if *emit_into_worktree {
        rw_paths.push(worktree.to_path_buf());
    }
    Ok(SandboxPolicy {
        mode: options.sandbox,
        ro_paths,
        rw_paths,
        optional_ro_paths: system_optional_ro(false),
        deny_ro_paths: Vec::new(),
        ro_override_paths: Vec::new(),
        rw_files: vec![dev_null()],
        network: false,
        own_loopback: true,
        own_pty: options.mode == JsMode::Test,
        held_dirs: Vec::new(),
    })
}

fn build_allowed_external_ro(inputs: &SandboxInputs<'_>) -> Vec<PathBuf> {
    let mut allowed = Vec::new();
    if let Some(root) = toolchain_root(inputs.tool_path) {
        allowed.push(root);
    }
    allowed.push(inputs.shadow_ws.to_path_buf());
    allowed.push(inputs.nm_dir.to_path_buf());
    let store_root = js_store_root(inputs.home.root());
    for key in inputs.pkg_keys {
        let pkg = store_root.join(key);
        if pkg != store_root {
            allowed.push(pkg);
        }
    }
    allowed
}

fn build_argv(
    options: &JsRunOptions,
    tool_path: &Path,
    tsconfig_rel: &str,
    out_dir: &Path,
    emit_into_worktree: bool,
) -> Vec<String> {
    let tool = tool_path.to_string_lossy().into_owned();
    match options.mode {
        JsMode::Check => {
            let mut argv = vec![
                tool,
                "--pretty".to_string(),
                "false".to_string(),
                "--noEmit".to_string(),
            ];
            if !tsconfig_rel.is_empty() {
                argv.push("-p".to_string());
                argv.push(tsconfig_rel.to_string());
            }
            argv.push("--tsBuildInfoFile".to_string());
            argv.push(
                out_dir
                    .join("tsconfig.tsbuildinfo")
                    .to_string_lossy()
                    .into_owned(),
            );
            argv
        }
        JsMode::Build => {
            let mut argv = vec![tool, "--pretty".to_string(), "false".to_string()];
            if !tsconfig_rel.is_empty() {
                argv.push("-p".to_string());
                argv.push(tsconfig_rel.to_string());
            }
            if !emit_into_worktree {
                argv.push("--outDir".to_string());
                argv.push(out_dir.to_string_lossy().into_owned());
            }
            argv.push("--tsBuildInfoFile".to_string());
            argv.push(
                out_dir
                    .join("tsconfig.tsbuildinfo")
                    .to_string_lossy()
                    .into_owned(),
            );
            argv
        }
        JsMode::Test => {
            let mut argv = match options.test_runner.unwrap_or(JsTestRunner::Node) {
                JsTestRunner::Node => vec![tool, "--test".to_string()],
                JsTestRunner::Bun => vec![tool, "test".to_string()],
                JsTestRunner::Deno => vec![tool, "test".to_string()],
                JsTestRunner::Vitest => vec![
                    tool,
                    "node_modules/vitest/vitest.mjs".to_string(),
                    "run".to_string(),
                ],
            };
            argv.extend(options.extra_args.iter().cloned());
            argv
        }
        JsMode::Lint => match options.lint_tool.unwrap_or(JsLintTool::Oxlint) {
            JsLintTool::Oxlint => vec![
                tool,
                "--format".to_string(),
                "json".to_string(),
                ".".to_string(),
            ],
            JsLintTool::Biome => vec![
                tool,
                "lint".to_string(),
                "--reporter".to_string(),
                "json".to_string(),
                ".".to_string(),
            ],
            JsLintTool::Eslint => vec![tool, "-f".to_string(), "json".to_string(), ".".to_string()],
        },
    }
}

fn hermetic_env(scratch_dir: &Path) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let scratch = scratch_dir.to_string_lossy().into_owned();
    #[cfg(unix)]
    {
        env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        env.insert("TMPDIR".to_string(), scratch);
    }
    #[cfg(windows)]
    {
        if let Some(root) = std::env::var_os("SystemRoot") {
            let root = root.to_string_lossy().into_owned();
            env.insert("SystemRoot".to_string(), root.clone());
            env.insert("PATH".to_string(), format!("{root}\\System32"));
        }
        env.insert("TEMP".to_string(), scratch.clone());
        env.insert("TMP".to_string(), scratch);
    }
    env
}

fn spawn_js_tool(
    prepared: &JsPrepared,
    argv: &[String],
    cwd: &Path,
    policy: &SandboxPolicy,
    trace: Option<&TraceRequest>,
) -> Result<(xqua_os::ProcessTree, TraceHandle)> {
    let invoked = argv.first().cloned().unwrap_or_default();
    let env = crate::exec::suite_env(&prepared.env);
    if let Some(supervisor) = &prepared.supervisor {
        let spec = SupervisedCommand {
            argv,
            tool_path: &prepared.tool_path,
            cwd,
            env: &env,
            supervisor,
            inherit: &[],
            sandbox: Some(policy),
            grants: None,
            stdio: SupervisedStdio::PipedNullStdin,
            trace: trace.cloned(),
            trace_skip_dir: None,
            trace_skip_dir_extra: None,
            trace_prefer_notify: false,
        };
        let (tree, _status, handle) = xqua_os::ProcessTree::spawn_supervised_traced(&spec)
            .map_err(|e| map_spawn(policy, e))?;
        Ok((tree, handle))
    } else {
        let spec = xqua_os::DirectCommand {
            argv,
            tool_path: &prepared.tool_path,
            invoked: &invoked,
            cwd,
            env: &env,
            inherit: &[],
            sandbox: Some(policy),
            grants: None,
            stdio: SupervisedStdio::PipedNullStdin,
        };
        let tree = xqua_os::ProcessTree::spawn_direct(&spec).map_err(|e| map_spawn(policy, e))?;
        Ok((tree, TraceHandle::off()))
    }
}

fn map_spawn(policy: &SandboxPolicy, err: std::io::Error) -> Error {
    let msg = err.to_string();
    if policy.mode == SandboxMode::Require && msg.contains("sandbox.unsupported") {
        Error::operational("sandbox.unsupported", msg)
    } else {
        Error::operational("run.spawn", msg)
    }
}

/// Parse one tool run. The tool cwd is `shadow_ws`, so every parser strips
/// it before `worktree`; no diagnostic or `panic_location` keeps a shadow path.
fn parse_tool_diagnostics(
    mode: JsMode,
    lint_tool: Option<JsLintTool>,
    test_runner: Option<JsTestRunner>,
    worktree: &Path,
    shadow_ws: &Path,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<Vec<DiagnosticSummary>> {
    let out = String::from_utf8_lossy(stdout);
    let err = String::from_utf8_lossy(stderr);
    match mode {
        JsMode::Check | JsMode::Build => {
            let mut text = out.into_owned();
            if !err.trim().is_empty() {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(&err);
            }
            Ok(parse_tsc_diagnostics_with_shadow(
                &text,
                worktree,
                Some(shadow_ws),
            ))
        }
        JsMode::Lint => {
            let raw = if out.trim().is_empty() { err } else { out };
            parse_js_lint_json_with_fixes(
                lint_tool.unwrap_or(JsLintTool::Oxlint),
                &raw,
                worktree,
                Some(shadow_ws),
            )
            .map(|parsed| parsed.diagnostics)
        }
        JsMode::Test => {
            let shadow = shadow_ws.to_string_lossy().replace('\\', "/");
            let diffs =
                parse_js_test_failures(test_runner.unwrap_or(JsTestRunner::Node), &out, &err);
            Ok(diffs
                .into_iter()
                .map(|mut diff| {
                    let span = diff
                        .panic_location
                        .as_deref()
                        .and_then(|loc| span_from_failure_location(worktree, Some(shadow_ws), loc));
                    diff.panic_location = match &span {
                        Some(span) => Some(format!(
                            "{}:{}:{}",
                            span.file, span.line_start, span.col_start
                        )),
                        None => diff
                            .panic_location
                            .take()
                            .filter(|loc| !loc.replace('\\', "/").contains(&shadow)),
                    };
                    test_failure_diagnostic(diff, span)
                })
                .collect())
        }
    }
}

/// `[js].linter = "auto"`: the first of `oxlint`, `biome`, `eslint` pinned in
/// `xqua.lock` for this host, else `oxlint` (whose missing pin then fails closed).
fn auto_lint_tool(host: &Host<'_>, worktree: &Path) -> JsLintTool {
    let lock = XquaLock::load(host, &worktree.join("xqua.lock"))
        .ok()
        .flatten();
    let pinned = |kind: JsToolKind| {
        lock.as_ref().is_some_and(|lock| {
            lock.js_toolchains
                .iter()
                .any(|pin| pin.tool == kind.as_str() && pin.host == HOST_TRIPLE)
        })
    };
    [
        (JsToolKind::Oxlint, JsLintTool::Oxlint),
        (JsToolKind::Biome, JsLintTool::Biome),
        (JsToolKind::Eslint, JsLintTool::Eslint),
    ]
    .into_iter()
    .find(|(kind, _)| pinned(*kind))
    .map_or(JsLintTool::Oxlint, |(_, tool)| tool)
}

/// One `xqua fix --eco js` pass: `tsgo --noEmit` when the workspace has a
/// tsconfig (so a lint fix that breaks typing raises `errors` and rolls back),
/// then the configured linter.
///
/// Candidates come from inline JSON edits. When `oxlint`/`biome` reports
/// fixable diagnostics without inline edits, the tool's safe `--fix`/`--write`
/// runs in a read-only-worktree fix-stage instead; `--sandbox off` (or a host
/// that cannot enforce the sandbox) refuses that fallback. `eslint` yields no
/// candidates. Every `JsPrepared` drops before this returns.
pub fn fix_pass_js(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &JsRunOptions,
    scope: &FixScope<'_>,
) -> Result<FixPassOutcome> {
    let detected = discover_workspace(
        host,
        &options.workspace_root,
        options.ceiling.as_deref(),
        options.manifest_path.as_deref(),
    )?;
    let mut outcomes = Vec::new();
    let mut diagnostics = DiagnosticsReport::default();
    if !detected.tsconfigs.is_empty() {
        let mut check = options.clone();
        check.mode = JsMode::Check;
        let prepared = prepare_js(host, home, cas, &check)?;
        let unit = prepared.execute(host)?;
        drop(prepared);
        outcomes.push(unit.outcome);
        diagnostics = unit.diagnostics;
    }
    if xqua_os::termination_requested() {
        return Ok(FixPassOutcome::from_tools(
            &outcomes,
            diagnostics,
            Vec::new(),
        ));
    }
    let mut lint = options.clone();
    lint.mode = JsMode::Lint;
    let js_dir = detected
        .js_manifest
        .as_ref()
        .and_then(|path| path.parent())
        .unwrap_or(detected.root.as_path());
    let tool = *lint
        .lint_tool
        .get_or_insert_with(|| auto_lint_tool(host, js_dir));
    let prepared = prepare_js(host, home, cas, &lint)?;
    let unit = prepared.execute(host)?;
    outcomes.push(unit.outcome);
    let raw = if unit.stdout.trim().is_empty() {
        &unit.stderr
    } else {
        &unit.stdout
    };
    let parsed =
        parse_js_lint_json_with_fixes(tool, raw, &prepared.worktree, Some(&prepared.shadow_ws))?;
    let inline_files: BTreeSet<String> = parsed
        .fix_candidates
        .iter()
        .flat_map(|candidate| candidate.edits.iter().map(|edit| edit.file.clone()))
        .collect();
    let mut candidates =
        resolve_raw_fix_candidates(host, &prepared.worktree, parsed.fix_candidates);
    if parsed.fixable_without_edits > 0
        && tool != JsLintTool::Eslint
        && options.sandbox != SandboxMode::Off
        && !xqua_os::termination_requested()
    {
        let (staged, outcome) = run_fix_stage(
            host,
            &prepared,
            tool,
            scope,
            &parsed.diagnostics,
            &inline_files,
        )?;
        candidates.extend(staged);
        outcomes.extend(outcome);
    }
    drop(prepared);
    Ok(FixPassOutcome::from_tools(
        &outcomes,
        merge_reports(diagnostics, unit.diagnostics),
        candidates,
    ))
}

fn is_fix_stage_source(rel: &str) -> bool {
    rel.rsplit_once('.')
        .is_some_and(|(_, ext)| JS_SOURCE_EXTS.contains(&ext))
}

fn is_fix_stage_config(name: &str) -> bool {
    name == "package.json"
        || name.starts_with("biome.json")
        || name.starts_with(".oxlintrc")
        || (name.starts_with("tsconfig") && name.ends_with(".json"))
}

fn fix_stage_argv(tool: JsLintTool, tool_path: &Path) -> Vec<String> {
    let bin = tool_path.to_string_lossy().into_owned();
    let args: &[&str] = match tool {
        JsLintTool::Biome => &[
            "check",
            "--write",
            "--linter-enabled=true",
            "--formatter-enabled=false",
            ".",
        ],
        JsLintTool::Oxlint | JsLintTool::Eslint => &["--fix", "."],
    };
    std::iter::once(bin)
        .chain(args.iter().map(|arg| (*arg).to_string()))
        .collect()
}

/// Tool-write fallback inside `<scratch>/fix-stage`, removed on every exit.
///
/// Stages real copies of the diagnosed, non-protected sources that have no
/// inline edits (`<= 4 MiB` each, `<= 32 MiB` total) plus the linter, package,
/// and tsconfig files of every enclosing directory, and links `node_modules`
/// only. The tool runs with `SandboxMode::Require` over the lint action's
/// policy (worktree read-only, scratch read-write); staged bytes are diffed
/// against the originals into candidates. Protected sources are never copied
/// and count as `skipped_protected`.
fn run_fix_stage(
    host: &Host<'_>,
    prepared: &JsPrepared,
    tool: JsLintTool,
    scope: &FixScope<'_>,
    diagnostics: &[DiagnosticSummary],
    inline_files: &BTreeSet<String>,
) -> Result<(Vec<FixCandidate>, Option<ProcessOutcome>)> {
    let stage = prepared.scratch_dir.join("fix-stage");
    remove_path_nofollow(host, &stage, "js.fix_stage")?;
    host.fs
        .create_dir_all(&stage)
        .map_err(|e| Error::from_io("js.fix_stage", e))?;
    let result = stage_and_run(
        host,
        prepared,
        tool,
        scope,
        diagnostics,
        inline_files,
        &stage,
    );
    let cleanup = remove_path_nofollow(host, &stage, "js.fix_stage");
    let out = result?;
    cleanup?;
    Ok(out)
}

fn stage_and_run(
    host: &Host<'_>,
    prepared: &JsPrepared,
    tool: JsLintTool,
    scope: &FixScope<'_>,
    diagnostics: &[DiagnosticSummary],
    inline_files: &BTreeSet<String>,
    stage: &Path,
) -> Result<(Vec<FixCandidate>, Option<ProcessOutcome>)> {
    let worktree = &prepared.worktree;
    let targets: BTreeSet<&str> = diagnostics
        .iter()
        .filter_map(|diag| diag.primary_span.as_ref())
        .map(|span| span.file.as_str())
        .filter(|rel| {
            is_fix_stage_source(rel) && is_valid_rel_posix(rel) && !inline_files.contains(*rel)
        })
        .collect();
    let mut candidates = Vec::new();
    let mut staged: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut dirs: BTreeSet<String> = BTreeSet::from([String::new()]);
    let mut total = 0u64;
    for rel in targets {
        if scope.is_protected(rel) {
            candidates.push(protected_placeholder(rel));
            continue;
        }
        let src = worktree.join(rel);
        if host.fs.is_symlink(&src).unwrap_or(true) {
            continue;
        }
        let Ok(meta) = host.fs.metadata(&src) else {
            continue;
        };
        if meta.is_dir
            || meta.len > MAX_FIX_STAGE_FILE_BYTES
            || total + meta.len > MAX_FIX_STAGE_TOTAL_BYTES
        {
            continue;
        }
        let bytes = host
            .fs
            .read(&src)
            .map_err(|e| Error::from_io("js.fix_stage", e))?;
        total += bytes.len() as u64;
        write_stage_file(host, stage, rel, &bytes)?;
        let mut dir = rel;
        while let Some((parent, _)) = dir.rsplit_once('/') {
            dirs.insert(parent.to_string());
            dir = parent;
        }
        staged.push((rel, bytes));
    }
    if staged.is_empty() {
        return Ok((candidates, None));
    }
    for dir in &dirs {
        let src_dir = if dir.is_empty() {
            worktree.clone()
        } else {
            worktree.join(dir)
        };
        let Ok(entries) = host.fs.read_dir(&src_dir) else {
            continue;
        };
        for entry in entries {
            let src = src_dir.join(&entry.name);
            if entry.is_dir
                || !is_fix_stage_config(&entry.name)
                || host.fs.is_symlink(&src).unwrap_or(true)
            {
                continue;
            }
            let bytes = host
                .fs
                .read(&src)
                .map_err(|e| Error::from_io("js.fix_stage", e))?;
            let rel = if dir.is_empty() {
                entry.name.clone()
            } else {
                format!("{dir}/{}", entry.name)
            };
            write_stage_file(host, stage, &rel, &bytes)?;
        }
    }
    let nm_target = prepared.nm_dir.join("node_modules");
    replace_dir_link(host, &nm_target, &stage.join("node_modules"))?;

    let mut policy = prepared.policy.clone();
    policy.mode = SandboxMode::Require;
    let argv = fix_stage_argv(tool, &prepared.tool_path);
    let mut tree = match spawn_js_tool(prepared, &argv, stage, &policy, None) {
        Ok((tree, _)) => tree,
        Err(err) if err.code == "sandbox.unsupported" => return Ok((candidates, None)),
        Err(err) => return Err(err),
    };
    let stdout_thread = tree.take_stdout().map(read_pipe);
    let stderr_thread = tree.take_stderr().map(read_pipe);
    let status = tree
        .wait()
        .map_err(|e| Error::operational("run.wait", e.to_string()))?;
    drop(tree);
    join_pipe(stdout_thread);
    join_pipe(stderr_thread);
    let outcome = exit_outcome(&status);
    if !matches!(outcome, ProcessOutcome::Exited { .. }) {
        return Ok((Vec::new(), Some(outcome)));
    }
    let label = match tool {
        JsLintTool::Biome => "biome",
        JsLintTool::Oxlint | JsLintTool::Eslint => "oxlint",
    };
    for (rel, old_bytes) in staged {
        let Ok(new_bytes) = host.fs.read(&stage.join(rel)) else {
            continue;
        };
        if new_bytes == old_bytes {
            continue;
        }
        let (Ok(old), Ok(new)) = (
            std::str::from_utf8(&old_bytes),
            String::from_utf8(new_bytes),
        ) else {
            candidates.push(invalid_placeholder(rel));
            continue;
        };
        if let Some(edit) = minimal_edit(rel, old, &new) {
            candidates.push(FixCandidate {
                code: Some(format!("{label}-fix")),
                message: format!("{label} safe fix {rel}"),
                edits: vec![edit],
                unsafe_reason: None,
            });
        }
    }
    Ok((candidates, None))
}

fn write_stage_file(host: &Host<'_>, stage: &Path, rel: &str, bytes: &[u8]) -> Result<()> {
    let dst = stage.join(rel);
    if let Some(parent) = dst.parent() {
        host.fs
            .create_dir_all(parent)
            .map_err(|e| Error::from_io("js.fix_stage", e))?;
    }
    host.fs
        .write_new(&dst, bytes, FileMode::Private)
        .map_err(|e| Error::from_io("js.fix_stage", e))
}

fn read_pipe(mut reader: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out.len() < OUTPUT_CAP {
                        let room = OUTPUT_CAP - out.len();
                        out.extend_from_slice(&buf[..n.min(room)]);
                    }
                }
            }
        }
        out
    })
}

fn join_pipe(handle: Option<thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    handle
        .map(|handle| handle.join().unwrap_or_default())
        .unwrap_or_default()
}

fn exit_outcome(status: &ExitStatus) -> ProcessOutcome {
    if let Some(exit) = status.code() {
        return ProcessOutcome::Exited { exit };
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        ProcessOutcome::Signaled {
            signal: status.signal().unwrap_or(0),
        }
    }
    #[cfg(not(unix))]
    ProcessOutcome::Exited { exit: 1 }
}

fn package_matches_host(pkg: &xqua_eco_js::NpmLockPackage) -> bool {
    selector_matches(&pkg.os, npm_os_name()) && selector_matches(&pkg.cpu, npm_cpu_name())
}

fn selector_matches(list: &[String], current: &str) -> bool {
    if list.is_empty() {
        return true;
    }
    let negated = list.iter().any(|item| item.starts_with('!'));
    if negated {
        !list.iter().any(|item| item == &format!("!{current}"))
    } else {
        list.iter().any(|item| item == current)
    }
}

fn npm_os_name() -> &'static str {
    match std::env::consts::OS {
        "linux" => "linux",
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    }
}

fn npm_cpu_name() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "x86" => "ia32",
        other => other,
    }
}

fn push_bins(
    install_path: &str,
    bins: &BTreeMap<String, String>,
    out: &mut Vec<(String, String, String)>,
) {
    for (name, path) in bins {
        if shim_name_ok(name) {
            out.push((install_path.to_string(), name.clone(), path.clone()));
        }
    }
}

fn shim_name_ok(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && !name.contains('\\') && name != "." && name != ".."
}

fn bin_dir_rel(install_path: &str) -> Option<String> {
    let (prefix, _) = install_path.rsplit_once("node_modules/")?;
    if prefix.is_empty() {
        Some("node_modules/.bin".to_string())
    } else {
        Some(format!("{prefix}node_modules/.bin"))
    }
}

fn bin_rel(install_path: &str, bin_path: &str) -> Result<String> {
    let suffix = install_path
        .rsplit_once("node_modules/")
        .map(|(_, tail)| tail)
        .unwrap_or(install_path);
    let bin_path = bin_path.trim_start_matches("./");
    if suffix.is_empty()
        || suffix.split('/').any(|s| s == "..")
        || bin_path.split('/').any(|s| s == "..")
        || bin_path.starts_with('/')
    {
        return Err(Error::operational(
            "js.lock_invalid",
            format!("bin path {bin_path:?} escapes {install_path}"),
        ));
    }
    Ok(format!("../{suffix}/{bin_path}"))
}

fn safe_rel(path: &str) -> Result<PathBuf> {
    if path.is_empty() || path.starts_with('/') || path.contains('\\') {
        return Err(Error::invariant(
            "cas.corrupt",
            format!("tree entry {path:?} is not a relative path"),
        ));
    }
    let mut out = PathBuf::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Error::invariant(
                "cas.corrupt",
                format!("tree entry {path:?} is not a safe relative path"),
            ));
        }
        out.push(seg);
    }
    Ok(out)
}

/// Refuse a path that leaves `root`, also through a `..` in a lock file value.
fn ensure_under(root: &Path, path: &Path) -> Result<()> {
    let plain = |rest: &Path| {
        rest.components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
    };
    if path.strip_prefix(root).is_ok_and(plain) {
        Ok(())
    } else {
        Err(Error::invariant(
            "js.materialize",
            format!("{} escapes {}", path.display(), root.display()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use xqua_eco_js::{hash_tool_binary, js_toolchain_dir};
    use xqua_home::MapEnv;
    use xqua_os::{Host, try_lock_with};

    use super::*;

    const INTEGRITY: &str = "sha512-shRLH9ogWlVqs+a/Wcc4wHmw+XRYyLJpDRBtMP89YS/b96HiTLXDhnuv8z3vfiSBsBDWx6WdAtdcfZO/WLLLOQ==";
    const PKG_BYTES: &[u8] = b"console.log(1)\n";

    #[test]
    fn install_paths_stay_in_the_materialized_tree() {
        let host = Host::real();
        let dir = xqua_test_support::scratch("js-install-path");
        let env = MapEnv::new().with_var("XQUA_HOME", dir.join("home").to_string_lossy());
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let nm = home.path("build/js/nm/x");
        let store = js_store_root(home.root()).join("pkg");
        std::fs::create_dir_all(&store).expect("store");
        let links = |path: &str| {
            let links = BTreeMap::from([(path.to_string(), "pkg".to_string())]);
            materialize_nm_links(&host, &home, &dir, &nm, &links)
        };
        links("node_modules/a").expect("plain path");
        let outside = "node_modules/../../../../../../outside";
        assert_eq!(links(outside).unwrap_err().code, "js.materialize");
        assert!(std::fs::symlink_metadata(dir.join("outside")).is_err());
        let bin = ("../../node_modules/a".into(), "b".into(), "b.js".into());
        let error = materialize_bins(&host, &nm, &[bin]).unwrap_err();
        assert_eq!(error.code, "js.materialize");
    }

    #[test]
    fn parsers_strip_shadow_ws_and_file_urls() {
        let ws = Path::new("/repo/web");
        let shadow = Path::new("/home/u/.xqua/build/js/dirs/abc/ws");
        let tap = "TAP version 13\nnot ok 1 - adds\n  ---\n  \
                   location: 'file:///home/u/.xqua/build/js/dirs/abc/ws/test/add.test.mjs:4:3'\n  \
                   error: |-\n    boom\n  ...\n";
        let diags = parse_tool_diagnostics(
            JsMode::Test,
            None,
            Some(JsTestRunner::Node),
            ws,
            shadow,
            tap.as_bytes(),
            b"",
        )
        .unwrap();
        let span = diags[0].primary_span.as_ref().expect("span");
        assert_eq!(
            (span.file.as_str(), span.line_start, span.col_start),
            ("test/add.test.mjs", 4, 3)
        );
        let diff = diags[0].test_diff.as_ref().unwrap();
        assert_eq!(
            diff.panic_location.as_deref(),
            Some("test/add.test.mjs:4:3")
        );

        let tsc = "/home/u/.xqua/build/js/dirs/abc/ws/src/a.ts(3,5): error TS2322: bad\n";
        let diags =
            parse_tool_diagnostics(JsMode::Check, None, None, ws, shadow, tsc.as_bytes(), b"")
                .unwrap();
        assert_eq!(diags[0].primary_span.as_ref().unwrap().file, "src/a.ts");
    }

    #[test]
    fn fix_stage_selects_sources_configs_and_safe_argv() {
        assert!(is_fix_stage_source("src/a.tsx"));
        assert!(is_fix_stage_source("lib/b.mjs"));
        assert!(!is_fix_stage_source("README.md"));
        assert!(!is_fix_stage_source("Makefile"));
        for name in [
            "package.json",
            "biome.json",
            "biome.jsonc",
            ".oxlintrc.json",
            "tsconfig.json",
            "tsconfig.build.json",
        ] {
            assert!(is_fix_stage_config(name), "{name}");
        }
        assert!(!is_fix_stage_config("tsconfig.ts"));
        assert!(!is_fix_stage_config("package-lock.json"));
        let tool = Path::new("/t/bin");
        let biome = fix_stage_argv(JsLintTool::Biome, tool);
        assert_eq!(
            biome[1..],
            [
                "check",
                "--write",
                "--linter-enabled=true",
                "--formatter-enabled=false",
                "."
            ]
        );
        let oxlint = fix_stage_argv(JsLintTool::Oxlint, tool);
        assert_eq!(oxlint[1..], ["--fix", "."]);
        assert!(
            biome
                .iter()
                .chain(&oxlint)
                .all(|arg| !arg.contains("unsafe") && !arg.contains("dangerously"))
        );
    }

    #[test]
    fn js_nm_key_is_order_independent() {
        let a = js_nm_key(
            b"lock-bytes",
            &["packages/lib", "."],
            "linux",
            "x64",
            &[("node_modules/b", "key-b"), ("node_modules/a", "key-a")],
        );
        let b = js_nm_key(
            b"lock-bytes",
            &[".", "packages/lib"],
            "linux",
            "x64",
            &[("node_modules/a", "key-a"), ("node_modules/b", "key-b")],
        );
        assert!(is_hex64(&a));
        assert_eq!(a, b);
        assert_ne!(
            a,
            js_nm_key(
                b"lock-bytes-2",
                &[".", "packages/lib"],
                "linux",
                "x64",
                &[("node_modules/a", "key-a")],
            )
        );
        assert_ne!(
            a,
            js_nm_key(
                b"lock-bytes",
                &[".", "packages/lib"],
                "win32",
                "x64",
                &[("node_modules/a", "key-a"), ("node_modules/b", "key-b")],
            )
        );
        assert!(!JsMode::Check.sense_impurities());
        assert!(!JsMode::Build.sense_impurities());
        assert!(!JsMode::Lint.sense_impurities());
        assert!(JsMode::Test.sense_impurities());
    }

    #[test]
    fn struct_field_drop_order_releases_higher_rank_first() {
        use std::cell::RefCell;
        thread_local! {
            static DROPPED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        }
        struct Probe(u8);
        impl Drop for Probe {
            fn drop(&mut self) {
                DROPPED.with(|log| log.borrow_mut().push(self.0));
            }
        }
        struct Gate {
            _build_guard: Probe,
            _nm_guard: Probe,
        }
        DROPPED.with(|log| log.borrow_mut().clear());
        {
            let _gate = Gate {
                _build_guard: Probe(26),
                _nm_guard: Probe(21),
            };
        }
        DROPPED.with(|log| assert_eq!(log.borrow().as_slice(), &[26, 21]));
    }

    #[test]
    fn shadow_workspace_bins_and_lock_ranks() {
        let (host, home, ws, pkg_key) = fixture(false);
        let cas = Cas::new(&home, &host);
        let options = JsRunOptions::new(JsMode::Check, &ws);
        let prepared = prepare_js(&host, &home, &cas, &options).expect("prepare");
        assert_eq!(prepared.nm_key().len(), 64);
        assert!(!prepared.sense_impurities());
        assert!(!prepared.sandbox_policy().network);
        assert!(!ws.join("node_modules").exists());
        let shadow = prepared.shadow_ws();
        assert!(host.fs.is_symlink(&shadow.join("package.json")).unwrap());
        assert!(host.fs.is_symlink(&shadow.join("node_modules")).unwrap());
        let linked =
            xqua_os::simplify_windows_verbatim(host.fs.read_link(&shadow.join("src")).unwrap());
        assert_eq!(linked, ws.join("src"));
        let shim = prepared.nm_dir().join("node_modules/.bin/left-pad");
        let shim_text = String::from_utf8(host.fs.read(&shim).unwrap()).unwrap();
        let rel = if cfg!(windows) {
            "..\\left-pad\\bin\\left-pad.js"
        } else {
            "../left-pad/bin/left-pad.js"
        };
        assert!(shim_text.contains(rel), "shim missing {rel}: {shim_text}");
        #[cfg(unix)]
        {
            let mode = host.fs.file_mode(&shim).unwrap().unwrap() & 0o777;
            assert_eq!(mode, 0o555);
        }
        let store_pkg = js_store_root(home.root()).join(&pkg_key);
        assert!(store_pkg.join("bin/left-pad.js").is_file());
        assert!(
            prepared
                .sandbox_policy()
                .ro_paths
                .iter()
                .any(|p| p == &store_pkg)
        );
        assert!(
            !prepared
                .sandbox_policy()
                .ro_paths
                .iter()
                .any(|p| p == &js_store_root(home.root()) || p.ends_with("toolchains/js"))
        );
        assert!(
            prepared
                .read_patch()
                .allowed_external_ro
                .iter()
                .any(|p| p == &store_pkg)
        );
        assert!(
            !prepared
                .read_patch()
                .allowed_external_ro
                .iter()
                .any(|p| p == &js_store_root(home.root()))
        );
        assert_eq!(
            prepared
                .action_spec()
                .inputs
                .keys()
                .next()
                .unwrap()
                .as_str(),
            "js_nm"
        );
        let store_lock = js_store_lock_path(&home, &pkg_key);
        let err = try_lock_with(host.fs, &store_lock, LockMode::Exclusive)
            .err()
            .expect("rank 26 still held");
        assert_eq!(err.code, "lock.order");
        let nm_key = prepared.nm_key().to_string();
        drop(prepared);

        let nm_lock = js_nm_lock_path(&home, &nm_key);
        let low = lock_with(
            host.fs,
            &nm_lock,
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

        let mut test_opts = JsRunOptions::new(JsMode::Test, &ws);
        test_opts.sandbox = SandboxMode::Off;
        let test_prepared = prepare_js(&host, &home, &cas, &test_opts).expect("test prepare");
        assert!(test_prepared.sense_impurities());
        assert!(!test_prepared.sandbox_policy().network);
        drop(test_prepared);
    }

    #[test]
    fn prepare_reports_offline_miss_external_path_and_missing_tool() {
        let (host, home, ws, _pkg) = fixture(false);
        let cas = Cas::new(&home, &host);
        let record = home.path("registry/npm/records");
        for entry in std::fs::read_dir(&record).unwrap().flatten() {
            let _ = std::fs::remove_file(entry.path());
        }
        let miss = prepare_js(&host, &home, &cas, &JsRunOptions::new(JsMode::Check, &ws))
            .err()
            .expect("offline miss");
        assert_eq!(miss.code, "registry.offline_miss");

        let (host, home, ws, _) = fixture(true);
        let cas = Cas::new(&home, &host);
        let escaped = prepare_js(&host, &home, &cas, &JsRunOptions::new(JsMode::Check, &ws))
            .err()
            .expect("external path");
        assert_eq!(escaped.code, "conformance.external_path_dependency");

        let (host, home, ws, _) = fixture(false);
        std::fs::remove_file(ws.join("xqua.lock")).unwrap();
        let cas = Cas::new(&home, &host);
        let missing = prepare_js(&host, &home, &cas, &JsRunOptions::new(JsMode::Check, &ws))
            .err()
            .expect("missing tool");
        assert_eq!(missing.code, "toolchain.not_installed");
    }

    #[test]
    fn run_js_parses_tsc_diagnostics_without_worktree_node_modules() {
        let (host, home, ws, _) = fixture(false);
        let cas = Cas::new(&home, &host);
        let mut options = JsRunOptions::new(JsMode::Check, &ws);
        options.sandbox = SandboxMode::Off;
        options.read_patch = ReadPatchMode::Off;
        let run = run_js(&host, &home, &cas, &options).expect("run");
        assert!(!run.network);
        assert!(!run.sense_impurities);
        assert!(!ws.join("node_modules").exists());
        let unit = &run.units[0];
        assert_eq!(unit.exit_code, 1);
        assert!(unit.diagnostics.errors >= 1);
        assert_eq!(unit.diagnostics.items[0].code.as_deref(), Some("TS2322"));
    }

    fn fixture(escape: bool) -> (Host<'static>, Home, PathBuf, String) {
        let base = xqua_test_support::scratch("js-engine");
        let home_dir = base.join("home");
        let ws = base.join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::create_dir_all(ws.join("packages/lib")).unwrap();
        std::fs::write(ws.join("src/app.ts"), "export const n: number = 1;\n").unwrap();
        std::fs::write(
            ws.join("package.json"),
            r#"{"name":"demo","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            ws.join("packages/lib/package.json"),
            r#"{"name":"@demo/lib","version":"1.0.0"}"#,
        )
        .unwrap();
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let evil = if escape {
            r#","node_modules/evil":{"resolved":"../outside","link":true}"#
        } else {
            ""
        };
        std::fs::write(
            ws.join("package-lock.json"),
            format!(
                r#"{{
  "name": "demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {{
    "": {{"name": "demo", "version": "1.0.0"}},
    "packages/lib": {{"name": "@demo/lib", "version": "1.0.0"}},
    "node_modules/@demo/lib": {{"resolved": "packages/lib", "link": true}},
    "node_modules/left-pad": {{
      "name": "left-pad",
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "{INTEGRITY}",
      "bin": {{"left-pad": "bin/left-pad.js"}}
    }}{evil}
  }}
}}"#
            ),
        )
        .unwrap();

        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_str().unwrap());
        let home = Home::resolve(&env, &host).unwrap();
        home.ensure(&host).unwrap();
        let hash = install_tools(&host, &home);
        std::fs::write(
            ws.join("xqua.lock"),
            format!(
                "version = 1\n[[toolchain.js]]\ntool = \"node\"\nhost = \"{HOST_TRIPLE}\"\nversion = \"1.0.0\"\nsource = \"path\"\nbinary_hash = \"{hash}\"\n[[toolchain.js]]\ntool = \"tsgo\"\nhost = \"{HOST_TRIPLE}\"\nversion = \"1.0.0\"\nsource = \"path\"\nbinary_hash = \"{hash}\"\n"
            ),
        )
        .unwrap();

        let cas = Cas::new(&home, &host);
        let blob = cas.put_blob(PKG_BYTES).unwrap();
        let manifest = canonical_json(&json!({
            "entries": [
                {"path": "package.json", "kind": "file", "blob": blob.as_str(), "exec": false},
                {"path": "bin/left-pad.js", "kind": "file", "blob": blob.as_str(), "exec": true}
            ]
        }))
        .unwrap();
        let tree = cas.put_tree(&manifest).unwrap();
        let pkg = xqua_eco_js::NpmLockPackage {
            install_path: "node_modules/left-pad".to_string(),
            name: "left-pad".to_string(),
            version: "1.0.0".to_string(),
            resolved: Some("https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz".to_string()),
            integrity: xqua_eco_js::parse_sri_integrity(INTEGRITY).ok(),
            dev: false,
            optional: false,
            link: false,
            in_bundle: false,
            has_install_script: false,
            bin: BTreeMap::from([("left-pad".to_string(), "bin/left-pad.js".to_string())]),
            os: Vec::new(),
            cpu: Vec::new(),
        };
        let pkg_key = npm_package_record_key("https://registry.npmjs.org/", &pkg).unwrap();
        let record = xqua_fetch::NpmPackageRecord {
            v: 1,
            pkg_key: pkg_key.clone(),
            name: "left-pad".to_string(),
            version: "1.0.0".to_string(),
            integrity: INTEGRITY.to_string(),
            tree_hash: tree.as_str().to_string(),
            bin: pkg.bin.clone(),
            has_install_script: false,
        };
        let bytes = serde_json::to_vec(&record).unwrap();
        atomic_write(
            host.fs,
            &home.cas_tmp(),
            &xqua_fetch::npm_record_path(&home, &pkg_key),
            &bytes,
            FileMode::Private,
        )
        .unwrap();
        (host, home, ws, pkg_key)
    }

    fn install_tools(host: &Host<'_>, home: &Home) -> String {
        // Unix: a `#!/bin/sh` script. Windows: a `.cmd` batch file. `(` and `)`
        // are caret-escaped so cmd.exe does not treat them as a block; the
        // carets are not part of the echoed diagnostic line.
        let body: &[u8] = if cfg!(windows) {
            b"@echo off\r\necho src/app.ts^(2,1^): error TS2322: bad\r\nexit /b 1\r\n"
        } else {
            b"#!/bin/sh\necho 'src/app.ts(2,1): error TS2322: bad'\nexit 1\n"
        };
        let tmp = home.path("build/js/tmp").join("tool-body");
        host.fs.create_dir_all(tmp.parent().unwrap()).unwrap();
        if host.fs.metadata(&tmp).is_ok() {
            host.fs.remove_file(&tmp).unwrap();
        }
        host.fs.write_new(&tmp, body, FileMode::Private).unwrap();
        let hash = hash_tool_binary(host, &tmp).unwrap();
        for tool in ["node", "tsgo"] {
            let spec = JsToolchainSpec {
                tool: tool.to_string(),
                host: HOST_TRIPLE.to_string(),
                version: "1.0.0".to_string(),
                source: "path".to_string(),
                binary_hash: hash.clone(),
                npm_package: None,
                integrity: None,
                registry: None,
            };
            let bin_dir = js_toolchain_dir(home.root(), &spec).join("bin");
            host.fs.create_dir_all(&bin_dir).unwrap();
            let file_name = if cfg!(windows) {
                format!("{tool}.cmd")
            } else {
                tool.to_string()
            };
            let dest = bin_dir.join(file_name);
            if host.fs.metadata(&dest).is_ok() {
                host.fs.remove_file(&dest).unwrap();
            }
            host.fs.write_new(&dest, body, FileMode::Private).unwrap();
            host.fs.set_file_mode(&dest, 0o755).unwrap();
        }
        hash
    }
}
