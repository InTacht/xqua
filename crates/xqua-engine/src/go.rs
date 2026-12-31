//! Read-only `GOMODCACHE` and hermetic Go check, lint, fmt, test, build, and run.
//!
//! Modules are hardlinked (copy fallback) from `<home>/build/go/store/<pkg_key>`
//! into `<home>/build/go/modcache/<modcache_key>`, including
//! `cache/download/<escaped>/@v/<ver>.{ziphash,mod,info}` so `cmd/go` stays
//! offline on a read-only cache. The worktree never receives a `vendor/` tree
//! and `$HOME/go` is never read or written.
//!
//! Lock acquisition is ascending: rank 21 (`build/go/modcache/locks`), then
//! rank 23 (`build/go/store/locks`, shared while hardlinking, dropped before
//! rank 26), then rank 26 (`build/go/locks`). [`GoPrepared`] declares the
//! rank-26 guard before the rank-21 guard so Rust drops 26 and then 21.
//!
//! Child processes go through [`xqua_build::Scheduler`] (`run_ephemeral` /
//! `run_ephemeral_traced`). This module does not construct `std::process::Command`.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use xqua_build::{
    ActionSpec, Budget, DiagnosticLevel, DiagnosticSpan, DiagnosticSummary, DiagnosticsReport,
    EphemeralRequest, EphemeralStdio, Mount, ProcessOutcome, RelPath, Scheduler, Sink, Stream,
    ToolId, TracedEphemeralRequest, compress_diagnostics, materialize_read_patch,
    parse_go_compiler_and_vet_output, parse_go_test_json, parse_golangci_lint_json,
    parse_staticcheck_json, span_from_failure_location,
};
use xqua_cas::{
    BlobKey, Cas,
    hash::{canonical_json, checkout_id, hash, hex_encode, is_hex64},
};
use xqua_eco_go::{
    GoSumFile, GoToolKind, GoToolchainProbe, GoToolchainSpec, RealGoProbe, go_build_key,
    go_modcache_key, go_package_key, go_toolchain_id, hash_tool_binary, load_go_mod, load_go_sum,
    load_go_work, parse_go_bytes, resolve_locked_go_tool, resolve_sum_targets,
};
use xqua_eco_rust::{HOST_TRIPLE, XquaLock, xqua_lock::GoToolchainPin};
use xqua_fetch::{GoFetchOptions, GoModuleRequest};
use xqua_home::Home;
use xqua_os::{
    Error, FileMode, Host, LockHandle, LockMode, ReadPatchMode, Result, SandboxMode, SandboxPolicy,
    Sharing, TraceRequest, atomic_write, dev_null, go_modcache_root, go_store_root, lock_with,
    reject_wide_go_mount, share_file, sync_dir_path, system_optional_ro, toolchain_root,
};

use crate::{
    diag::FixCandidate,
    fix::{
        FixPassOutcome, FixScope, invalid_placeholder, is_valid_rel_posix, minimal_edit,
        protected_placeholder,
    },
};

const DOMAIN_GO_SOURCE: &str = "xqua/go-source/v1";
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Largest `.go` file `xqua fix` reformats; larger generated files are skipped.
pub const MAX_GOFMT_CANDIDATE_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Argv bytes per `gofmt -d` invocation: half the Windows `CreateProcessW` 32 KiB limit.
const GOFMT_ARGV_BUDGET: usize = 16 * 1024;
/// Argv bytes held back for the pinned `gofmt` path and `-d`.
const GOFMT_ARGV_RESERVE: usize = 1024;

/// How diagnostics for one Go action are parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiagKind {
    None,
    Vet,
    Test,
    Golangci,
    Staticcheck,
}

/// Go engine phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoMode {
    Check,
    Lint,
    Fmt,
    Test,
    Build,
    Run,
}

impl GoMode {
    /// Stable CLI spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            GoMode::Check => "check",
            GoMode::Lint => "lint",
            GoMode::Fmt => "fmt",
            GoMode::Test => "test",
            GoMode::Build => "build",
            GoMode::Run => "run",
        }
    }

    /// Test is the only mode that senses ReadPatch impurities.
    pub fn sense_impurities(self) -> bool {
        matches!(self, GoMode::Test)
    }
}

/// Inputs for [`prepare_go`] and [`run_go`].
#[derive(Clone, Debug)]
pub struct GoRunOptions {
    pub mode: GoMode,
    pub workspace_root: PathBuf,
    pub manifest_path: Option<PathBuf>,
    pub sandbox: SandboxMode,
    pub read_patch: ReadPatchMode,
    pub extra_args: Vec<String>,
    pub supervisor: Option<PathBuf>,
    pub offline: bool,
    /// `xqua fmt --check`: `gofmt -l` lists files and does not rewrite them.
    pub check: bool,
    pub capability_profile: Option<crate::RuntimeCapabilityProfile>,
}

impl GoRunOptions {
    /// Run `mode` in `workspace_root` with sandbox `auto` and ReadPatch off.
    pub fn new(mode: GoMode, workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            mode,
            workspace_root: workspace_root.into(),
            manifest_path: None,
            sandbox: SandboxMode::Auto,
            read_patch: ReadPatchMode::Off,
            extra_args: Vec::new(),
            supervisor: None,
            offline: true,
            check: false,
            capability_profile: None,
        }
    }
}

/// Narrowed ReadPatch inputs. Never lists `toolchains/go`, `build/go/store`, or `build/go/modcache`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoReadPatch {
    pub allowed_external_ro: Vec<PathBuf>,
    pub sense_impurities: bool,
}

/// Owner record at `build/go/owners/<buildkey>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoOwnerRecord {
    pub v: u32,
    pub buildkey: String,
    pub modcache_key: String,
    pub checkout_id: String,
    pub last_used_ms: u64,
    pub pkg_keys: Vec<String>,
    pub root: String,
}

/// Cached [`crate::REPLAY_STAMP_FILE`] body under `build/go/dirs/<buildkey>/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoReplayStamp {
    pub exit: i32,
    pub tool_binary_hash: String,
    pub go_binary_hash: String,
    pub modcache_key: String,
    pub mode: String,
    pub cgo_enabled: String,
    pub goos: String,
    pub goarch: String,
    pub sandbox_mode: String,
    pub read_patch_mode: String,
    pub argv: Vec<String>,
    pub manifest_rel: String,
    pub worktree: String,
    pub source_digest: String,
    pub read_patch_status: String,
    pub read_patch_blob: String,
}

/// One Go unit inside a [`GoRun`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoUnitReport {
    pub mode: GoMode,
    pub exit_code: i32,
    pub outcome: ProcessOutcome,
    pub diagnostics: DiagnosticsReport,
    pub stdout: String,
    pub stderr: String,
    pub read_patch_status: String,
    pub read_patch_canon: String,
}

/// Result of [`run_go`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoRun {
    pub mode: GoMode,
    pub modcache_key: String,
    pub buildkey: String,
    pub network: bool,
    pub units: Vec<GoUnitReport>,
}

struct SelectedModule {
    module: String,
    version: String,
    pkg_key: String,
}

#[derive(Default)]
struct GoFlags {
    cgo: bool,
    race: bool,
    linter: Option<String>,
    projects: Vec<String>,
}

/// Prepared Go action. Rank 26 is declared before rank 21 so drop releases 26 first.
pub struct GoPrepared {
    _build_guard: Box<dyn LockHandle>,
    _modcache_guard: Box<dyn LockHandle>,
    mode: GoMode,
    policy: SandboxPolicy,
    read_patch: GoReadPatch,
    read_patch_mode: ReadPatchMode,
    worktree: PathBuf,
    home_root: PathBuf,
    modcache_key: String,
    buildkey: String,
    modcache_dir: PathBuf,
    /// Tool caches, kept between runs.
    scratch_dir: PathBuf,
    /// `TMPDIR`, emptied before each run.
    tmp_dir: PathBuf,
    tool_path: PathBuf,
    argv: Vec<String>,
    env: BTreeMap<String, String>,
    action: ActionSpec,
    skip_spawn: bool,
    fmt_check: bool,
    diag_kind: DiagKind,
    supervisor: Option<PathBuf>,
    tool_binary_hash: String,
    go_binary_hash: String,
    cgo_enabled: String,
    goos: String,
    goarch: String,
    manifest_rel: String,
    sandbox_mode: SandboxMode,
    /// `(module path, worktree-relative module dir)` for test failure spans.
    module_dirs: Vec<(String, String)>,
    home: Home,
}

impl GoPrepared {
    pub fn action_spec(&self) -> &ActionSpec {
        &self.action
    }

    pub fn mode(&self) -> GoMode {
        self.mode
    }

    pub fn modcache_key(&self) -> &str {
        &self.modcache_key
    }

    pub fn buildkey(&self) -> &str {
        &self.buildkey
    }

    pub fn modcache_dir(&self) -> &Path {
        &self.modcache_dir
    }

    pub fn sandbox_policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    pub fn read_patch(&self) -> &GoReadPatch {
        &self.read_patch
    }

    pub fn env(&self) -> &BTreeMap<String, String> {
        &self.env
    }

    pub fn tool_binary_hash(&self) -> &str {
        &self.tool_binary_hash
    }

    pub fn go_binary_hash(&self) -> &str {
        &self.go_binary_hash
    }

    pub fn cgo_enabled(&self) -> &str {
        &self.cgo_enabled
    }

    pub fn goos(&self) -> &str {
        &self.goos
    }

    pub fn goarch(&self) -> &str {
        &self.goarch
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
    pub fn execute(&self, host: &Host<'_>) -> Result<GoUnitReport> {
        host.barrier()?;
        if self.skip_spawn {
            return self.unit_from(
                ProcessOutcome::Exited { exit: 0 },
                Vec::new(),
                Vec::new(),
                "off",
                String::new(),
            );
        }
        // Reads in there are not recorded. The build lock keeps other runs out
        // of it. The path stays the same, because `go test` reuses its own
        // results only with an unchanged `TMPDIR`.
        xqua_build::renew_dir(host.fs, &self.tmp_dir)
            .map_err(|err| Error::from_io("go.materialize", err))?;
        let budget = Budget::from_config(&self.home.config(host)?);
        let mut scheduler = Scheduler::new(&self.home, host, budget);
        if let Some(supervisor) = &self.supervisor {
            scheduler = scheduler.with_supervisor(supervisor.clone());
        }
        let (mut process, stdout, stderr, status, canon) =
            if self.read_patch_mode == ReadPatchMode::Off {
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
        if self.fmt_check
            && gofmt_check_failed(&String::from_utf8_lossy(&stdout))
            && matches!(process, ProcessOutcome::Exited { exit: 0 })
        {
            process = ProcessOutcome::Exited { exit: 1 };
        }
        self.unit_from(process, stdout, stderr, &status, canon)
    }

    fn unit_from(
        &self,
        outcome: ProcessOutcome,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        status: &str,
        canon: String,
    ) -> Result<GoUnitReport> {
        let stdout = String::from_utf8_lossy(&stdout).into_owned();
        let stderr = String::from_utf8_lossy(&stderr).into_owned();
        let diagnostics = if self.fmt_check {
            DiagnosticsReport::default()
        } else {
            compress_diagnostics(parse_mode_diagnostics(
                self.diag_kind,
                &self.worktree,
                &self.module_dirs,
                &stdout,
                &stderr,
            )?)
        };
        Ok(GoUnitReport {
            mode: self.mode,
            exit_code: outcome.exit_code(),
            outcome,
            diagnostics,
            stdout,
            stderr,
            read_patch_status: status.to_string(),
            read_patch_canon: canon,
        })
    }
}

fn parse_mode_diagnostics(
    kind: DiagKind,
    worktree: &Path,
    module_dirs: &[(String, String)],
    stdout: &str,
    stderr: &str,
) -> Result<Vec<DiagnosticSummary>> {
    let root = Path::new(".");
    match kind {
        DiagKind::None => Ok(Vec::new()),
        DiagKind::Vet => {
            let text = if stderr.is_empty() { stdout } else { stderr };
            parse_go_compiler_and_vet_output(text, root)
        }
        DiagKind::Golangci => parse_golangci_lint_json(stdout, root),
        DiagKind::Staticcheck => parse_staticcheck_json(stdout, root),
        DiagKind::Test => {
            if !stdout.trim_start().starts_with('{') {
                return Ok(Vec::new());
            }
            let failures = parse_go_test_json(stdout, stderr)?;
            Ok(failures
                .into_iter()
                .map(|diff| DiagnosticSummary {
                    level: DiagnosticLevel::Error,
                    code: None,
                    primary_span: diff
                        .panic_location
                        .as_deref()
                        .and_then(|loc| go_failure_span(worktree, module_dirs, &diff.suite, loc)),
                    primary_message: diff.message.clone(),
                    fix_applicability: None,
                    suggested_replacement: None,
                    secondary_count: 0,
                    duplicate_count: 0,
                    unit: Some(diff.test.clone()),
                    test_diff: Some(diff),
                })
                .collect())
        }
    }
}

/// Resolve a Go test failure location onto a worktree-relative span.
///
/// `go test -json` reports a bare `name_test.go:line[:col]` with the package
/// import path in `suite`. The longest module path prefixing `suite` maps the
/// package onto its directory; locations that already carry a directory are
/// normalized as-is.
fn go_failure_span(
    worktree: &Path,
    module_dirs: &[(String, String)],
    suite: &str,
    loc: &str,
) -> Option<DiagnosticSpan> {
    let split = loc.find(".go:")? + 3;
    let (file, rest) = loc.split_at(split);
    if file.contains('/') || file.contains('\\') {
        return span_from_failure_location(worktree, None, loc);
    }
    let (module, dir) = module_dirs
        .iter()
        .filter(|(module, _)| {
            suite == module
                || suite
                    .strip_prefix(module.as_str())
                    .is_some_and(|tail| tail.starts_with('/'))
        })
        .max_by_key(|(module, _)| module.len())?;
    let pkg = suite[module.len()..].trim_start_matches('/');
    let rel: Vec<&str> = [dir.as_str(), pkg, file]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect();
    span_from_failure_location(worktree, None, &format!("{}{rest}", rel.join("/")))
}

/// Split `files` into `gofmt -d` argv chunks of at most [`GOFMT_ARGV_BUDGET`] bytes.
fn gofmt_chunks(files: &[String]) -> Vec<Vec<String>> {
    let mut chunks = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let mut used = GOFMT_ARGV_RESERVE;
    for file in files {
        let cost = file.len() + 1;
        if !current.is_empty() && used + cost > GOFMT_ARGV_BUDGET {
            chunks.push(std::mem::take(&mut current));
            used = GOFMT_ARGV_RESERVE;
        }
        used += cost;
        current.push(file.clone());
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

struct DiffHunk {
    old_start: usize,
    old_len: usize,
    /// `(' ' | '-' | '+', content without '\n', followed by "\ No newline")`.
    lines: Vec<(u8, String, bool)>,
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize)> {
    let body = line.strip_prefix("@@ -")?;
    let (ranges, _) = body.split_once(" @@")?;
    let (old, new) = ranges.split_once(" +")?;
    let parse = |range: &str| -> Option<(usize, usize)> {
        match range.split_once(',') {
            Some((start, len)) => Some((start.parse().ok()?, len.parse().ok()?)),
            None => Some((range.parse().ok()?, 1)),
        }
    };
    let (old_start, old_len) = parse(old)?;
    let (_, new_len) = parse(new)?;
    Some((old_start, old_len, new_len))
}

/// Parse `gofmt -d` unified diffs into `(path, hunks)` per file; `None`
/// marks a file whose hunk body is truncated or malformed.
///
/// Hunk bodies are consumed by their declared line counts, so content lines
/// starting with `---` or `+++` are never mistaken for headers.
fn parse_gofmt_diff(diff: &str) -> Vec<(String, Option<Vec<DiffHunk>>)> {
    let mut files: Vec<(String, Option<Vec<DiffHunk>>)> = Vec::new();
    let mut lines = diff.split('\n').peekable();
    while let Some(line) = lines.next() {
        if let Some(path) = line.strip_prefix("+++ ") {
            let path = path.split('\t').next().unwrap_or("").trim_end_matches('\r');
            files.push((path.to_string(), Some(Vec::new())));
            continue;
        }
        let Some((old_start, old_len, new_len)) = parse_hunk_header(line) else {
            continue;
        };
        let Some((_, file_hunks)) = files.last_mut() else {
            continue;
        };
        let (mut old_left, mut new_left) = (old_len, new_len);
        let mut body = Vec::new();
        while old_left > 0 || new_left > 0 {
            let Some(raw) = lines.next() else {
                break;
            };
            let Some(&tag) = raw.as_bytes().first() else {
                break;
            };
            match tag {
                b' ' if old_left > 0 && new_left > 0 => {
                    old_left -= 1;
                    new_left -= 1;
                }
                b'-' if old_left > 0 => old_left -= 1,
                b'+' if new_left > 0 => new_left -= 1,
                _ => break,
            }
            let no_newline = lines.peek().is_some_and(|next| next.starts_with('\\'));
            if no_newline {
                lines.next();
            }
            body.push((tag, raw[1..].to_string(), no_newline));
        }
        if old_left > 0 || new_left > 0 {
            *file_hunks = None;
        } else if let Some(hunks) = file_hunks {
            hunks.push(DiffHunk {
                old_start,
                old_len,
                lines: body,
            });
        }
    }
    files
}

/// Apply verified hunks to `old`. Any context or removal mismatch returns `None`.
fn apply_hunks(old: &str, hunks: &[DiffHunk]) -> Option<String> {
    let old_lines: Vec<&str> = old.split_inclusive('\n').collect();
    let mut out = String::with_capacity(old.len());
    let mut cursor = 0usize;
    for hunk in hunks {
        let at = if hunk.old_len == 0 {
            hunk.old_start
        } else {
            hunk.old_start.checked_sub(1)?
        };
        if at < cursor || at > old_lines.len() {
            return None;
        }
        out.extend(old_lines[cursor..at].iter().copied());
        let mut idx = at;
        for (tag, content, no_newline) in &hunk.lines {
            match tag {
                b'+' => {
                    out.push_str(content);
                    if !no_newline {
                        out.push('\n');
                    }
                }
                _ => {
                    let orig = *old_lines.get(idx)?;
                    let body = orig.strip_suffix('\n');
                    if body.unwrap_or(orig) != content || body.is_none() != *no_newline {
                        return None;
                    }
                    if *tag == b' ' {
                        out.push_str(orig);
                    }
                    idx += 1;
                }
            }
        }
        cursor = idx;
    }
    out.extend(old_lines[cursor..].iter().copied());
    Some(out)
}

/// One `FixCandidate` per file reformatted by `gofmt -d`.
fn gofmt_candidates(host: &Host<'_>, worktree: &Path, diff: &str) -> Vec<FixCandidate> {
    let mut out = Vec::new();
    for (rel, hunks) in parse_gofmt_diff(diff) {
        let edit = is_valid_rel_posix(&rel)
            .then(|| host.fs.read(&join_rel(worktree, &rel)).ok())
            .flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|old| {
                let new = apply_hunks(&old, hunks.as_deref()?)?;
                Some(minimal_edit(&rel, &old, &new))
            });
        match edit {
            Some(Some(edit)) => out.push(FixCandidate {
                code: Some("gofmt".to_string()),
                message: format!("gofmt {rel}"),
                edits: vec![edit],
                unsafe_reason: None,
            }),
            Some(None) => {}
            None => out.push(invalid_placeholder(&rel)),
        }
    }
    out
}

/// One `xqua fix --eco go` pass: `go vet ./...` for the error baseline plus,
/// when `gofmt` is set (the first iteration; `gofmt` is idempotent), read-only
/// `gofmt -d` candidates.
///
/// `gofmt` never receives `-w`: the worktree stays read-only in the sandbox and
/// edits go through [`crate::fix::run_fix_with_transaction`]. `testdata/`,
/// `vendor/`, `.`/`_` paths, and protected files never enter the argv
/// (protected files count toward `skipped_protected`). Every `GoPrepared`
/// drops before this returns.
pub fn fix_pass_go(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &GoRunOptions,
    scope: &FixScope<'_>,
    gofmt: bool,
) -> Result<FixPassOutcome> {
    let mut check = options.clone();
    check.mode = GoMode::Check;
    check.check = false;
    let prepared = prepare_go(host, home, cas, &check)?;
    let worktree = prepared.worktree.clone();
    let vet = prepared.execute(host)?;
    drop(prepared);
    let mut outcomes = vec![vet.outcome];
    let mut candidates = Vec::new();
    if gofmt && !xqua_os::termination_requested() {
        let mut files = Vec::new();
        for rel in collect_named(&worktree, false, |name| name.ends_with(".go"))? {
            if rel
                .split('/')
                .any(|seg| seg == "vendor" || seg.starts_with('.') || seg.starts_with('_'))
            {
                continue;
            }
            if scope.is_protected(&rel) {
                candidates.push(protected_placeholder(&rel));
                continue;
            }
            let fits = host
                .fs
                .metadata(&join_rel(&worktree, &rel))
                .is_ok_and(|meta| meta.len <= MAX_GOFMT_CANDIDATE_FILE_BYTES);
            if fits {
                files.push(rel);
            } else {
                candidates.push(invalid_placeholder(&rel));
            }
        }
        let mut fmt = options.clone();
        fmt.mode = GoMode::Fmt;
        fmt.check = true;
        fmt.extra_args.clear();
        for chunk in gofmt_chunks(&files) {
            if xqua_os::termination_requested() {
                break;
            }
            let prepared = prepare_go_with(host, home, cas, &fmt, Some(&chunk))?;
            let unit = prepared.execute(host)?;
            drop(prepared);
            if !matches!(unit.outcome, ProcessOutcome::Exited { .. }) {
                outcomes.push(unit.outcome);
                break;
            }
            candidates.extend(gofmt_candidates(host, &worktree, &unit.stdout));
        }
    }
    Ok(FixPassOutcome::from_tools(
        &outcomes,
        vet.diagnostics,
        candidates,
    ))
}

/// `gofmt -l` exits 0 even when it lists files. A listed path is a failed check.
fn gofmt_check_failed(stdout: &str) -> bool {
    stdout.lines().any(|line| !line.trim().is_empty())
}

struct NopSink;

impl Sink for NopSink {
    fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
}

/// Materialize the module cache and take ranks 21 and 26.
pub fn prepare_go(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &GoRunOptions,
) -> Result<GoPrepared> {
    prepare_go_with(host, home, cas, options, None)
}

/// [`prepare_go`], or with `gofmt_diff` a read-only `gofmt -d <files>` action
/// (`options` must be `Fmt` with `check`). Every diff chunk shares one build
/// key so chunks reuse one build dir.
fn prepare_go_with(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &GoRunOptions,
    gofmt_diff: Option<&[String]>,
) -> Result<GoPrepared> {
    if gofmt_diff.is_some() && !(options.mode == GoMode::Fmt && options.check) {
        return Err(Error::invariant(
            "go.materialize",
            "gofmt -d requires a read-only fmt action",
        ));
    }
    home.ensure_go_dirs(host)?;
    let worktree = host
        .fs
        .canonicalize(&options.workspace_root)
        .unwrap_or_else(|_| options.workspace_root.clone());
    let flags = load_go_flags(host, &worktree)?;
    if flags.race && !flags.cgo {
        return Err(Error::operational(
            "workspace.invalid_schema",
            "[go].race = true requires [go].cgo = true",
        ));
    }
    let (manifest, modules, work_replaces) = load_modules(host, &worktree, options, &flags)?;
    let sums = load_sums(host, &worktree, &modules)?;
    let selected = select_modules(&modules, &sums, &work_replaces)?;
    let pkg_keys: Vec<&str> = selected
        .iter()
        .map(|module| module.pkg_key.as_str())
        .collect();
    let modcache_key = go_modcache_key(&pkg_keys);
    if !is_hex64(&modcache_key) {
        return Err(Error::invariant(
            "go.materialize",
            "modcache key is not 64 hex",
        ));
    }

    let xqua_lock = XquaLock::load(host, &worktree.join("xqua.lock"))?.ok_or_else(|| {
        Error::operational(
            "toolchain.not_installed",
            "xqua.lock has no [[toolchain.go]] pins",
        )
    })?;
    let go_pin = pin_for(&xqua_lock, "go")?;
    let go_spec = spec_from_pin(go_pin);
    let go_path = resolve_locked_go_tool(host, home.root(), &go_spec)?;
    let go_hash = hash_tool_binary(host, &go_path)?;
    let probe = RealGoProbe.go_probe(&go_path)?;
    let go_id = go_toolchain_id("go", &go_pin.version, &go_pin.host, &go_hash);

    let (tool_kind, skip_spawn, diag_kind) = tool_for_mode(options, &xqua_lock, &flags)?;
    let (tool_path, tool_hash, tool_id) = if tool_kind == GoToolKind::Go {
        (go_path.clone(), go_hash.clone(), go_id.clone())
    } else {
        let pin = pin_for(&xqua_lock, tool_kind.as_str())?;
        let spec = spec_from_pin(pin);
        let path = resolve_locked_go_tool(host, home.root(), &spec)?;
        let hash = hash_tool_binary(host, &path)?;
        let id = go_toolchain_id(tool_kind.as_str(), &pin.version, &pin.host, &hash);
        (path, hash, id)
    };

    let manifest_rel = rel_inside(&worktree, &manifest)?;
    let module_dirs = modules
        .iter()
        .map(|module| {
            let dir = module
                .path
                .parent()
                .and_then(|dir| rel_inside(&worktree, dir).ok())
                .unwrap_or_default();
            let dir = if dir == "." { String::new() } else { dir };
            (module.module.clone(), dir)
        })
        .collect();
    let go_files = match gofmt_diff {
        Some(files) => files.to_vec(),
        None => collect_named(&worktree, true, |name| name.ends_with(".go"))?,
    };
    let fmt_skip = options.mode == GoMode::Fmt && go_files.is_empty();
    let skip_spawn = skip_spawn || fmt_skip;
    let mut extra_fields: Vec<Vec<u8>> = options
        .extra_args
        .iter()
        .map(|arg| arg.as_bytes().to_vec())
        .collect();
    if options.check {
        extra_fields.push(b"--check".to_vec());
    }
    if gofmt_diff.is_some() {
        extra_fields.push(b"--gofmt-diff".to_vec());
    }
    let extra_refs: Vec<&[u8]> = extra_fields.iter().map(Vec::as_slice).collect();
    let extra_hash = hex_encode(&hash("xqua/go-extra-args/v1", &extra_refs));
    let cgo_enabled = if flags.cgo { "1" } else { "0" };
    let buildkey = go_build_key(
        options.mode.as_str(),
        &norm_path(&worktree),
        &manifest_rel,
        &modcache_key,
        &go_id,
        &tool_id,
        cgo_enabled,
        &probe.goos,
        &probe.goarch,
        &extra_hash,
    );
    if !is_hex64(&buildkey) {
        return Err(Error::invariant(
            "go.materialize",
            "build key is not 64 hex",
        ));
    }

    host.barrier()?;
    let modcache_dir = go_modcache_root(home.root()).join(&modcache_key);
    let warm = host.fs.metadata(&modcache_dir.join(".complete")).is_ok();
    let mut modcache_guard = crate::exec::acquire_checkout_lock(
        host,
        home,
        &go_modcache_lock_path(home, &modcache_key),
        if warm {
            LockMode::Shared
        } else {
            LockMode::Exclusive
        },
    )?;
    if host.fs.metadata(&modcache_dir.join(".complete")).is_err() {
        if warm {
            drop(modcache_guard);
            modcache_guard = crate::exec::acquire_checkout_lock(
                host,
                home,
                &go_modcache_lock_path(home, &modcache_key),
                LockMode::Exclusive,
            )?;
        }
        materialize_modcache(host, home, &modcache_dir, &modcache_key, &selected)?;
    }

    let build_guard = crate::exec::acquire_checkout_lock(
        host,
        home,
        &go_build_lock_path(home, &buildkey),
        LockMode::Exclusive,
    )?;
    let build_dir = home.path("build/go/dirs").join(&buildkey);
    let scratch_dir = build_dir.join("tmp");
    let tmp_dir = build_dir.join("t");
    for sub in ["gocache", "gopath", "bin"] {
        host.fs
            .create_dir_all(&scratch_dir.join(sub))
            .map_err(|err| Error::from_io("go.materialize", err))?;
    }
    let mut argv = if skip_spawn {
        Vec::new()
    } else {
        build_argv(
            options,
            tool_kind,
            diag_kind,
            &tool_path,
            &scratch_dir,
            &go_files,
            flags.race,
        )
    };
    if gofmt_diff.is_some()
        && let Some(flag) = argv.get_mut(1)
    {
        *flag = "-d".to_string();
    }
    let mut env_vars = hermetic_env(
        &scratch_dir,
        &tmp_dir,
        &modcache_dir,
        &tool_path,
        cgo_enabled,
        &probe.goos,
        &probe.goarch,
    );
    let mut policy = build_sandbox_policy(
        options,
        &worktree,
        &tool_path,
        &modcache_dir,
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
    let mut allowed_external_ro = allowed_ro(&tool_path, &modcache_dir, home, &selected);
    allowed_external_ro.push(tmp_dir.clone());
    let read_patch = GoReadPatch {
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
            Mount::parse("go_modcache")?,
            cas.put_tree(
                &canonical_json(&json!({"entries": []}))
                    .map_err(|err| Error::invariant("go.materialize", err.to_string()))?,
            )?,
        )]),
        env: env_vars.clone(),
        host: HOST_TRIPLE.to_string(),
        target: HOST_TRIPLE.to_string(),
        outputs: vec![RelPath::parse("tmp")?],
    };
    let owner = GoOwnerRecord {
        v: 1,
        buildkey: buildkey.clone(),
        modcache_key: modcache_key.clone(),
        checkout_id: checkout_id("go", &worktree.to_string_lossy()),
        last_used_ms: host.clock.wall_ms(),
        pkg_keys: selected
            .iter()
            .map(|module| module.pkg_key.clone())
            .collect(),
        root: worktree.to_string_lossy().into_owned(),
    };
    let owner_bytes = canonical_json(&owner)
        .map_err(|err| Error::invariant("go.materialize", err.to_string()))?;
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &go_owner_path(home, &buildkey),
        &owner_bytes,
        FileMode::Private,
    )
    .map_err(|err| Error::from_io("go.materialize", err))?;

    Ok(GoPrepared {
        _build_guard: build_guard,
        _modcache_guard: modcache_guard,
        mode: options.mode,
        policy,
        read_patch,
        read_patch_mode: options.read_patch,
        worktree,
        home_root: home.root().to_path_buf(),
        modcache_key,
        buildkey,
        modcache_dir,
        scratch_dir,
        tmp_dir,
        tool_path,
        argv,
        env: env_vars,
        action,
        skip_spawn,
        fmt_check: options.mode == GoMode::Fmt && options.check,
        diag_kind,
        supervisor: options.supervisor.clone(),
        tool_binary_hash: tool_hash,
        go_binary_hash: go_hash,
        cgo_enabled: cgo_enabled.to_string(),
        goos: probe.goos,
        goarch: probe.goarch,
        manifest_rel,
        sandbox_mode: options.sandbox,
        module_dirs,
        home: home.clone(),
    })
}

/// Prepare and execute one Go action. Drop releases rank 26 before rank 21.
pub fn run_go(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &GoRunOptions,
) -> Result<GoRun> {
    let prepared = prepare_go(host, home, cas, options)?;
    let unit = prepared.execute(host)?;
    if unit.exit_code == 0 {
        let _ = write_replay_stamp(host, home, &prepared, &unit);
    }
    Ok(GoRun {
        mode: prepared.mode(),
        modcache_key: prepared.modcache_key().to_string(),
        buildkey: prepared.buildkey().to_string(),
        network: prepared.sandbox_policy().network,
        units: vec![unit],
    })
}

/// `xqua check` (`go vet`) for a Go workspace.
pub fn check_go(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &GoRunOptions,
) -> Result<GoRun> {
    run_mode(host, home, cas, options, GoMode::Check)
}

/// `xqua lint` (`golangci-lint`, `staticcheck`, or `go vet`) for a Go workspace.
pub fn lint_go(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &GoRunOptions,
) -> Result<GoRun> {
    run_mode(host, home, cas, options, GoMode::Lint)
}

/// `xqua fmt` for a Go workspace.
///
/// `check` runs `gofmt -l` and fails when any file is listed. The write path
/// runs `gofmt -w`. Check never rewrites sources.
pub fn fmt_go(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &GoRunOptions,
) -> Result<GoRun> {
    run_mode(host, home, cas, options, GoMode::Fmt)
}

/// `xqua test` (`go test -json`) for a Go workspace.
pub fn test_go(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &GoRunOptions,
) -> Result<GoRun> {
    run_mode(host, home, cas, options, GoMode::Test)
}

/// `xqua build` (`go build`) for a Go workspace.
pub fn build_go(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &GoRunOptions,
) -> Result<GoRun> {
    run_mode(host, home, cas, options, GoMode::Build)
}

/// `xqua run` (`go run`) for a Go workspace.
pub fn run_go_main(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &GoRunOptions,
) -> Result<GoRun> {
    run_mode(host, home, cas, options, GoMode::Run)
}

fn run_mode(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    options: &GoRunOptions,
    mode: GoMode,
) -> Result<GoRun> {
    let mut options = options.clone();
    options.mode = mode;
    run_go(host, home, cas, &options)
}

/// Fetch locked modules into `store/go`. Rank 15/24 stay inside [`xqua_fetch::fetch_go`].
///
/// Without a `go.mod`, `go.work`, or `[go].projects` at the root, `nested` is
/// the module, as for a build.
///
/// Callers must not hold rank 21. Fetch locks are rank 15 and would abort with `lock.order`.
pub fn fetch_go(
    host: &Host<'_>,
    home: &Home,
    workspace_root: &Path,
    nested: Option<&Path>,
    offline: bool,
) -> Result<xqua_fetch::GoFetchReport> {
    let worktree = host
        .fs
        .canonicalize(workspace_root)
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let flags = load_go_flags(host, &worktree)?;
    let mut options = GoRunOptions::new(GoMode::Check, &worktree);
    if flags.projects.is_empty()
        && ["go.mod", "go.work"]
            .iter()
            .all(|name| host.fs.metadata(&worktree.join(name)).is_err())
    {
        options.manifest_path = nested.map(Path::to_path_buf);
    }
    let (_manifest, modules, work_replaces) = load_modules(host, &worktree, &options, &flags)?;
    let sums = load_sums(host, &worktree, &modules)?;
    let selected = select_modules(&modules, &sums, &work_replaces)?;
    let mut requests = Vec::with_capacity(selected.len());
    for module in &selected {
        let zip_hash = hash_of(&sums, &module.module, &module.version, false)?;
        let mod_hash = hash_of(&sums, &module.module, &module.version, true)?;
        requests.push(GoModuleRequest {
            module: module.module.clone(),
            version: module.version.clone(),
            zip_hash,
            mod_hash,
        });
    }
    xqua_fetch::fetch_go(
        host,
        home,
        &requests,
        &GoFetchOptions {
            offline,
            ..GoFetchOptions::default()
        },
    )
}

/// BLAKE3(`xqua/go-source/v1`) over the workspace Go inputs for `mode`.
///
/// Non-test modes skip `testdata` unless a `//go:embed` pattern names it.
/// [`GoMode::Test`] always hashes `testdata/**`.
pub fn go_source_digest(host: &Host<'_>, root: &Path, mode: GoMode) -> Result<String> {
    let mut rels = BTreeSet::new();
    collect_source_rels(host, root, root, mode, false, &mut rels)?;
    let go_files: Vec<String> = rels
        .iter()
        .filter(|rel| rel.ends_with(".go"))
        .cloned()
        .collect();
    for rel in go_files {
        let path = root.join(&rel);
        let bytes = host
            .fs
            .read(&path)
            .map_err(|err| Error::from_io("go.replay", err))?;
        let outline = parse_go_bytes(&bytes, Path::new(&rel));
        let pkg_dir = path.parent().unwrap_or(root);
        for embed in outline.embeds {
            add_embed(host, root, pkg_dir, &embed.pattern, embed.all, &mut rels)?;
        }
    }
    let mut chunks = Vec::with_capacity(rels.len());
    for rel in &rels {
        let bytes = host
            .fs
            .read(&root.join(rel))
            .map_err(|err| Error::from_io("go.replay", err))?;
        let mut chunk = Vec::with_capacity(rel.len() + 1 + bytes.len());
        chunk.extend_from_slice(rel.as_bytes());
        chunk.push(0);
        chunk.extend_from_slice(&bytes);
        chunks.push(chunk);
    }
    let fields: Vec<&[u8]> = chunks.iter().map(|chunk| chunk.as_slice()).collect();
    Ok(hex_encode(&hash(DOMAIN_GO_SOURCE, &fields)))
}

/// Replay a stored stamp only when every identity field matches.
///
/// `verified` patches must still be [`xqua_build::ReadPatchVerification::Fresh`].
/// Test runs whose patch was not verified are never replayed.
pub fn go_stamp_replayable(
    stamp: &GoReplayStamp,
    cas: &Cas<'_>,
    worktree: &Path,
    source_digest: &str,
    expected: &GoReplayStamp,
) -> bool {
    if stamp.exit != 0 {
        return false;
    }
    let same = stamp.tool_binary_hash == expected.tool_binary_hash
        && stamp.go_binary_hash == expected.go_binary_hash
        && stamp.modcache_key == expected.modcache_key
        && stamp.mode == expected.mode
        && stamp.cgo_enabled == expected.cgo_enabled
        && stamp.goos == expected.goos
        && stamp.goarch == expected.goarch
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

pub(crate) fn go_modcache_lock_path(home: &Home, modcache_key: &str) -> PathBuf {
    home.path("build/go/modcache/locks")
        .join(format!("{modcache_key}.lock"))
}

pub(crate) fn go_store_lock_path(home: &Home, pkg_key: &str) -> PathBuf {
    home.path("build/go/store/locks")
        .join(format!("{pkg_key}.lock"))
}

pub(crate) fn go_build_lock_path(home: &Home, buildkey: &str) -> PathBuf {
    home.path("build/go/locks").join(format!("{buildkey}.lock"))
}

pub(crate) fn go_owner_path(home: &Home, buildkey: &str) -> PathBuf {
    home.path("build/go/owners")
        .join(format!("{buildkey}.json"))
}

pub(crate) fn load_go_owners(home: &Home) -> Vec<GoOwnerRecord> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(home.path("build/go/owners")) else {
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
        if let Ok(owner) = serde_json::from_slice::<GoOwnerRecord>(&bytes) {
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

fn write_replay_stamp(
    host: &Host<'_>,
    home: &Home,
    prepared: &GoPrepared,
    unit: &GoUnitReport,
) -> Result<()> {
    let stamp = GoReplayStamp {
        exit: unit.exit_code,
        tool_binary_hash: prepared.tool_binary_hash.clone(),
        go_binary_hash: prepared.go_binary_hash.clone(),
        modcache_key: prepared.modcache_key.clone(),
        mode: prepared.mode.as_str().to_string(),
        cgo_enabled: prepared.cgo_enabled.clone(),
        goos: prepared.goos.clone(),
        goarch: prepared.goarch.clone(),
        sandbox_mode: prepared.sandbox_mode.as_str().to_string(),
        read_patch_mode: prepared.read_patch_mode.as_str().to_string(),
        argv: prepared.argv.clone(),
        manifest_rel: prepared.manifest_rel.clone(),
        worktree: norm_path(&prepared.worktree),
        source_digest: go_source_digest(host, &prepared.worktree, prepared.mode)
            .unwrap_or_default(),
        read_patch_status: unit.read_patch_status.clone(),
        read_patch_blob: String::new(),
    };
    let bytes =
        canonical_json(&stamp).map_err(|err| Error::invariant("go.replay", err.to_string()))?;
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &home
            .path("build/go/dirs")
            .join(&prepared.buildkey)
            .join(crate::REPLAY_STAMP_FILE),
        &bytes,
        FileMode::Private,
    )
    .map_err(|err| Error::from_io("go.replay", err))?;
    Ok(())
}

fn materialize_modcache(
    host: &Host<'_>,
    home: &Home,
    modcache_dir: &Path,
    modcache_key: &str,
    modules: &[SelectedModule],
) -> Result<()> {
    if std::fs::symlink_metadata(modcache_dir).is_ok() {
        let trash = home.path("build/go/trash").join(format!(
            "{modcache_key}-{}",
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        host.fs
            .create_dir_all(&home.path("build/go/trash"))
            .map_err(|err| Error::from_io("go.materialize", err))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(modcache_dir, std::fs::Permissions::from_mode(0o755));
        }
        host.fs
            .rename(modcache_dir, &trash)
            .map_err(|err| Error::from_io("go.materialize", err))?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = go_modcache_root(home.root())
        .join(format!(".tmp-{modcache_key}-{}-{seq}", std::process::id()));
    host.fs
        .create_dir_all(&tmp)
        .map_err(|err| Error::from_io("go.materialize", err))?;
    for module in modules {
        stage_module(host, home, module, &tmp)?;
    }
    let _ = sync_dir_path(&tmp);
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &tmp.join(".complete"),
        b"ok",
        FileMode::Private,
    )
    .map_err(|err| Error::from_io("go.materialize", err))?;
    host.fs
        .rename(&tmp, modcache_dir)
        .map_err(|err| Error::from_io("go.materialize", err))?;
    chmod_readonly(modcache_dir)?;
    Ok(())
}

/// Copy a module into `build/go/store` under exclusive rank 23 when needed,
/// then hardlink it into the modcache while that same rank-23 guard is held.
/// A warm store takes shared rank 23 for the hardlink only.
fn stage_module(
    host: &Host<'_>,
    home: &Home,
    module: &SelectedModule,
    modcache_tmp: &Path,
) -> Result<()> {
    let lock_path = go_store_lock_path(home, &module.pkg_key);
    let dest = go_store_root(home.root()).join(&module.pkg_key);
    let mode = if host.fs.metadata(&dest.join(".complete")).is_ok() {
        LockMode::Shared
    } else {
        LockMode::Exclusive
    };
    let mut guard = acquire(host, home, &lock_path, mode)?;
    if host.fs.metadata(&dest.join(".complete")).is_err() {
        if mode == LockMode::Shared {
            drop(guard);
            guard = acquire(host, home, &lock_path, LockMode::Exclusive)?;
        }
        ensure_build_store(host, home, module, &dest)?;
    }
    link_tree(host, &dest, modcache_tmp)?;
    drop(guard);
    Ok(())
}

fn ensure_build_store(
    host: &Host<'_>,
    home: &Home,
    module: &SelectedModule,
    dest: &Path,
) -> Result<()> {
    if host.fs.metadata(&dest.join(".complete")).is_ok() {
        return Ok(());
    }
    let record_path = xqua_fetch::go_record_path(home, &module.pkg_key);
    let bytes = host.fs.read(&record_path).map_err(|_| {
        Error::operational(
            "registry.offline_miss",
            format!(
                "{}@{} is not fetched; run `xqua fetch`",
                module.module, module.version
            ),
        )
    })?;
    let record: xqua_fetch::GoPackageRecord = serde_json::from_slice(&bytes).map_err(|err| {
        Error::operational(
            "registry.offline_miss",
            format!("go record {}: {err}", module.pkg_key),
        )
    })?;
    let src = home.root().join(&record.store_rel);
    if std::fs::symlink_metadata(dest).is_ok() {
        remove_path_nofollow(host, dest, "go.materialize")?;
    }
    copy_tree(host, &src, dest)?;
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &dest.join(".complete"),
        b"ok",
        FileMode::Private,
    )
    .map_err(|err| Error::from_io("go.materialize", err))?;
    Ok(())
}

fn link_tree(host: &Host<'_>, src: &Path, dest_root: &Path) -> Result<()> {
    let mut stack = vec![src.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = host
            .fs
            .read_dir(&dir)
            .map_err(|err| Error::from_io("go.materialize", err))?;
        for entry in entries {
            if entry.name == ".complete" {
                continue;
            }
            let path = dir.join(&entry.name);
            let rel = path.strip_prefix(src).unwrap_or(&path);
            let dest = dest_root.join(rel);
            if entry.is_dir && !host.fs.is_symlink(&path).unwrap_or(false) {
                host.fs
                    .create_dir_all(&dest)
                    .map_err(|err| Error::from_io("go.materialize", err))?;
                stack.push(path);
                continue;
            }
            if let Some(parent) = dest.parent() {
                host.fs
                    .create_dir_all(parent)
                    .map_err(|err| Error::from_io("go.materialize", err))?;
            }
            if host.fs.metadata(&dest).is_ok() {
                let old = host.fs.read(&dest).unwrap_or_default();
                let new = host.fs.read(&path).unwrap_or_default();
                if old != new {
                    return Err(Error::operational(
                        "go.modcache_conflict",
                        format!(
                            "modules disagree on {}",
                            rel.to_string_lossy().replace('\\', "/")
                        ),
                    ));
                }
                continue;
            }
            share_file(host.fs, &path, &dest, Sharing::Hardlink)
                .map_err(|err| Error::from_io("go.materialize", err))?;
        }
    }
    Ok(())
}

fn copy_tree(host: &Host<'_>, src: &Path, dest: &Path) -> Result<()> {
    host.fs
        .create_dir_all(dest)
        .map_err(|err| Error::from_io("go.materialize", err))?;
    link_tree(host, src, dest)
}

fn chmod_readonly(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fn walk(path: &Path) -> std::io::Result<()> {
            let meta = std::fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() {
                return Ok(());
            }
            if meta.is_dir() {
                for entry in std::fs::read_dir(path)? {
                    walk(&entry?.path())?;
                }
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o555))?;
            } else {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444))?;
            }
            Ok(())
        }
        walk(path).map_err(|err| Error::from_io("go.materialize", err))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn hermetic_env(
    scratch: &Path,
    tmp: &Path,
    modcache: &Path,
    tool: &Path,
    cgo_enabled: &str,
    goos: &str,
    goarch: &str,
) -> BTreeMap<String, String> {
    let scratch_s = norm_path(scratch);
    let mut env = BTreeMap::new();
    env.insert("GOPROXY".to_string(), "off".to_string());
    env.insert("GOSUMDB".to_string(), "off".to_string());
    env.insert("GOTOOLCHAIN".to_string(), "local".to_string());
    env.insert(
        "GOFLAGS".to_string(),
        "-mod=readonly -buildvcs=false".to_string(),
    );
    env.insert("GOMODCACHE".to_string(), norm_path(modcache));
    env.insert("GOCACHE".to_string(), format!("{scratch_s}/gocache"));
    env.insert("GOPATH".to_string(), format!("{scratch_s}/gopath"));
    env.insert("GOENV".to_string(), "off".to_string());
    env.insert("CGO_ENABLED".to_string(), cgo_enabled.to_string());
    env.insert("GOOS".to_string(), goos.to_string());
    env.insert("GOARCH".to_string(), goarch.to_string());
    env.insert("GO111MODULE".to_string(), "on".to_string());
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
    options: &GoRunOptions,
    kind: GoToolKind,
    diag_kind: DiagKind,
    tool: &Path,
    scratch: &Path,
    go_files: &[String],
    race: bool,
) -> Vec<String> {
    let bin = tool.to_string_lossy().into_owned();
    let mut argv = vec![bin];
    match (options.mode, kind) {
        (GoMode::Fmt, _) => {
            if options.check {
                argv.push("-l".to_string());
            } else {
                argv.push("-w".to_string());
            }
            argv.extend(go_files.iter().cloned());
        }
        (GoMode::Check, _) => {
            argv.push("vet".to_string());
            if race {
                argv.push("-race".to_string());
            }
            argv.push("./...".to_string());
            argv.extend(options.extra_args.iter().cloned());
        }
        (GoMode::Lint, GoToolKind::GolangciLint) => {
            argv.push("run".to_string());
            argv.push("--out-format".to_string());
            argv.push("json".to_string());
            argv.push("./...".to_string());
            argv.extend(options.extra_args.iter().cloned());
        }
        (GoMode::Lint, GoToolKind::Staticcheck) => {
            argv.push("-f".to_string());
            argv.push("json".to_string());
            argv.push("./...".to_string());
            argv.extend(options.extra_args.iter().cloned());
        }
        (GoMode::Lint, _) => {
            argv.push("vet".to_string());
            if race {
                argv.push("-race".to_string());
            }
            argv.push("./...".to_string());
            argv.extend(options.extra_args.iter().cloned());
        }
        (GoMode::Test, _) => {
            argv.push("test".to_string());
            if race {
                argv.push("-race".to_string());
            }
            argv.push("-json".to_string());
            argv.push("./...".to_string());
            argv.extend(options.extra_args.iter().cloned());
        }
        (GoMode::Build, _) => {
            argv.push("build".to_string());
            if race {
                argv.push("-race".to_string());
            }
            argv.push("-o".to_string());
            argv.push(norm_path(&scratch.join("bin")));
            argv.push("./...".to_string());
            argv.extend(options.extra_args.iter().cloned());
        }
        (GoMode::Run, _) => {
            argv.push("run".to_string());
            if race {
                argv.push("-race".to_string());
            }
            argv.push(".".to_string());
            argv.extend(options.extra_args.iter().cloned());
        }
    }
    let _ = diag_kind;
    argv
}

fn build_sandbox_policy(
    options: &GoRunOptions,
    worktree: &Path,
    tool_path: &Path,
    modcache_dir: &Path,
    home: &Home,
    modules: &[SelectedModule],
    scratch: &Path,
) -> Result<SandboxPolicy> {
    let fmt_writes_worktree = options.mode == GoMode::Fmt && !options.check;
    let mut ro_paths = if fmt_writes_worktree {
        Vec::new()
    } else {
        vec![worktree.to_path_buf()]
    };
    let mut rw_paths = vec![scratch.to_path_buf()];
    if fmt_writes_worktree {
        rw_paths.push(worktree.to_path_buf());
    }
    if let Some(root) = toolchain_root(tool_path) {
        reject_wide_go_mount(&root)?;
        ro_paths.push(root);
    }
    push_modcache_children(&mut ro_paths, modcache_dir)?;
    let store_root = go_store_root(home.root());
    for module in modules {
        let pkg = store_root.join(&module.pkg_key);
        reject_wide_go_mount(&pkg)?;
        if pkg != store_root {
            ro_paths.push(pkg);
        }
    }
    for path in &ro_paths {
        reject_wide_go_mount(path)?;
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
        own_pty: options.mode == GoMode::Test,
        held_dirs: Vec::new(),
    })
}

fn push_modcache_children(ro_paths: &mut Vec<PathBuf>, modcache_dir: &Path) -> Result<()> {
    let Ok(entries) = std::fs::read_dir(modcache_dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".complete" || name.starts_with(".tmp-") {
            continue;
        }
        let path = entry.path();
        reject_wide_go_mount(&path)?;
        ro_paths.push(path);
    }
    Ok(())
}

fn allowed_ro(
    tool_path: &Path,
    modcache_dir: &Path,
    home: &Home,
    modules: &[SelectedModule],
) -> Vec<PathBuf> {
    let mut allowed = Vec::new();
    if let Some(root) = toolchain_root(tool_path)
        && reject_wide_go_mount(&root).is_ok()
    {
        allowed.push(root);
    }
    let _ = push_modcache_children(&mut allowed, modcache_dir);
    let store_root = go_store_root(home.root());
    for module in modules {
        let pkg = store_root.join(&module.pkg_key);
        if pkg != store_root && reject_wide_go_mount(&pkg).is_ok() {
            allowed.push(pkg);
        }
    }
    allowed
}

fn acquire(
    host: &Host<'_>,
    home: &Home,
    path: &Path,
    mode: LockMode,
) -> Result<Box<dyn LockHandle>> {
    let home = home.renew_lock_deadline(host.clock.mono_ns());
    lock_with(host.fs, path, mode, home.lock_deadline_ns(), host.clock)
}

fn rel_inside(worktree: &Path, path: &Path) -> Result<String> {
    let rel = path.strip_prefix(worktree).unwrap_or(path);
    Ok(norm_path(rel))
}

fn norm_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn pin_for<'a>(lock: &'a XquaLock, tool: &str) -> Result<&'a GoToolchainPin> {
    lock.go_pin_for(tool, HOST_TRIPLE).ok_or_else(|| {
        Error::operational(
            "toolchain.not_installed",
            format!("xqua.lock has no [[toolchain.go]] pin for {tool} on {HOST_TRIPLE}"),
        )
    })
}

fn spec_from_pin(pin: &GoToolchainPin) -> GoToolchainSpec {
    GoToolchainSpec {
        tool: pin.tool.clone(),
        host: pin.host.clone(),
        version: pin.version.clone(),
        source: pin.source.clone(),
        binary_hash: pin.binary_hash.clone(),
    }
}

fn tool_for_mode(
    options: &GoRunOptions,
    lock: &XquaLock,
    flags: &GoFlags,
) -> Result<(GoToolKind, bool, DiagKind)> {
    match options.mode {
        GoMode::Fmt => Ok((GoToolKind::Gofmt, false, DiagKind::None)),
        GoMode::Check => Ok((GoToolKind::Go, false, DiagKind::Vet)),
        GoMode::Test => Ok((GoToolKind::Go, false, DiagKind::Test)),
        GoMode::Build => Ok((GoToolKind::Go, false, DiagKind::Vet)),
        GoMode::Run => Ok((GoToolKind::Go, false, DiagKind::None)),
        GoMode::Lint => lint_tool(lock, flags.linter.as_deref()),
    }
}

fn lint_tool(lock: &XquaLock, pref: Option<&str>) -> Result<(GoToolKind, bool, DiagKind)> {
    match pref {
        Some("off") => Ok((GoToolKind::Go, true, DiagKind::None)),
        Some("vet") => Ok((GoToolKind::Go, false, DiagKind::Vet)),
        Some("staticcheck") => Ok((GoToolKind::Staticcheck, false, DiagKind::Staticcheck)),
        Some("golangci-lint") => Ok((GoToolKind::GolangciLint, false, DiagKind::Golangci)),
        Some("auto") | None => {
            if lock.go_pin_for("golangci-lint", HOST_TRIPLE).is_some() {
                Ok((GoToolKind::GolangciLint, false, DiagKind::Golangci))
            } else if lock.go_pin_for("staticcheck", HOST_TRIPLE).is_some() {
                Ok((GoToolKind::Staticcheck, false, DiagKind::Staticcheck))
            } else {
                Ok((GoToolKind::Go, false, DiagKind::Vet))
            }
        }
        Some(other) => Err(Error::usage(
            "eco.unsupported_flag",
            format!("unknown [go].linter {other:?}"),
        )),
    }
}

fn load_go_flags(host: &Host<'_>, worktree: &Path) -> Result<GoFlags> {
    let path = worktree.join("xqua.toml");
    let bytes = match host.fs.read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(GoFlags::default()),
        Err(err) => return Err(Error::from_io("go.mod_parse", err)),
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut flags = GoFlags::default();
    let mut in_go = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_go = line == "[go]";
            continue;
        }
        if !in_go || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "cgo" => flags.cgo = value == "true",
            "race" => flags.race = value == "true",
            "linter" => flags.linter = Some(unquote(value).to_string()),
            "projects" => flags.projects = quoted_list(value),
            _ => {}
        }
    }
    Ok(flags)
}

fn unquote(value: &str) -> &str {
    value.trim().trim_matches('"').trim_matches('\'')
}

fn quoted_list(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = value;
    while let Some(start) = rest.find('"') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('"') else {
            break;
        };
        out.push(rest[..end].to_string());
        rest = &rest[end + 1..];
    }
    out
}

struct LoadedMod {
    path: PathBuf,
    module: String,
    requires: Vec<xqua_eco_go::GoRequire>,
    replaces: Vec<xqua_eco_go::GoReplace>,
}

fn load_modules(
    host: &Host<'_>,
    worktree: &Path,
    options: &GoRunOptions,
    flags: &GoFlags,
) -> Result<(PathBuf, Vec<LoadedMod>, Vec<xqua_eco_go::GoReplace>)> {
    if let Some(manifest) = &options.manifest_path {
        let path = if manifest.is_absolute() {
            manifest.clone()
        } else {
            worktree.join(manifest)
        };
        let file = load_go_mod(host, &path)?;
        return Ok((
            path.clone(),
            vec![LoadedMod {
                path,
                module: file.module.as_str().to_string(),
                requires: file.requires,
                replaces: file.replaces,
            }],
            Vec::new(),
        ));
    }
    let work_path = worktree.join("go.work");
    if host.fs.metadata(&work_path).is_ok() {
        let work = load_go_work(host, &work_path)?;
        let mut modules = Vec::new();
        for use_path in &work.uses {
            let mod_path = mod_path_from_use(worktree, use_path);
            let file = load_go_mod(host, &mod_path)?;
            modules.push(LoadedMod {
                path: mod_path,
                module: file.module.as_str().to_string(),
                requires: file.requires,
                replaces: file.replaces,
            });
        }
        if modules.is_empty() {
            return Err(Error::operational(
                "eco.not_workspace",
                "go.work has no use directives",
            ));
        }
        let _ = flags;
        return Ok((work_path, modules, work.replaces));
    }
    if !flags.projects.is_empty() {
        let mut modules = Vec::new();
        let mut first = None;
        for project in &flags.projects {
            let mod_path = mod_path_from_use(worktree, project);
            let file = load_go_mod(host, &mod_path)?;
            if first.is_none() {
                first = Some(mod_path.clone());
            }
            modules.push(LoadedMod {
                path: mod_path,
                module: file.module.as_str().to_string(),
                requires: file.requires,
                replaces: file.replaces,
            });
        }
        return Ok((
            first.unwrap_or_else(|| worktree.join("go.mod")),
            modules,
            Vec::new(),
        ));
    }
    let path = worktree.join("go.mod");
    if host.fs.metadata(&path).is_err() {
        return Err(Error::operational(
            "eco.not_workspace",
            "no go.mod or go.work in the workspace",
        ));
    }
    let file = load_go_mod(host, &path)?;
    Ok((
        path.clone(),
        vec![LoadedMod {
            path,
            module: file.module.as_str().to_string(),
            requires: file.requires,
            replaces: file.replaces,
        }],
        Vec::new(),
    ))
}

fn mod_path_from_use(worktree: &Path, use_path: &str) -> PathBuf {
    let path = worktree.join(use_path);
    if path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "go.mod")
    {
        path
    } else {
        path.join("go.mod")
    }
}

fn load_sums(host: &Host<'_>, worktree: &Path, modules: &[LoadedMod]) -> Result<Vec<GoSumFile>> {
    let mut sums = Vec::new();
    let mut seen = BTreeSet::new();
    let mut paths = vec![worktree.join("go.sum"), worktree.join("go.work.sum")];
    for module in modules {
        if let Some(dir) = module.path.parent() {
            paths.push(dir.join("go.sum"));
        }
    }
    for path in paths {
        let key = norm_path(&path);
        if !seen.insert(key) || host.fs.metadata(&path).is_err() {
            continue;
        }
        sums.push(load_go_sum(host, &path, false)?);
    }
    Ok(sums)
}

fn select_modules(
    modules: &[LoadedMod],
    sums: &[GoSumFile],
    work_replaces: &[xqua_eco_go::GoReplace],
) -> Result<Vec<SelectedModule>> {
    let mut selected = Vec::new();
    let mut seen = BTreeSet::new();
    for module in modules {
        let targets = resolve_sum_targets(&module.requires, &module.replaces, work_replaces)?;
        for target in targets {
            if !seen.insert((target.module.clone(), target.version.clone())) {
                continue;
            }
            let _ = hash_of(sums, &target.module, &target.version, false)?;
            let _ = hash_of(sums, &target.module, &target.version, true)?;
            selected.push(SelectedModule {
                pkg_key: go_package_key(&target.module, &target.version),
                module: target.module,
                version: target.version,
            });
        }
    }
    selected.sort_by(|a, b| (&a.module, &a.version).cmp(&(&b.module, &b.version)));
    Ok(selected)
}

fn hash_of(sums: &[GoSumFile], module: &str, version: &str, is_go_mod: bool) -> Result<String> {
    for file in sums {
        if let Some(hash) = file.entries.iter().find_map(|entry| {
            (entry.module == module && entry.version == version && entry.is_go_mod == is_go_mod)
                .then_some(entry.hash.as_str())
        }) {
            return Ok(hash.to_string());
        }
    }
    let suffix = if is_go_mod { "/go.mod" } else { "" };
    Err(Error::operational(
        "go.sum_missing",
        format!("go.sum has no h1 entry for {module}@{version}{suffix}"),
    ))
}

fn collect_named(
    root: &Path,
    include_testdata: bool,
    pred: fn(&str) -> bool,
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries =
            std::fs::read_dir(&dir).map_err(|err| Error::from_io("go.materialize", err))?;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if path
                .symlink_metadata()
                .is_ok_and(|meta| meta.file_type().is_symlink())
            {
                continue;
            }
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                if skip_source_dir(&name) || (!include_testdata && name == "testdata") {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if pred(&name) {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(rel);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn collect_source_rels(
    host: &Host<'_>,
    root: &Path,
    dir: &Path,
    mode: GoMode,
    under_testdata: bool,
    out: &mut BTreeSet<String>,
) -> Result<()> {
    let entries = host
        .fs
        .read_dir(dir)
        .map_err(|err| Error::from_io("go.replay", err))?;
    for entry in entries {
        if skip_source_dir(&entry.name) {
            continue;
        }
        let path = dir.join(&entry.name);
        if host.fs.is_symlink(&path).unwrap_or(false) {
            continue;
        }
        if entry.is_dir {
            if entry.name == "testdata" && mode != GoMode::Test {
                continue;
            }
            collect_source_rels(
                host,
                root,
                &path,
                mode,
                under_testdata || entry.name == "testdata",
                out,
            )?;
            continue;
        }
        if under_testdata || is_go_source_name(&entry.name) {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel);
        }
    }
    Ok(())
}

fn add_embed(
    host: &Host<'_>,
    root: &Path,
    pkg_dir: &Path,
    pattern: &str,
    all: bool,
    out: &mut BTreeSet<String>,
) -> Result<()> {
    if pattern.is_empty()
        || pattern.contains("..")
        || pattern.starts_with('/')
        || pattern.starts_with('\\')
    {
        return Ok(());
    }
    if pattern.contains('*') {
        return expand_glob(host, root, pkg_dir, pattern, all, out);
    }
    let full = join_rel(pkg_dir, pattern);
    add_path_tree(host, root, &full, all, out)
}

fn expand_glob(
    host: &Host<'_>,
    root: &Path,
    pkg_dir: &Path,
    pattern: &str,
    all: bool,
    out: &mut BTreeSet<String>,
) -> Result<()> {
    let parts: Vec<&str> = pattern
        .split(['/', '\\'])
        .filter(|p| !p.is_empty())
        .collect();
    fn rec(
        host: &Host<'_>,
        root: &Path,
        dir: &Path,
        parts: &[&str],
        all: bool,
        out: &mut BTreeSet<String>,
    ) -> Result<()> {
        if parts.is_empty() {
            return add_path_tree(host, root, dir, all, out);
        }
        let entries = match host.fs.read_dir(dir) {
            Ok(entries) => entries,
            Err(_) => return Ok(()),
        };
        for entry in entries {
            if !glob_segment(parts[0], &entry.name) {
                continue;
            }
            if !all && (entry.name.starts_with('.') || entry.name.starts_with('_')) {
                continue;
            }
            let path = dir.join(&entry.name);
            if host.fs.is_symlink(&path).unwrap_or(false) {
                continue;
            }
            if parts.len() == 1 {
                add_path_tree(host, root, &path, all, out)?;
            } else if entry.is_dir {
                rec(host, root, &path, &parts[1..], all, out)?;
            }
        }
        Ok(())
    }
    rec(host, root, pkg_dir, &parts, all, out)
}

fn glob_segment(pattern: &str, name: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == name;
    }
    let mut rest = name;
    let bits: Vec<&str> = pattern.split('*').collect();
    if !rest.starts_with(bits[0]) {
        return false;
    }
    rest = &rest[bits[0].len()..];
    for (index, bit) in bits.iter().enumerate().skip(1) {
        if index + 1 == bits.len() {
            return rest.ends_with(bit);
        }
        let Some(found) = rest.find(bit) else {
            return false;
        };
        rest = &rest[found + bit.len()..];
    }
    true
}

fn add_path_tree(
    host: &Host<'_>,
    root: &Path,
    path: &Path,
    all: bool,
    out: &mut BTreeSet<String>,
) -> Result<()> {
    if host.fs.is_symlink(path).unwrap_or(false) {
        return Ok(());
    }
    let Ok(meta) = host.fs.metadata(path) else {
        return Ok(());
    };
    if !meta.is_dir {
        if let Ok(rel) = path.strip_prefix(root) {
            out.insert(rel.to_string_lossy().replace('\\', "/"));
        }
        return Ok(());
    }
    let entries = host
        .fs
        .read_dir(path)
        .map_err(|err| Error::from_io("go.replay", err))?;
    for entry in entries {
        if !all && (entry.name.starts_with('.') || entry.name.starts_with('_')) {
            continue;
        }
        if skip_source_dir(&entry.name) {
            continue;
        }
        add_path_tree(host, root, &path.join(&entry.name), all, out)?;
    }
    Ok(())
}

fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for part in rel.split(['/', '\\']) {
        if !part.is_empty() {
            out.push(part);
        }
    }
    out
}

fn skip_source_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "node_modules" | "target" | ".venv" | "venv" | "__pycache__"
    )
}

fn is_go_source_name(name: &str) -> bool {
    matches!(
        name,
        "go.mod"
            | "go.sum"
            | "go.work"
            | "go.work.sum"
            | "xqua.toml"
            | "staticcheck.conf"
            | ".golangci.yml"
            | ".golangci.yaml"
            | ".golangci.toml"
            | ".golangci.json"
    ) || matches!(
        ext_of(name),
        Some(
            ".go"
                | ".s"
                | ".S"
                | ".h"
                | ".hh"
                | ".hpp"
                | ".c"
                | ".cc"
                | ".cpp"
                | ".cxx"
                | ".syso"
                | ".proto"
        )
    )
}

fn ext_of(name: &str) -> Option<&str> {
    name.rfind('.').map(|idx| &name[idx..])
}

#[cfg(test)]
mod tests {
    use xqua_home::MapEnv;
    use xqua_os::try_lock_with;

    use super::*;

    #[test]
    fn go_build_key_is_64_hex() {
        let key = go_build_key(
            "check",
            "/ws",
            "go.mod",
            &"ab".repeat(32),
            "g",
            "t",
            "0",
            "linux",
            "amd64",
            "e",
        );
        assert!(is_hex64(&key));
        assert_ne!(
            key,
            go_build_key(
                "test",
                "/ws",
                "go.mod",
                &"ab".repeat(32),
                "g",
                "t",
                "0",
                "linux",
                "amd64",
                "e"
            )
        );
    }

    #[test]
    fn fmt_check_uses_list_and_write_uses_rewrite() {
        let scratch = Path::new("/tmp/scratch");
        let tool = Path::new("/tools/gofmt");
        let mut check = GoRunOptions::new(GoMode::Fmt, Path::new("/ws"));
        check.check = true;
        let files = vec!["main.go".to_string()];
        let argv = build_argv(
            &check,
            GoToolKind::Gofmt,
            DiagKind::None,
            tool,
            scratch,
            &files,
            false,
        );
        assert_eq!(argv.get(1).map(String::as_str), Some("-l"));
        assert!(!argv.iter().any(|arg| arg == "-w"));
        assert!(argv.iter().any(|arg| arg == "main.go"));
        let write = GoRunOptions::new(GoMode::Fmt, Path::new("/ws"));
        let argv = build_argv(
            &write,
            GoToolKind::Gofmt,
            DiagKind::None,
            tool,
            scratch,
            &files,
            false,
        );
        assert_eq!(argv.get(1).map(String::as_str), Some("-w"));
        assert!(!argv.iter().any(|arg| arg == "-l"));
        assert!(gofmt_check_failed("main.go\n"));
        assert!(!gofmt_check_failed("\n"));
    }

    #[test]
    fn hermetic_env_disables_network_and_sumdb() {
        let env = hermetic_env(
            Path::new("/tmp/scratch"),
            Path::new("/tmp/t"),
            Path::new("/home/cache"),
            Path::new("/tools/go"),
            "0",
            "linux",
            "amd64",
        );
        assert_eq!(env.get("GOPROXY").map(String::as_str), Some("off"));
        assert_eq!(env.get("GOSUMDB").map(String::as_str), Some("off"));
        assert_eq!(env.get("GOTOOLCHAIN").map(String::as_str), Some("local"));
        assert_eq!(env.get("GOENV").map(String::as_str), Some("off"));
        assert_eq!(env.get("CGO_ENABLED").map(String::as_str), Some("0"));
        assert_eq!(
            env.get("GOFLAGS").map(String::as_str),
            Some("-mod=readonly -buildvcs=false")
        );
        assert!(env.get("GOMODCACHE").is_some_and(|v| v.contains("cache")));
        assert!(env.get("GOCACHE").is_some_and(|v| v.ends_with("gocache")));
        assert!(env.get("GOPATH").is_some_and(|v| v.ends_with("gopath")));
        #[cfg(not(windows))]
        assert!(!env.contains_key("SystemRoot"));
    }

    #[test]
    fn source_digest_skips_testdata_until_test_or_embed() {
        let root = xqua_test_support::scratch("go-digest");
        let host = Host::real();
        std::fs::create_dir_all(root.join("testdata")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join("main.go"), b"package main\nfunc main() {}\n").unwrap();
        std::fs::write(root.join("testdata/a.txt"), b"one\n").unwrap();
        std::fs::write(root.join(".git/skip.go"), b"package skip\n").unwrap();
        let check = go_source_digest(&host, &root, GoMode::Check).expect("check");
        assert!(is_hex64(&check));
        std::fs::write(root.join("testdata/a.txt"), b"two\n").unwrap();
        assert_eq!(
            go_source_digest(&host, &root, GoMode::Check).expect("stable"),
            check
        );
        let test = go_source_digest(&host, &root, GoMode::Test).expect("test");
        assert_ne!(test, check);
        std::fs::write(root.join("testdata/a.txt"), b"three\n").unwrap();
        assert_ne!(
            go_source_digest(&host, &root, GoMode::Test).expect("changed"),
            test
        );
        std::fs::write(
            root.join("main.go"),
            b"package main\n\nimport _ \"embed\"\n\n//go:embed testdata/a.txt\nvar a string\nfunc main() {}\n",
        )
        .unwrap();
        let embedded = go_source_digest(&host, &root, GoMode::Check).expect("embed");
        std::fs::write(root.join("testdata/a.txt"), b"four\n").unwrap();
        assert_ne!(
            go_source_digest(&host, &root, GoMode::Check).expect("embed changed"),
            embedded
        );
    }

    #[test]
    fn replay_rejects_unverified_tests_and_bad_blobs() {
        let home_dir = xqua_test_support::scratch("go-replay-home");
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let cas = Cas::new(&home, &host);
        let work = xqua_test_support::scratch("go-replay-ws");
        let mut stamp = GoReplayStamp {
            exit: 0,
            tool_binary_hash: "aa".repeat(32),
            go_binary_hash: "bb".repeat(32),
            modcache_key: "cc".repeat(32),
            mode: "test".to_string(),
            cgo_enabled: "0".to_string(),
            goos: "linux".to_string(),
            goarch: "amd64".to_string(),
            sandbox_mode: "off".to_string(),
            read_patch_mode: "off".to_string(),
            argv: vec!["go".to_string(), "test".to_string()],
            manifest_rel: "go.mod".to_string(),
            worktree: norm_path(&work),
            source_digest: "dd".repeat(32),
            read_patch_status: "off".to_string(),
            read_patch_blob: String::new(),
        };
        let expected = stamp.clone();
        assert!(!go_stamp_replayable(
            &stamp,
            &cas,
            &work,
            &stamp.source_digest,
            &expected
        ));
        stamp.mode = "check".to_string();
        let mut expected = stamp.clone();
        assert!(go_stamp_replayable(
            &stamp,
            &cas,
            &work,
            &stamp.source_digest,
            &expected
        ));
        expected.source_digest = "ee".repeat(32);
        assert!(!go_stamp_replayable(
            &stamp,
            &cas,
            &work,
            &expected.source_digest,
            &expected
        ));
        assert!(!verify_stored_read_patch(&cas, &work, "not-a-blob"));
    }

    #[test]
    fn prepare_lock_order_is_21_then_23_then_26_and_cache_layout() {
        let home_dir = xqua_test_support::scratch("go-lock-home");
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        home.ensure_go_dirs(&host).expect("go dirs");
        let ws = xqua_test_support::scratch("go-lock-ws");
        std::fs::write(
            ws.join("go.mod"),
            "module example.com/demo\n\ngo 1.22.0\n\nrequire example.com/left v1.2.3\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("go.sum"),
            "example.com/left v1.2.3 h1:TjoAHzMBTq3LSRC/uB7o3W0tGGhoUfIEUG8Dx1s1hkY=\nexample.com/left v1.2.3/go.mod h1:tJ2YS1a8pyA3nrypRdbsq6Ias2I/0YUVbjNBUoLstcw=\n",
        )
        .unwrap();
        std::fs::write(ws.join("main.go"), b"package main\nfunc main() {}\n").unwrap();
        #[cfg(windows)]
        let (script, script_name, bin_name) = (
            "@echo off\r\nif \"%1\"==\"env\" (\r\necho go1.22.5\r\necho windows\r\necho amd64\r\nexit /b 0\r\n)\r\nif \"%1\"==\"version\" (\r\necho go version go1.22.5 windows/amd64\r\nexit /b 0\r\n)\r\nexit /b 0\r\n",
            "tool.cmd",
            "go.cmd",
        );
        #[cfg(not(windows))]
        let (script, script_name, bin_name) = (
            "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\nprintf 'go1.22.5\\nlinux\\namd64\\n'\nexit 0\nfi\nif [ \"$1\" = \"version\" ]; then\nprintf 'go version go1.22.5 linux/amd64\\n'\nexit 0\nfi\nexit 0\n",
            "tool.sh",
            "go",
        );
        let script_path = ws.join(script_name);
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
        let spec = GoToolchainSpec {
            tool: "go".to_string(),
            host: HOST_TRIPLE.to_string(),
            version: "1.22.5".to_string(),
            source: "path".to_string(),
            binary_hash: binary_hash.clone(),
        };
        let dir = xqua_eco_go::go_toolchain_dir(home.root(), &spec);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join(bin_name);
        std::fs::copy(&script_path, &dest).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&dest).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&dest, perms).unwrap();
        }
        lock.upsert_go(GoToolchainPin {
            tool: "go".to_string(),
            host: HOST_TRIPLE.to_string(),
            version: "1.22.5".to_string(),
            source: "path".to_string(),
            binary_hash,
        });
        std::fs::write(ws.join("xqua.lock"), lock.render()).unwrap();
        let pkg_key = go_package_key("example.com/left", "v1.2.3");
        let store = xqua_fetch::go_store_dir(&home, &pkg_key);
        let module_rel = xqua_fetch::go_module_dir_rel("example.com/left", "v1.2.3");
        let module_dir = store.join(&module_rel);
        std::fs::create_dir_all(&module_dir).unwrap();
        std::fs::write(module_dir.join("left.go"), b"package left\n").unwrap();
        for kind in ["ziphash", "mod", "info"] {
            let rel = xqua_fetch::go_download_cache_rel("example.com/left", "v1.2.3", kind);
            let path = store.join(&rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"meta\n").unwrap();
        }
        let record = xqua_fetch::GoPackageRecord {
            v: 1,
            pkg_key: pkg_key.clone(),
            module: "example.com/left".to_string(),
            version: "v1.2.3".to_string(),
            zip_hash: "h1:TjoAHzMBTq3LSRC/uB7o3W0tGGhoUfIEUG8Dx1s1hkY=".to_string(),
            mod_hash: "h1:tJ2YS1a8pyA3nrypRdbsq6Ias2I/0YUVbjNBUoLstcw=".to_string(),
            store_rel: format!("store/go/{pkg_key}"),
        };
        let record_path = xqua_fetch::go_record_path(&home, &pkg_key);
        std::fs::create_dir_all(record_path.parent().unwrap()).unwrap();
        std::fs::write(record_path, serde_json::to_vec(&record).unwrap()).unwrap();

        let mut options = GoRunOptions::new(GoMode::Check, &ws);
        options.sandbox = SandboxMode::Off;
        let cas = Cas::new(&home, &host);
        let prepared = prepare_go(&host, &home, &cas, &options).expect("prepare");
        assert!(is_hex64(prepared.buildkey()));
        assert!(is_hex64(prepared.modcache_key()));
        assert!(!prepared.sandbox_policy().network);
        assert_eq!(
            prepared.env().get("GOPROXY").map(String::as_str),
            Some("off")
        );
        assert_eq!(
            prepared.env().get("GOSUMDB").map(String::as_str),
            Some("off")
        );
        assert_eq!(prepared.argv().get(1).map(String::as_str), Some("vet"));
        let ziphash = prepared
            .modcache_dir()
            .join(xqua_fetch::go_download_cache_rel(
                "example.com/left",
                "v1.2.3",
                "ziphash",
            ));
        assert!(ziphash.is_file(), "offline ziphash {}", ziphash.display());
        assert!(
            prepared
                .modcache_dir()
                .join(&module_rel)
                .join("left.go")
                .is_file()
        );
        let store_lock = go_store_lock_path(&home, &pkg_key);
        let err = try_lock_with(host.fs, &store_lock, LockMode::Exclusive)
            .err()
            .expect("rank 26 still held");
        assert_eq!(err.code, "lock.order");
        let cache_key = prepared.modcache_key().to_string();
        drop(prepared);
        let cache_lock = go_modcache_lock_path(&home, &cache_key);
        let low = lock_with(
            host.fs,
            &cache_lock,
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
    fn remove_missing_path_is_ok() {
        let host = Host::real();
        let missing = xqua_test_support::scratch("go-rm").join("nope");
        remove_path_nofollow(&host, &missing, "go.materialize").expect("missing");
    }

    fn apply(old: &str, edit: &crate::SpanEdit) -> String {
        format!(
            "{}{}{}",
            &old[..edit.byte_start],
            edit.replacement,
            &old[edit.byte_end..]
        )
    }

    #[test]
    fn gofmt_diff_candidates_apply_hunks_and_reject_drift() {
        let dir = xqua_test_support::scratch("go-gofmt-diff");
        std::fs::create_dir_all(dir.join("pkg")).unwrap();
        let a_old = "package a\n\nfunc  f() {}\n--x\nvar  y = 1";
        let b_old = "package b\nvar  z = 2\n";
        std::fs::write(dir.join("a.go"), a_old).unwrap();
        std::fs::write(dir.join("pkg/b.go"), b_old).unwrap();
        std::fs::write(dir.join("c.go"), "package c\nvar  q = 3\n").unwrap();
        let diff = "diff a.go.orig a.go\n--- a.go.orig\n+++ a.go\n@@ -3,3 +3,2 @@\n\
                    -func  f() {}\n---x\n-var  y = 1\n\\ No newline at end of file\n\
                    +func f() {}\n+var y = 1\n\
                    diff -u pkg/b.go.orig pkg/b.go\n--- pkg/b.go.orig\t2026-01-01\n\
                    +++ pkg/b.go\t2026-01-01\n@@ -1,2 +1,2 @@\n package b\n-var  z = 2\n+var z = 2\n\
                    --- c.go.orig\n+++ c.go\n@@ -2,1 +2,1 @@\n-var  drifted = 3\n+var drifted = 3\n\
                    --- ../escape.go.orig\n+++ ../escape.go\n@@ -1,1 +1,1 @@\n-a\n+b\n";
        let host = Host::real();
        let got = gofmt_candidates(&host, &dir, diff);
        assert_eq!(got.len(), 4);
        assert_eq!(got[0].edits[0].file, "a.go");
        assert_eq!(
            apply(a_old, &got[0].edits[0]),
            "package a\n\nfunc f() {}\nvar y = 1\n"
        );
        assert_eq!(got[1].edits[0].file, "pkg/b.go");
        assert_eq!(apply(b_old, &got[1].edits[0]), "package b\nvar z = 2\n");
        for bad in &got[2..] {
            assert_eq!(bad.unsafe_reason, Some(crate::FixSkipReason::InvalidSpan));
        }
        let truncated = "+++ a.go\n@@ -3,3 +3,2 @@\n-func  f() {}\n";
        assert!(parse_gofmt_diff(truncated)[0].1.is_none());
    }

    #[test]
    fn gofmt_chunks_stay_under_argv_budget() {
        let files: Vec<String> = (0..2000)
            .map(|i| format!("pkg{i:04}/file_{i}.go"))
            .collect();
        let chunks = gofmt_chunks(&files);
        assert!(chunks.len() > 1);
        for chunk in &chunks {
            let bytes: usize = chunk.iter().map(|f| f.len() + 1).sum();
            assert!(GOFMT_ARGV_RESERVE + bytes <= GOFMT_ARGV_BUDGET);
        }
        assert_eq!(chunks.concat(), files);
        assert!(gofmt_chunks(&[]).is_empty());
    }

    #[test]
    fn go_test_failure_span_maps_suite_onto_module_dir() {
        let ws = Path::new("/ws");
        let mods = vec![
            ("example.com/app".to_string(), String::new()),
            ("example.com/app/tools".to_string(), "tools".to_string()),
        ];
        let span = |suite: &str, loc: &str| {
            go_failure_span(ws, &mods, suite, loc).map(|s| (s.file, s.line_start, s.col_start))
        };
        assert_eq!(
            span("example.com/app/internal/calc", "calc_test.go:14:5"),
            Some(("internal/calc/calc_test.go".to_string(), 14, 5))
        );
        assert_eq!(
            span("example.com/app", "main_test.go:3"),
            Some(("main_test.go".to_string(), 3, 1))
        );
        assert_eq!(
            span("example.com/app/tools/gen", "gen_test.go:9:2"),
            Some(("tools/gen/gen_test.go".to_string(), 9, 2))
        );
        assert_eq!(
            span("example.com/application", "x_test.go:1"),
            None,
            "module prefix must end on a path segment"
        );
        assert_eq!(
            span("other.org/x", "/ws/sub/x_test.go:2:1"),
            Some(("sub/x_test.go".to_string(), 2, 1))
        );
    }
}
