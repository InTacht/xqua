//! `xqua build|check|test|lint|clippy|rustc` (the native engine) and
//! `xqua build|check|test|lint|clippy|rustc --via cargo` (the temporary cargo bridge).
//!
//! The CLI resolves the session, checkout, and root, hands the bridge a plain
//! context, appends the events the bridge reports, runs the one cargo action
//! through the in-process scheduler, and seals one action evidence record.
//! Bridge actions never go through `xquad`: the vendor and build-dir locks
//! live in this process and the death pipe ties cargo's lifetime to it
//! (`ceiling: bridge runs are foreground only, revisit: build engine slice`).

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use clap::Args;
use serde_json::{Value, json};
use xqua_bridge::{BridgeArgs, BridgeContext, Note, Purpose};
use xqua_build::{
    ActionSpec, Budget, DirDigestResult, Mount, ReadPatch, ReadPatchVerification, ResultRecord,
    RunRequest, Scheduler, Sink, Stream, WarmFileHasher, hash_dir_listing, hash_regular_file_blob,
    tree_from_paths, verify_read_patch,
};
use xqua_cas::{
    BlobKey, Cas, TreeHash,
    hash::{hash, hex_encode},
};
use xqua_eco_js::{EcosystemFilter, EcosystemKind, discover_workspace};
use xqua_home::{DevCodegen, Home, IncrementalMode, TestSandboxMode};
use xqua_os::{Error, Host, ReadPatchMode, Result, SandboxMode};
use xqua_record::{
    Actor, CommandSpec, EventLog, EvidenceBody, EvidenceLog, Receipts, Subject, VerificationSummary,
};
use xqua_workspace::{CheckoutStore, REPO_MAY, RepoMay};

use crate::run::{
    CliSink, Context, actor_for, list_files, path_contains, resolve_context, seal_action,
    subject_for, validate_paths,
};

/// Help-only clap shape for the native build/check/test/lint/clippy
/// subcommands. `main` parses these argv itself so a literal `--` and every
/// forwarded flag reach the engine or cargo unchanged.
#[derive(Args, Debug)]
pub struct BridgeCliArgs {
    /// Session to run in; defaults to the session whose worktree contains the
    /// working directory.
    #[arg(long = "in")]
    pub input: Option<String>,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
    /// `cargo` runs the temporary bridge; without `--via` the native engine
    /// runs `build`, `check`, `test`, `lint`, `clippy`, and `rustc`.
    #[arg(long, value_name = "ENGINE")]
    pub via: Option<String>,
    /// Input verification mode: auto, require, or off.
    #[arg(long = "read-patch", value_name = "MODE")]
    pub read_patch: Option<String>,
    /// Compile workspace crates incrementally after repeated edits, in place of
    /// `[build] incremental`: auto or off. The results stay in this checkout.
    #[arg(long, value_name = "MODE")]
    pub incremental: Option<String>,
    /// Dev-only codegen backend (`llvm` or `cranelift`).
    #[arg(long = "dev-codegen", value_name = "BACKEND")]
    pub dev_codegen: Option<String>,
    /// Differential binary splicer mode (`off`, `auto`, or `require`).
    #[arg(long = "link-splice", value_name = "MODE")]
    pub link_splice: Option<String>,
    /// Capability profile declared under `[[capabilities.profiles]]` (`xqua test` only).
    #[arg(long = "capability-profile", value_name = "NAME")]
    pub capability_profile: Option<String>,
    /// OS sandbox of this run in place of `[build] sandbox`: auto, require, or
    /// off. For `test` it names the sandbox of the test binaries, which is off
    /// (trace) unless you turn it on; there it can strengthen the build but never
    /// weaken it.
    #[arg(long, value_name = "MODE")]
    pub sandbox: Option<String>,
    /// Explain why each rebuilt unit was stale and re-executed.
    #[arg(long = "why-rerun")]
    pub why_rerun: bool,
    /// Disable remote CAS for this invocation.
    #[arg(long = "no-remote")]
    pub no_remote: bool,
    /// Fail closed on any remote CAS error or unavailability.
    #[arg(long = "remote-require")]
    pub remote_require: bool,
    /// Arguments passed to cargo.
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "CARGO_ARG"
    )]
    pub cargo_args: Vec<String>,
}

/// A bridge invocation split from the process argv.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeCli {
    /// `xqua <sub> --via cargo ...` with the CLI's own flags removed.
    pub argv: Vec<String>,
    /// `--in`.
    pub input: Option<String>,
    /// `--json`.
    pub json: bool,
    /// `--lock-timeout` seconds, when given.
    pub lock_timeout: Option<u64>,
    /// `--affected` (valid on `xqua check`, `xqua lint`, `xqua clippy`, and `xqua test`).
    pub affected: bool,
    /// `--base <ref>` (valid with `--affected` only).
    pub base: Option<String>,
    /// Deferred usage error detected while splitting flags before `--`.
    pub parse_error: Option<(&'static str, String)>,
    /// `--read-patch <auto|require|off>` override.
    pub read_patch: Option<ReadPatchMode>,
    /// `--incremental <auto|off>` override.
    pub incremental: Option<IncrementalMode>,
    /// `--no-remote`.
    pub no_remote: bool,
    /// `--remote-require`.
    pub remote_require: bool,
    /// Explicit caller working directory override (used by `xqua mcp`).
    pub cwd: Option<PathBuf>,
    /// `--eco <auto|rust|js|python|go|all>`. `Auto` when omitted.
    pub eco: EcosystemFilter,
    /// `--sandbox <auto|require|off>` override. `test` also accepts `trace`.
    pub sandbox: Option<TestSandboxMode>,
    /// When true, `--affected` may auto-start `xquad`. MCP passes false.
    pub allow_daemon_auto_start: bool,
    /// `--no-failure-context` (`xqua test` only).
    pub no_failure_context: bool,
    /// `--context-budget-bytes <N>` (`xqua test` only, `1024..=32768`).
    pub context_budget_bytes: Option<usize>,
    /// The bound of a native run.
    pub ceiling: Option<xqua_engine::NativeCeiling>,
    /// Test granularity for `xqua test --affected`.
    pub granularity: Option<xqua_intel::TestGranularity>,
    /// `--dev-codegen <llvm|cranelift>` override.
    pub dev_codegen: Option<DevCodegen>,
    /// `--link-splice <off|auto|require>` override.
    pub link_splice: Option<xqua_home::LinkSplice>,
    /// `--capability-profile <NAME>` (`xqua test` only).
    pub capability_profile: Option<String>,
}

impl BridgeCli {
    /// The sandbox of JavaScript, Python, and Go tools, `configured` without
    /// `--sandbox` or with `trace`, which is about Rust test binaries only.
    fn tool_sandbox(&self, configured: SandboxMode) -> SandboxMode {
        let asked = self.sandbox.and_then(TestSandboxMode::os_mode);
        let mode = asked.unwrap_or(configured);
        self.ceiling.map_or(mode, |ceiling| ceiling.tighten(mode))
    }

    /// The one-shot failure-context budget for a failing `xqua test`, or
    /// `None` when the run is not a test or the caller disabled it.
    fn failure_budget(&self) -> Option<usize> {
        (self.argv.get(1).map(String::as_str) == Some("test") && !self.no_failure_context).then(
            || {
                self.context_budget_bytes
                    .unwrap_or(xqua_intel::DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES)
            },
        )
    }
}

/// True when `-q` or `--quiet` appears in `argv` before `--`.
pub fn is_quiet_argv(argv: &[String]) -> bool {
    for token in argv {
        if token == "--" {
            break;
        }
        if matches!(token.as_str(), "-q" | "--quiet") {
            return true;
        }
    }
    false
}

/// Recognize `xqua [--lock-timeout N] <build|check|test|lint|clippy|rustc> ...` before
/// clap sees it. `None` hands the argv to clap (any other command, `--help`,
/// or a non-UTF-8 argument).
pub fn split_argv(raw: &[OsString]) -> Option<BridgeCli> {
    split_argv_inner(raw, false)
}

/// `xqua run --eco python` and `xqua run --eco go` are engine commands, not the
/// scheduler action runner.
pub fn split_python_run(raw: &[OsString]) -> Option<BridgeCli> {
    let cli = split_argv_inner(raw, true)?;
    if cli.argv.get(1).map(String::as_str) == Some("run")
        && matches!(cli.eco, EcosystemFilter::Python | EcosystemFilter::Go)
    {
        Some(cli)
    } else {
        None
    }
}

fn split_argv_inner(raw: &[OsString], allow_run: bool) -> Option<BridgeCli> {
    let raw: Vec<String> = raw
        .iter()
        .map(|arg| arg.to_str().map(str::to_string))
        .collect::<Option<_>>()?;
    let mut lock_timeout = None;
    let mut index = 1;
    let take_timeout = |raw: &[String], index: &mut usize, out: &mut Option<u64>| -> Option<bool> {
        let token = &raw[*index];
        if token == "--lock-timeout" {
            *out = Some(raw.get(*index + 1)?.parse().ok()?);
            *index += 2;
            return Some(true);
        }
        if let Some(value) = token.strip_prefix("--lock-timeout=") {
            *out = Some(value.parse().ok()?);
            *index += 1;
            return Some(true);
        }
        Some(false)
    };
    while index < raw.len() && take_timeout(&raw, &mut index, &mut lock_timeout)? {}
    let sub = raw.get(index)?;
    if sub == "run" {
        if !allow_run {
            return None;
        }
    } else {
        xqua_bridge::Sub::parse(sub)?;
    }
    let mut argv = vec!["xqua".to_string(), sub.clone()];
    let mut input = None;
    let mut json = false;
    let mut affected = false;
    let mut base = None;
    let mut read_patch = None;
    let mut incremental = None;
    let mut dev_codegen = None;
    let mut link_splice = None;
    let mut capability_profile = None;
    let mut no_remote = false;
    let mut remote_require = false;
    let mut eco = EcosystemFilter::Auto;
    let mut sandbox = None;
    let mut granularity: Option<xqua_intel::TestGranularity> = None;
    let mut no_failure_context = false;
    let mut context_budget_bytes = None;
    let mut parse_error: Option<(&'static str, String)> = None;
    let mut seen_via = false;
    index += 1;
    while index < raw.len() {
        let token = raw[index].as_str();
        if token == "--" {
            break;
        }
        if !seen_via && matches!(token, "-h" | "--help") {
            return None;
        }
        if token == "--via" {
            seen_via = true;
            argv.push(token.to_string());
            if let Some(next) = raw.get(index + 1)
                && next != "--"
            {
                argv.push(next.clone());
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        if token.starts_with("--via=") {
            seen_via = true;
            argv.push(token.to_string());
            index += 1;
            continue;
        }
        if take_timeout(&raw, &mut index, &mut lock_timeout)? {
            continue;
        }
        if token == "--json" {
            json = true;
            index += 1;
        } else if token == "--in" {
            input = Some(raw.get(index + 1)?.clone());
            index += 2;
        } else if let Some(value) = token.strip_prefix("--in=") {
            input = Some(value.to_string());
            index += 1;
        } else if token == "--affected" {
            affected = true;
            index += 1;
        } else if token == "--base" {
            match raw.get(index + 1) {
                Some(next) if next != "--" && !next.is_empty() && !next.starts_with('-') => {
                    base = Some(next.clone());
                    index += 2;
                }
                _ => {
                    if parse_error.is_none() {
                        parse_error = Some((
                            "intel.bad_base_ref",
                            "--base requires a git ref value".to_string(),
                        ));
                    }
                    index += 1;
                }
            }
        } else if let Some(value) = token.strip_prefix("--base=") {
            if value.is_empty() {
                if parse_error.is_none() {
                    parse_error = Some((
                        "intel.bad_base_ref",
                        "--base requires a non-empty git ref".to_string(),
                    ));
                }
            } else {
                base = Some(value.to_string());
            }
            index += 1;
        } else if token == "--read-patch" {
            match raw.get(index + 1) {
                Some(next) if next != "--" => {
                    match ReadPatchMode::parse(next) {
                        Some(mode) => read_patch = Some(mode),
                        None if parse_error.is_none() => {
                            parse_error = Some((
                                "run.bad_read_patch",
                                "read-patch must be auto, require, or off".to_string(),
                            ));
                        }
                        None => {}
                    }
                    index += 2;
                }
                _ => {
                    if parse_error.is_none() {
                        parse_error = Some((
                            "run.bad_read_patch",
                            "--read-patch requires auto, require, or off".to_string(),
                        ));
                    }
                    index += 1;
                }
            }
        } else if let Some(value) = token.strip_prefix("--read-patch=") {
            match ReadPatchMode::parse(value) {
                Some(mode) => read_patch = Some(mode),
                None if parse_error.is_none() => {
                    parse_error = Some((
                        "run.bad_read_patch",
                        "read-patch must be auto, require, or off".to_string(),
                    ));
                }
                None => {}
            }
            index += 1;
        } else if token == "--incremental" || token.starts_with("--incremental=") {
            let value = match token.split_once('=') {
                Some((_, value)) => Some(value),
                None => {
                    let next = raw.get(index + 1).filter(|next| *next != "--");
                    index += usize::from(next.is_some());
                    next.map(String::as_str)
                }
            };
            index += 1;
            match value.and_then(IncrementalMode::parse) {
                Some(mode) => incremental = Some(mode),
                None if parse_error.is_none() => {
                    parse_error = Some((
                        "build.bad_incremental",
                        "incremental must be auto or off".to_string(),
                    ));
                }
                None => {}
            }
        } else if token == "--dev-codegen" || token.starts_with("--dev-codegen=") {
            let value = match token.split_once('=') {
                Some((_, value)) => Some(value),
                None => {
                    let next = raw.get(index + 1).filter(|next| *next != "--");
                    index += usize::from(next.is_some());
                    next.map(String::as_str)
                }
            };
            index += 1;
            match value.and_then(DevCodegen::parse) {
                Some(mode) => dev_codegen = Some(mode),
                None if parse_error.is_none() => {
                    parse_error = Some((
                        "build.bad_dev_codegen",
                        "dev-codegen must be llvm or cranelift".to_string(),
                    ));
                }
                None => {}
            }
        } else if token == "--link-splice" || token.starts_with("--link-splice=") {
            let value = match token.split_once('=') {
                Some((_, value)) => Some(value),
                None => {
                    let next = raw.get(index + 1).filter(|next| *next != "--");
                    index += usize::from(next.is_some());
                    next.map(String::as_str)
                }
            };
            index += 1;
            match value.and_then(xqua_home::LinkSplice::parse) {
                Some(mode) => link_splice = Some(mode),
                None if parse_error.is_none() => {
                    parse_error = Some((
                        "build.bad_link_splice",
                        "link-splice must be off, auto, or require".to_string(),
                    ));
                }
                None => {}
            }
        } else if token == "--granularity" || token.starts_with("--granularity=") {
            let value = match token.split_once('=') {
                Some((_, value)) => Some(value),
                None => {
                    let next = raw.get(index + 1).filter(|next| *next != "--");
                    index += usize::from(next.is_some());
                    next.map(String::as_str)
                }
            };
            index += 1;
            match value {
                Some("target") => granularity = Some(xqua_intel::TestGranularity::Target),
                Some("test") => granularity = Some(xqua_intel::TestGranularity::Test),
                _ if parse_error.is_none() => {
                    parse_error = Some((
                        "build.bad_arg",
                        "--granularity must be target or test".to_string(),
                    ));
                }
                _ => {}
            }
        } else if token == "--no-failure-context" {
            no_failure_context = true;
            index += 1;
        } else if token == "--context-budget-bytes" || token.starts_with("--context-budget-bytes=")
        {
            let value = match token.strip_prefix("--context-budget-bytes=") {
                Some(value) => {
                    index += 1;
                    Some(value)
                }
                None => match raw.get(index + 1) {
                    Some(next) if next != "--" => {
                        index += 2;
                        Some(next.as_str())
                    }
                    _ => {
                        index += 1;
                        None
                    }
                },
            };
            match value.and_then(|v| v.parse::<usize>().ok()).filter(|n| {
                (xqua_intel::MIN_FAILURE_CONTEXT_BUDGET_BYTES
                    ..=xqua_intel::MAX_FAILURE_CONTEXT_BUDGET_BYTES)
                    .contains(n)
            }) {
                Some(n) => context_budget_bytes = Some(n),
                None if parse_error.is_none() => {
                    parse_error = Some((
                        "test.bad_context_budget",
                        "context-budget-bytes must be an integer between 1024 and 32768"
                            .to_string(),
                    ));
                }
                None => {}
            }
        } else if token == "--capability-profile" || token.starts_with("--capability-profile=") {
            let value = match token.strip_prefix("--capability-profile=") {
                Some(value) => {
                    index += 1;
                    Some(value)
                }
                None => match raw.get(index + 1) {
                    Some(next) if next != "--" => {
                        index += 2;
                        Some(next.as_str())
                    }
                    _ => {
                        index += 1;
                        None
                    }
                },
            };
            match value.filter(|v| !v.is_empty()) {
                Some(v) => capability_profile = Some(v.to_string()),
                None if parse_error.is_none() => {
                    parse_error = Some((
                        "workspace.unknown_capability_profile",
                        "--capability-profile requires a profile name".to_string(),
                    ));
                }
                None => {}
            }
        } else if token == "--no-remote" {
            no_remote = true;
            index += 1;
        } else if token == "--remote-require" {
            remote_require = true;
            index += 1;
        } else if token == "--eco" {
            match raw.get(index + 1) {
                Some(next) if next != "--" => {
                    match parse_eco_filter(next) {
                        Some(value) => eco = value,
                        None if parse_error.is_none() => {
                            parse_error = Some((
                                "eco.unsupported_flag",
                                "eco must be auto, rust, js, python, go, or all".to_string(),
                            ));
                        }
                        None => {}
                    }
                    index += 2;
                }
                _ => {
                    if parse_error.is_none() {
                        parse_error = Some((
                            "eco.unsupported_flag",
                            "--eco requires auto, rust, js, python, go, or all".to_string(),
                        ));
                    }
                    index += 1;
                }
            }
        } else if let Some(value) = token.strip_prefix("--eco=") {
            match parse_eco_filter(value) {
                Some(parsed) => eco = parsed,
                None if parse_error.is_none() => {
                    parse_error = Some((
                        "eco.unsupported_flag",
                        "eco must be auto, rust, js, python, go, or all".to_string(),
                    ));
                }
                None => {}
            }
            index += 1;
        } else if token == "--sandbox" {
            match raw.get(index + 1) {
                Some(next) if next != "--" => {
                    match parse_sandbox(sub, next) {
                        Some(mode) => sandbox = Some(mode),
                        None if parse_error.is_none() => {
                            parse_error = Some((
                                "fmt.bad_sandbox",
                                format!("sandbox must be {}", sandbox_values(sub)),
                            ));
                        }
                        None => {}
                    }
                    index += 2;
                }
                _ => {
                    if parse_error.is_none() {
                        parse_error = Some((
                            "fmt.bad_sandbox",
                            format!("--sandbox requires {}", sandbox_values(sub)),
                        ));
                    }
                    index += 1;
                }
            }
        } else if let Some(value) = token.strip_prefix("--sandbox=") {
            match parse_sandbox(sub, value) {
                Some(mode) => sandbox = Some(mode),
                None if parse_error.is_none() => {
                    parse_error = Some((
                        "fmt.bad_sandbox",
                        format!("sandbox must be {}", sandbox_values(sub)),
                    ));
                }
                None => {}
            }
            index += 1;
        } else {
            argv.push(token.to_string());
            index += 1;
        }
    }
    argv.extend(raw[index..].iter().cloned());
    Some(BridgeCli {
        argv,
        input,
        json,
        lock_timeout,
        affected,
        base,
        parse_error,
        read_patch,
        incremental,
        no_remote,
        remote_require,
        cwd: None,
        eco,
        sandbox,
        allow_daemon_auto_start: true,
        no_failure_context,
        context_budget_bytes,
        ceiling: None,
        granularity,
        dev_codegen,
        link_splice,
        capability_profile,
    })
}

/// Only `test` has suites that can run without a sandbox and still be traced.
fn parse_sandbox(sub: &str, value: &str) -> Option<TestSandboxMode> {
    TestSandboxMode::parse(value).filter(|mode| sub == "test" || *mode != TestSandboxMode::Trace)
}

fn sandbox_values(sub: &str) -> &'static str {
    match sub {
        "test" => "auto, require, off, or trace",
        _ => "auto, require, or off",
    }
}

fn parse_eco_filter(value: &str) -> Option<EcosystemFilter> {
    EcosystemFilter::parse(value)
}

fn effective_cwd(cli: &BridgeCli) -> Result<PathBuf> {
    match &cli.cwd {
        Some(dir) => Ok(dir.clone()),
        None => std::env::current_dir().map_err(|e| Error::from_io("run.cwd", e)),
    }
}

/// What one bridge run produced.
pub struct BridgeDone {
    /// The cargo action as executed.
    pub spec: ActionSpec,
    /// Its result record.
    pub record: ResultRecord,
    /// The receipt value.
    pub receipt: Value,
    /// The receipt path.
    pub receipt_path: PathBuf,
    /// `conformance.vendor_write` when diagnosed.
    pub diagnosis: Option<String>,
}

fn append_notes(events: &EventLog<'_>, actor: &Actor, subject: &Subject, notes: Vec<Note>) {
    for note in notes {
        let _ = events.append(note.kind, actor.clone(), subject.clone(), note.data);
    }
}

pub(crate) fn canon_simplified(host: &Host<'_>, path: &Path) -> PathBuf {
    let canon = host
        .fs
        .canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf());
    xqua_os::simplify_windows_verbatim(canon)
}

/// Resolve session/checkout context, validating optional `--manifest-path`
/// against session containment and binding an enclosing session when called
/// from outside the worktree.
pub(crate) fn resolve_context_for_manifest(
    home: &Home,
    host: &Host<'_>,
    input: Option<&str>,
    cwd: &Path,
    manifest_path: Option<&Path>,
) -> Result<(Context, Option<PathBuf>)> {
    let ctx0 = resolve_context(home, host, input, cwd)?;
    let Some(raw) = manifest_path else {
        return Ok((ctx0, None));
    };
    let canon_mp = xqua_eco_rust::manifest::resolve_manifest_path(host, cwd, raw)?;
    if ctx0.session.is_some() {
        let worktree = canon_simplified(host, &ctx0.worktree);
        if !canon_mp.starts_with(&worktree) {
            return Err(Error::operational(
                "conformance.external_path_dependency",
                format!(
                    "manifest path {} is outside session worktree {}",
                    canon_mp.display(),
                    worktree.display()
                ),
            ));
        }
        return Ok((ctx0, Some(canon_mp)));
    }
    if input.is_none()
        && let Some(manifest_dir) = canon_mp.parent()
    {
        let ctx1 = resolve_context(home, host, None, manifest_dir)?;
        if ctx1.session.is_some() {
            return Ok((ctx1, Some(canon_mp)));
        }
    }
    Ok((ctx0, Some(canon_mp)))
}

/// The bridge root and checkout id when no session contains the working
/// directory: a registered checkout containing it, else the Cargo workspace
/// root with the fallback checkout id.
pub(crate) fn root_and_checkout(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    cwd: &Path,
) -> Result<(PathBuf, String)> {
    if context.session.is_some() {
        return Ok((
            canon_simplified(host, &context.worktree),
            context.checkout.clone(),
        ));
    }
    let cwd = canon_simplified(host, cwd);
    if let Ok(records) = CheckoutStore::new(home, host).list() {
        let mut best: Option<(PathBuf, String)> = None;
        for record in records {
            let path = canon_simplified(host, &record.path);
            if path_contains(host, &path, &cwd)
                && best.as_ref().is_none_or(|(current, _)| {
                    path.components().count() > current.components().count()
                })
            {
                best = Some((path, record.checkout_id));
            }
        }
        if let Some(found) = best {
            return Ok(found);
        }
    }
    let (root, _) = xqua_eco_rust::manifest::discover_root(host, Some(&cwd))?;
    let root = canon_simplified(host, &root);
    let checkout = xqua_bridge::fallback_checkout_id(&root);
    Ok((root, checkout))
}

/// Cargo's output under `--json`: stdout is reserved for the envelope, so
/// cargo's stdout (test output, `--message-format=json`) goes to stderr.
pub(crate) struct EnvelopeSink;

impl Sink for EnvelopeSink {
    fn data(&mut self, _stream: Stream, bytes: &[u8]) {
        let mut err = std::io::stderr();
        let _ = err.write_all(bytes);
        let _ = err.flush();
    }
}

/// The bridge or engine context: a gate always runs from the repository root
/// of the session worktree; a dev run from the working directory.
pub(crate) fn build_context(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    purpose: Purpose,
    cwd: &Path,
) -> Result<BridgeContext> {
    Ok(build_context_for_manifest(home, host, context, purpose, cwd, None)?.0)
}

/// Like [`build_context`], validating and anchoring at an optional `--manifest-path`.
pub(crate) fn verified_self_exe_path(host: &Host<'_>) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let exe = std::env::current_exe().ok()?;
        let canon = host.fs.canonicalize(&exe).ok()?;
        let self_meta = std::fs::metadata("/proc/self/exe").ok()?;
        let canon_meta = std::fs::metadata(&canon).ok()?;
        if (self_meta.dev(), self_meta.ino()) != (canon_meta.dev(), canon_meta.ino()) {
            return None;
        }
        Some(canon)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let exe = xqua_os::self_exe().program().ok()?;
        Some(
            host.fs
                .canonicalize(&exe)
                .map(xqua_os::simplify_windows_verbatim)
                .unwrap_or(exe),
        )
    }
}

pub(crate) fn build_context_for_manifest(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    purpose: Purpose,
    cwd: &Path,
    manifest_path: Option<&Path>,
) -> Result<(BridgeContext, Option<PathBuf>)> {
    let Some(raw_mp) = manifest_path else {
        let (root, checkout_id) = match purpose {
            // A gate always runs from the repository root of the session worktree.
            Purpose::Gate => (
                canon_simplified(host, &context.worktree),
                context.checkout.clone(),
            ),
            Purpose::Dev => root_and_checkout(home, host, context, cwd)?,
        };
        let cwd_rel = match purpose {
            Purpose::Gate => xqua_build::RelPath::parse(".")?,
            Purpose::Dev => {
                let cwd = canon_simplified(host, cwd);
                crate::run::relative_cwd(&root, &cwd, None)?
            }
        };
        return Ok((
            BridgeContext {
                root,
                cwd_rel,
                checkout_id,
                session: context.session.as_ref().map(|record| record.id.clone()),
                purpose,
            },
            None,
        ));
    };

    let base = if purpose == Purpose::Gate {
        &context.worktree
    } else {
        cwd
    };
    let canon_mp = xqua_eco_rust::manifest::resolve_manifest_path(host, base, raw_mp)?;
    let manifest_dir = canon_mp.parent().expect("Cargo.toml has parent");
    let (root, checkout_id, cwd_rel) = if context.session.is_some() || purpose == Purpose::Gate {
        let root = canon_simplified(host, &context.worktree);
        if !canon_mp.starts_with(&root) {
            return Err(Error::operational(
                "conformance.external_path_dependency",
                format!(
                    "manifest path {} is outside session worktree {}",
                    canon_mp.display(),
                    root.display()
                ),
            ));
        }
        let cwd_rel = if purpose == Purpose::Gate {
            xqua_build::RelPath::parse(".")?
        } else {
            let canon_cwd = canon_simplified(host, cwd);
            let anchor = if canon_cwd.starts_with(&root) {
                canon_cwd.as_path()
            } else {
                manifest_dir
            };
            crate::run::relative_cwd(&root, anchor, None)?
        };
        (root, context.checkout.clone(), cwd_rel)
    } else {
        let (root, checkout_id) = root_and_checkout(home, host, context, manifest_dir)?;
        let cwd_rel = crate::run::relative_cwd(&root, manifest_dir, None)?;
        (root, checkout_id, cwd_rel)
    };
    Ok((
        BridgeContext {
            root,
            cwd_rel,
            checkout_id,
            session: context.session.as_ref().map(|record| record.id.clone()),
            purpose,
        },
        Some(canon_mp),
    ))
}

/// Plan, collect, prepare, execute, and finish one bridge run. The caller
/// seals the action evidence. `inputs` is the gate's committed-HEAD tree; a
/// dev run hashes the worktree's file list like `xqua run`. With `json`,
/// cargo's stdout is written to stderr.
#[allow(clippy::too_many_arguments)]
pub fn execute_bridge(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    args: &BridgeArgs,
    purpose: Purpose,
    inputs: Option<BTreeMap<Mount, TreeHash>>,
    json: bool,
    sandbox_mode: xqua_os::SandboxMode,
    network: bool,
    cwd: &Path,
) -> Result<BridgeDone> {
    let ctx = build_context(home, host, context, purpose, cwd)?;
    let root = ctx.root.clone();
    let checkout_id = ctx.checkout_id.clone();
    let cas = Cas::new(home, host);
    let plan = xqua_bridge::plan_with_cwd(host, home, &cas, &ctx, args, cwd)?;
    // Cargo and the build scripts share one sandbox, so cargo cannot get write
    // access here without them.
    if let Some(withheld) = &plan.withheld_target_dir
        && sandbox_enforced(sandbox_mode, network)
    {
        return Err(Error::operational(
            "target_dir.untrusted_config",
            withheld.to_string(),
        ));
    }

    let actor = actor_for(context);
    let subject = subject_for(context);
    let events = EventLog::new(home, host);
    if plan.unpinned {
        let _ = events.append(
            "build.toolchain_unpinned",
            actor.clone(),
            subject.clone(),
            json!({"toolchain_id": plan.toolchain.identity.id, "root": plan.workspace_root}),
        );
    }
    events
        .append(
            "build.requested",
            actor.clone(),
            subject.clone(),
            json!({
                "sub": plan.sub.as_str(),
                "purpose": purpose.as_str(),
                "buildkey": plan.buildkey,
                "vendor_id": plan.vendor_id,
            }),
        )
        .map_err(|error| {
            Error::operational(
                "event.append_failed",
                format!("build aborted, requested event failed: {}", error.message),
            )
        })?;
    let failed = |error: Error| {
        let _ = events.append(
            "build.failed",
            actor.clone(),
            subject.clone(),
            json!({"code": error.code}),
        );
        error
    };
    let bridge_paths = (
        plan.workspace_root.clone(),
        plan.target_dir.clone(),
        plan.build_dir.clone(),
        plan.cargo_home.clone(),
        plan.vendor_dir.clone(),
        plan.toolchain.rustc.clone(),
    );
    let notes = xqua_bridge::preflight_gc(host, home, &cas, &plan).map_err(failed)?;
    append_notes(&events, &actor, &subject, notes);
    let mut prepared = xqua_bridge::prepare(host, home, &cas, plan).map_err(failed)?;
    append_notes(
        &events,
        &actor,
        &subject,
        std::mem::take(&mut prepared.notes),
    );

    let inputs = match inputs {
        Some(inputs) => inputs,
        None => {
            let files = list_files(home, host, &root);
            let rels = validate_paths(&files)?;
            let tree = tree_from_paths(host.fs, &cas, &root, &rels).map_err(failed)?;
            let mut inputs = BTreeMap::new();
            inputs.insert(Mount::parse("worktree")?, tree);
            inputs
        }
    };
    let spec = prepared.action_spec(inputs);
    let containment = (ctx.session.is_some() || purpose == Purpose::Gate).then_some(root.as_path());
    xqua_bridge::validate_target_dir_chain(containment, &bridge_paths.1, &bridge_paths.1, true)
        .map_err(failed)?;
    let setup = |error| Error::from_io("sandbox.setup_failed", error);
    for path in [&bridge_paths.0, &bridge_paths.2, &bridge_paths.3] {
        std::fs::create_dir_all(path).map_err(|error| {
            setup(std::io::Error::new(
                error.kind(),
                format!("{}: {error}", path.display()),
            ))
        })?;
    }
    let mut sandbox = bridge_sandbox(&bridge_paths, sandbox_mode, network);
    if purpose == Purpose::Gate && sandbox.mode != xqua_os::SandboxMode::Off {
        sandbox.ro_paths.extend(crate::run::sibling_worktrees(
            host,
            context,
            &context.worktree,
        ));
    }
    sandbox.hold(xqua_os::HeldDir::create(&bridge_paths.1).map_err(setup)?);
    sandbox.hold_path(&bridge_paths.0)?;
    xqua_bridge::validate_target_dir_chain(containment, &bridge_paths.1, &bridge_paths.1, true)
        .map_err(failed)?;
    let config = home.config(host)?;
    let mut scheduler = Scheduler::new(home, host, Budget::from_config(&config));
    if let Ok(exe) = std::env::current_exe() {
        scheduler = scheduler.with_supervisor(exe);
    }
    let session = ctx.session.clone().unwrap_or_else(|| "cli".to_string());
    let signals = crate::task::SignalBridge::if_installed();
    let outcome = scheduler
        .execute(RunRequest {
            spec: spec.clone(),
            workdir: root,
            session,
            checkout: checkout_id,
            no_cache: true,
            cancel: signals.as_ref().map(|(cancel, _)| cancel.clone()),
            slot_wait: xqua_build::SlotWait::Deadline,
            base_env: Default::default(),
            scratch: None,
            inherit: Vec::new(),
            sandbox: Some(sandbox),
            read_patch: ReadPatchMode::Off,
            read_patch_allowed_ro: Vec::new(),
            read_patch_root: None,
            crate_reads: None,
            staged_snapshots: None,
            looks: None,
            sink: if json {
                Box::new(EnvelopeSink)
            } else {
                Box::new(CliSink)
            },
        })
        .map_err(failed)?;
    let record = outcome.record().clone();
    let receipt = prepared.finish(host, home, &cas, &record).map_err(failed)?;
    // Cargo may have outlasted `--lock-timeout`; it bounds each wait.
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let events = EventLog::new(home, host);
    append_notes(&events, &actor, &subject, receipt.notes);
    if let Some(diagnosis) = &receipt.diagnosis {
        eprintln!(
            "error[{diagnosis}]: a vendored build script wrote into its read-only source directory; source-writing build scripts are unsupported with --via cargo"
        );
    }
    let exit = record.outcome.exit_code();
    if exit == 0 {
        events
            .append(
                "build.completed",
                actor,
                subject,
                json!({"key": record.key, "exit": exit, "receipt": receipt.path}),
            )
            .map_err(crate::output::event_after_change)?;
    } else {
        let _ = events.append(
            "build.failed",
            actor,
            subject,
            json!({
                "key": record.key,
                "exit": exit,
                "diagnosis": receipt.diagnosis,
                "receipt": receipt.path,
            }),
        );
    }
    Ok(BridgeDone {
        spec,
        record,
        receipt: receipt.value,
        receipt_path: receipt.path,
        diagnosis: receipt.diagnosis,
    })
}

/// Run `xqua <sub> --via cargo` for the developer and seal its action
/// evidence. Returns the envelope payload and the exit code.
pub fn run_bridge(home: &Home, host: &Host<'_>, cli: &BridgeCli) -> Result<(Value, i32)> {
    if let Some((code, msg)) = &cli.parse_error {
        return Err(Error::usage(*code, msg.clone()));
    }
    if cli.no_remote && cli.remote_require {
        return Err(Error::usage(
            "remote.conflicting_flags",
            "--no-remote cannot be combined with --remote-require",
        ));
    }
    let sub = cli.argv.get(1).map(String::as_str).unwrap_or("");
    if (cli.no_failure_context || cli.context_budget_bytes.is_some())
        && (sub != "test" || argv_has_via_cargo(&cli.argv))
    {
        return Err(Error::usage(
            "test.unsupported_context_flag",
            "--no-failure-context and --context-budget-bytes are only supported on native `xqua test`",
        ));
    }
    if cli.capability_profile.is_some() && (sub != "test" || argv_has_via_cargo(&cli.argv)) {
        return Err(Error::usage(
            "test.unsupported_capability_profile_flag",
            "--capability-profile is only supported on native `xqua test`",
        ));
    }
    if cli.affected && !matches!(sub, "check" | "lint" | "clippy" | "test") {
        return Err(Error::usage(
            "intel.unsupported_affected_subcommand",
            "--affected is only supported on `xqua check`, `xqua lint`, `xqua clippy`, and `xqua test`",
        ));
    }
    if cli.granularity.is_some() && sub != "test" {
        return Err(Error::usage(
            "build.bad_arg",
            "--granularity is only supported on `xqua test`",
        ));
    }
    if cli.granularity == Some(xqua_intel::TestGranularity::Test) && !cli.affected {
        return Err(Error::usage(
            "build.granularity_requires_affected",
            "--granularity test requires --affected",
        ));
    }
    if cli.base.is_some() && !cli.affected {
        return Err(Error::usage(
            "intel.base_requires_affected",
            "--base requires --affected",
        ));
    }
    let class = classify_eco(home, host, cli)?;
    if matches!(class, EcoClass::Js | EcoClass::Python | EcoClass::Go) {
        refuse_trace_without_rust(cli)?;
    }
    match class {
        EcoClass::Rust => {}
        EcoClass::Js => return run_js_bridge(home, host, cli),
        EcoClass::Python => return run_py_bridge(home, host, cli),
        EcoClass::Go => return run_go_bridge(home, host, cli),
        EcoClass::Polyglot => return run_polyglot_bridge(home, host, cli),
    }
    run_rust_bridge(home, host, cli, true)
}

/// `--sandbox trace` is about Rust tests. Alone, the others would ignore it.
fn refuse_trace_without_rust(cli: &BridgeCli) -> Result<()> {
    if cli.sandbox == Some(TestSandboxMode::Trace) {
        return Err(Error::operational(
            "fmt.bad_sandbox",
            "--sandbox trace works only for Rust tests; use auto, require, or off",
        ));
    }
    Ok(())
}

/// Run the Rust native engine or `--via cargo` bridge.
/// `seal` is false for the Rust phase of a polyglot run, which seals one merged record.
fn run_rust_bridge(
    home: &Home,
    host: &Host<'_>,
    cli: &BridgeCli,
    seal: bool,
) -> Result<(Value, i32)> {
    if let Some(mut engine) = xqua_engine::parse_engine_argv(&cli.argv)? {
        if let Some(mode) = cli.read_patch {
            engine.set_read_patch(mode);
        }
        if let Some(mode) = cli.incremental {
            engine.set_incremental(mode);
        }
        if let Some(mode) = cli.sandbox {
            engine.set_test_sandbox_override(mode);
        }
        if let Some(ceiling) = cli.ceiling {
            engine.set_ceiling(ceiling);
        }
        if let Some(mode) = cli.dev_codegen {
            engine.set_dev_codegen(mode, true);
        }
        if let Some(mode) = cli.link_splice {
            engine.set_link_splice(mode, true);
        }
        if engine.mode() == xqua_engine::Mode::Test {
            let cwd = effective_cwd(cli)?;
            let policy_dir_buf = engine
                .manifest_path()
                .and_then(|p| p.parent())
                .map(Path::to_path_buf);
            let policy_dir = policy_dir_buf.as_deref().unwrap_or(&cwd);
            let context = resolve_context(home, host, cli.input.as_deref(), &cwd)?;
            if let Some(profile) = crate::capabilities::resolve_runtime_capability_profile(
                home,
                host,
                Some(&context),
                policy_dir,
                cli.capability_profile.as_deref(),
            )? {
                engine.set_capability_profile(Some(profile));
            }
        }
        if engine.quarantine_list() || engine.quarantine_clear().is_some() {
            return run_quarantine_cmd(home, host, cli, &engine);
        }
        if cli.affected {
            return run_engine_affected(home, host, cli, &mut engine, seal);
        }
        return run_engine(home, host, cli, &engine, seal);
    }
    if cli.ceiling.is_some() {
        return Err(Error::operational(
            "native.flag_refused",
            "a sandboxed task or gate uses the native engine only",
        ));
    }
    let args = xqua_bridge::parse_bridge_argv(&cli.argv)?.ok_or_else(|| {
        Error::operational(
            "conformance.unsupported",
            "unsupported build invocation; use --via cargo or drop --via for the native engine",
        )
    })?;
    if cli.incremental.is_some() {
        return Err(Error::operational(
            "conformance.unsupported",
            "--incremental is for the native engine; cargo reads CARGO_INCREMENTAL",
        ));
    }
    // A cargo build dir does not record how its contents were confined, and
    // cargo builds and tests in one process, so one run cannot differ.
    let configured = home.config(host)?.build_sandbox;
    if let Some(mode) = cli.sandbox
        && mode != TestSandboxMode::from(configured)
    {
        return Err(Error::operational(
            "conformance.unsupported",
            format!(
                "--via cargo runs under `[build] sandbox` (now {}) and does not accept --sandbox {}; change that setting or drop --via cargo",
                configured.as_str(),
                mode.as_str()
            ),
        ));
    }
    if cli.affected {
        return run_bridge_affected(home, host, cli, &args);
    }
    let cwd = effective_cwd(cli)?;
    let context = resolve_context(home, host, cli.input.as_deref(), &cwd)?;
    let done = execute_bridge(
        home,
        host,
        &context,
        &args,
        Purpose::Dev,
        None,
        cli.json,
        configured,
        false,
        &cwd,
    )?;
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let actor = actor_for(&context);
    let subject = subject_for(&context);
    let evidence = seal_action(
        home,
        host,
        &actor,
        &subject,
        &done.spec,
        &done.record,
        false,
    )?;
    let exit = done.record.outcome.exit_code();
    let data = json!({
        "key": done.record.key,
        "replayed": false,
        "state": done.record.outcome.as_str(),
        "exit": exit,
        "stdout_blob": done.record.stdout_blob,
        "stderr_blob": done.record.stderr_blob,
        "stdout_truncated": done.record.stdout_truncated,
        "stderr_truncated": done.record.stderr_truncated,
        "session": done.record.session,
        "checkout": done.record.checkout,
        "evidence": evidence,
        "receipt": done.receipt,
        "receipt_path": done.receipt_path,
        "buildkey": done.receipt.get("buildkey"),
        "vendor_id": done.receipt.get("vendor_id"),
        "diagnosis": done.diagnosis,
    });
    Ok((data, exit))
}

enum EcoClass {
    Rust,
    Js,
    Python,
    Go,
    Polyglot,
}

fn classify_eco(home: &Home, host: &Host<'_>, cli: &BridgeCli) -> Result<EcoClass> {
    let sub = cli.argv.get(1).map(String::as_str).unwrap_or("");
    let cwd = effective_cwd(cli)?;
    let manifest = argv_flag_path(&cli.argv, "--manifest-path");
    let context = resolve_context(home, host, cli.input.as_deref(), &cwd)?;
    let ceiling = context.session.as_ref().map(|_| context.worktree.clone());
    let detected = match discover_workspace(host, &cwd, ceiling.as_deref(), manifest.as_deref()) {
        Ok(found) => found,
        Err(err)
            if err.code == "eco.not_workspace"
                && matches!(cli.eco, EcosystemFilter::Auto | EcosystemFilter::Rust) =>
        {
            return Ok(EcoClass::Rust);
        }
        Err(err) => return Err(err),
    };
    crate::native::require_inside(host, "the workspace root", &detected.root)?;
    if sub == "rustc" {
        if cli.eco == EcosystemFilter::Js
            || cli.eco == EcosystemFilter::Python
            || cli.eco == EcosystemFilter::Go
            || detected.kind == EcosystemKind::Js
            || detected.kind == EcosystemKind::Python
            || detected.kind == EcosystemKind::Go
        {
            return Err(Error::usage(
                "eco.unsupported_flag",
                "xqua rustc is not supported on a JavaScript/TypeScript, Python, or Go target",
            ));
        }
        return Ok(EcoClass::Rust);
    }
    let via_cargo = argv_has_via_cargo(&cli.argv);
    if via_cargo
        && (cli.eco == EcosystemFilter::Js
            || cli.eco == EcosystemFilter::Python
            || cli.eco == EcosystemFilter::Go
            || detected.kind == EcosystemKind::Js
            || detected.kind == EcosystemKind::Python
            || detected.kind == EcosystemKind::Go)
    {
        return Err(Error::usage(
            "eco.unsupported_flag",
            "--via cargo is not supported on a JavaScript/TypeScript, Python, or Go target",
        ));
    }
    xqua_eco_js::detect::check_py_lock_supported(&detected)?;
    xqua_eco_js::detect::check_go_lock_supported(&detected)?;
    match cli.eco {
        EcosystemFilter::Rust => {
            if detected.kind == EcosystemKind::Js {
                return Err(Error::operational(
                    "eco.not_workspace",
                    "workspace is JavaScript/TypeScript only",
                ));
            }
            if detected.kind == EcosystemKind::Python {
                return Err(Error::operational(
                    "eco.not_workspace",
                    "workspace is Python only",
                ));
            }
            if detected.kind == EcosystemKind::Go {
                return Err(Error::operational(
                    "eco.not_workspace",
                    "workspace is Go only",
                ));
            }
            Ok(EcoClass::Rust)
        }
        EcosystemFilter::Js => {
            if detected.js_manifest.is_none()
                && detected.js_lock.is_none()
                && detected.tsconfigs.is_empty()
            {
                return Err(Error::operational(
                    "eco.not_workspace",
                    "workspace has no package.json or tsconfig.json",
                ));
            }
            Ok(EcoClass::Js)
        }
        EcosystemFilter::Python => {
            if !workspace_has_python(&detected) {
                return Err(Error::operational(
                    "eco.not_workspace",
                    "workspace has no pyproject.toml, uv.lock, or pylock.toml",
                ));
            }
            Ok(EcoClass::Python)
        }
        EcosystemFilter::Go => {
            if !workspace_has_go(&detected) {
                return Err(Error::operational(
                    "eco.not_workspace",
                    "workspace has no go.mod or go.work",
                ));
            }
            Ok(EcoClass::Go)
        }
        EcosystemFilter::Auto | EcosystemFilter::All => match detected.kind {
            EcosystemKind::Rust => Ok(EcoClass::Rust),
            EcosystemKind::Js => Ok(EcoClass::Js),
            EcosystemKind::Python => Ok(EcoClass::Python),
            EcosystemKind::Go => Ok(EcoClass::Go),
            EcosystemKind::Polyglot => {
                if manifest_selects_go(manifest.as_deref()) {
                    Ok(EcoClass::Go)
                } else if manifest_selects_py(manifest.as_deref()) {
                    Ok(EcoClass::Python)
                } else if manifest_selects_js(manifest.as_deref()) {
                    Ok(EcoClass::Js)
                } else if manifest_selects_rust(manifest.as_deref()) || via_cargo {
                    Ok(EcoClass::Rust)
                } else {
                    Ok(EcoClass::Polyglot)
                }
            }
        },
    }
}

pub(crate) fn workspace_has_go(detected: &xqua_eco_js::DetectedWorkspace) -> bool {
    detected.go_mod.is_some()
        || detected.go_work.is_some()
        || detected.go_sum.is_some()
        || detected.go_work_sum.is_some()
        || !detected.go_modules.is_empty()
        || !detected.unsupported_go_locks.is_empty()
}

pub(crate) fn workspace_has_python(detected: &xqua_eco_js::DetectedWorkspace) -> bool {
    detected.py_manifest.is_some()
        || detected.py_lock.is_some()
        || !detected.py_projects.is_empty()
        || !detected.unsupported_py_locks.is_empty()
}

pub(crate) fn manifest_selects_js(path: Option<&Path>) -> bool {
    let Some(path) = path else {
        return false;
    };
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    name == "package.json" || name == "tsconfig.json" || name.starts_with("tsconfig.")
}

pub(crate) fn manifest_selects_rust(path: Option<&Path>) -> bool {
    path.and_then(|p| p.file_name()).and_then(|s| s.to_str()) == Some("Cargo.toml")
}

pub(crate) fn manifest_selects_go(path: Option<&Path>) -> bool {
    let Some(name) = path.and_then(|p| p.file_name()).and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(name, "go.mod" | "go.work" | "go.sum" | "go.work.sum")
}

pub(crate) fn manifest_selects_py(path: Option<&Path>) -> bool {
    let Some(name) = path.and_then(|p| p.file_name()).and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(name, "pyproject.toml" | "uv.lock" | "pylock.toml")
}

fn argv_has_via_cargo(argv: &[String]) -> bool {
    let mut index = 0;
    while index < argv.len() {
        if argv[index] == "--" {
            break;
        }
        if argv[index] == "--via" {
            return argv.get(index + 1).map(String::as_str) == Some("cargo");
        }
        if argv[index] == "--via=cargo" {
            return true;
        }
        index += 1;
    }
    false
}

fn argv_flag_value(argv: &[String], flag: &str) -> Option<String> {
    argv.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
}

struct JsReplayIdentity<'a> {
    tool_binary_hash: &'a str,
    nm_key: &'a str,
    mode: &'a str,
    sandbox_mode: &'a str,
    read_patch_mode: &'a str,
    extra_args: &'a Value,
    tsconfig_rel: &'a str,
    worktree: &'a str,
    source_digest: &'a str,
}

fn js_stamp_replayable(
    cas: &Cas<'_>,
    worktree: &Path,
    stamp: &Value,
    identity: &JsReplayIdentity<'_>,
) -> bool {
    if stamp.get("exit").and_then(|v| v.as_i64()) != Some(0) {
        return false;
    }
    let same = stamp.get("tool_binary_hash").and_then(|v| v.as_str())
        == Some(identity.tool_binary_hash)
        && stamp.get("nm_key").and_then(|v| v.as_str()) == Some(identity.nm_key)
        && stamp.get("mode").and_then(|v| v.as_str()) == Some(identity.mode)
        && stamp.get("sandbox_mode").and_then(|v| v.as_str()) == Some(identity.sandbox_mode)
        && stamp.get("read_patch_mode").and_then(|v| v.as_str()) == Some(identity.read_patch_mode)
        && stamp.get("extra_args") == Some(identity.extra_args)
        && stamp.get("tsconfig_rel").and_then(|v| v.as_str()) == Some(identity.tsconfig_rel)
        && stamp.get("worktree").and_then(|v| v.as_str()) == Some(identity.worktree)
        && stamp.get("source_digest").and_then(|v| v.as_str()) == Some(identity.source_digest);
    if !same || identity.source_digest.is_empty() {
        return false;
    }
    let status = stamp
        .get("read_patch_status")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if status == "verified" {
        let blob = stamp
            .get("read_patch_blob")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        return !blob.is_empty() && verify_stored_read_patch(cas, worktree, blob);
    }
    true
}

fn verify_stored_read_patch(cas: &Cas<'_>, worktree: &Path, blob: &str) -> bool {
    let Ok(key) = BlobKey::parse(blob) else {
        return false;
    };
    let Ok(bytes) = cas.get_blob(&key) else {
        return false;
    };
    let Ok(patch) = serde_json::from_slice::<ReadPatch>(&bytes) else {
        return false;
    };
    matches!(
        verify_read_patch(worktree, &patch, &mut hash_regular_file_blob, &mut |path| {
            match hash_dir_listing(path) {
                Ok(DirDigestResult::Digest(digest)) => Ok(Some(digest)),
                Ok(DirDigestResult::Truncated) => Ok(None),
                Err(err) => Err(err),
            }
        },),
        Ok(ReadPatchVerification::Fresh)
    )
}

fn js_source_digest(host: &Host<'_>, root: &Path) -> Result<String> {
    let mut rels = Vec::new();
    collect_js_sources(host, root, root, &mut rels)?;
    rels.sort();
    let mut chunks = Vec::with_capacity(rels.len());
    for rel in &rels {
        let bytes = host
            .fs
            .read(&root.join(rel))
            .map_err(|e| Error::from_io("js.replay", e))?;
        let mut chunk = Vec::with_capacity(rel.len() + 1 + bytes.len());
        chunk.extend_from_slice(rel.as_bytes());
        chunk.push(0);
        chunk.extend_from_slice(&bytes);
        chunks.push(chunk);
    }
    let fields: Vec<&[u8]> = chunks.iter().map(|chunk| chunk.as_slice()).collect();
    Ok(hex_encode(&hash("xqua/js-source/v1", &fields)))
}

fn collect_js_sources(
    host: &Host<'_>,
    root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
) -> Result<()> {
    let entries = host
        .fs
        .read_dir(dir)
        .map_err(|e| Error::from_io("js.replay", e))?;
    for entry in entries {
        if entry.name == "node_modules" || entry.name == ".git" || entry.name == "target" {
            continue;
        }
        let path = dir.join(&entry.name);
        let linked = host.fs.is_symlink(&path).unwrap_or(false);
        if entry.is_dir && !linked {
            collect_js_sources(host, root, &path, out)?;
            continue;
        }
        if is_js_source_name(&entry.name) {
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

fn is_js_source_name(name: &str) -> bool {
    let ext = name.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
    matches!(
        ext,
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "json"
    )
}

fn argv_flag_path(argv: &[String], flag: &str) -> Option<PathBuf> {
    let mut index = 0;
    let attached = format!("{flag}=");
    while index < argv.len() {
        if argv[index] == "--" {
            break;
        }
        if argv[index] == flag {
            return argv.get(index + 1).map(PathBuf::from);
        }
        if let Some(value) = argv[index].strip_prefix(&attached) {
            return Some(PathBuf::from(value));
        }
        index += 1;
    }
    None
}

fn js_mode_from_sub(sub: &str) -> Result<xqua_engine::js::JsMode> {
    match sub {
        "check" => Ok(xqua_engine::js::JsMode::Check),
        "build" => Ok(xqua_engine::js::JsMode::Build),
        "test" => Ok(xqua_engine::js::JsMode::Test),
        "lint" | "clippy" => Ok(xqua_engine::js::JsMode::Lint),
        "rustc" => Err(Error::usage(
            "eco.unsupported_flag",
            "xqua rustc is not supported on a JavaScript/TypeScript target",
        )),
        other => Err(Error::usage(
            "eco.unsupported_flag",
            format!("`{other}` is not a JavaScript/TypeScript build command"),
        )),
    }
}

fn run_polyglot_bridge(home: &Home, host: &Host<'_>, cli: &BridgeCli) -> Result<(Value, i32)> {
    let cwd = effective_cwd(cli)?;
    let manifest = argv_flag_path(&cli.argv, "--manifest-path");
    let context = resolve_context(home, host, cli.input.as_deref(), &cwd)?;
    let ceiling = context.session.as_ref().map(|_| context.worktree.clone());
    let detected = discover_workspace(host, &cwd, ceiling.as_deref(), manifest.as_deref())?;
    let has_rust = detected.cargo_manifest.is_some();
    let has_js = detected.js_manifest.is_some()
        || detected.js_lock.is_some()
        || !detected.tsconfigs.is_empty();
    let has_py = detected.auto_py && workspace_has_python(&detected);
    let has_go = detected.auto_go && workspace_has_go(&detected);
    if !has_rust {
        refuse_trace_without_rust(cli)?;
    }
    let mut exit = 0i32;
    let mut rust_data = Value::Null;
    let mut rust_exit = 0i32;
    let mut js_data = Value::Null;
    let mut js_exit = 0i32;
    let mut py_data = Value::Null;
    let mut py_exit = 0i32;
    let mut go_data = Value::Null;
    let mut go_exit = 0i32;
    let mut diagnostics = Vec::new();
    let mut tests = Vec::new();
    let mut artifacts = Vec::new();
    if has_rust {
        let (data, code) = run_rust_bridge(home, host, cli, false)?;
        rust_exit = code;
        if exit == 0 {
            exit = code;
        }
        diagnostics.push(data.get("diagnostics").cloned().unwrap_or(Value::Null));
        tests.push(data.get("tests").cloned().unwrap_or(Value::Null));
        artifacts.push(data.get("artifacts").cloned().unwrap_or(Value::Null));
        rust_data = data;
    }
    if has_js {
        let (data, code) = run_js_bridge_inner(home, host, cli, false)?;
        js_exit = code;
        if exit == 0 {
            exit = code;
        }
        diagnostics.push(data.get("diagnostics").cloned().unwrap_or(Value::Null));
        tests.push(data.get("tests").cloned().unwrap_or(Value::Null));
        artifacts.push(data.get("artifacts").cloned().unwrap_or(Value::Null));
        js_data = data;
    }
    if has_py {
        let (data, code) = run_py_bridge_inner(home, host, cli, false)?;
        py_exit = code;
        if exit == 0 {
            exit = code;
        }
        diagnostics.push(data.get("diagnostics").cloned().unwrap_or(Value::Null));
        tests.push(data.get("tests").cloned().unwrap_or(Value::Null));
        artifacts.push(data.get("artifacts").cloned().unwrap_or(Value::Null));
        py_data = data;
    }
    if has_go {
        let (data, code) = run_go_bridge_inner(home, host, cli, false)?;
        go_exit = code;
        if exit == 0 {
            exit = code;
        }
        diagnostics.push(data.get("diagnostics").cloned().unwrap_or(Value::Null));
        tests.push(data.get("tests").cloned().unwrap_or(Value::Null));
        artifacts.push(data.get("artifacts").cloned().unwrap_or(Value::Null));
        go_data = data;
    }
    let failure_context = failure_context_for(
        home,
        host,
        cli.failure_budget(),
        exit,
        cli.json,
        &detected.root,
        |ws_root| {
            let canon = |dir: &Path| canon_simplified(host, dir);
            let mut seeds = Vec::new();
            if let Some(dir) = detected.cargo_manifest.as_deref().and_then(Path::parent)
                && let Ok((rust_root, _)) = xqua_eco_rust::manifest::discover_root(host, Some(dir))
            {
                seeds.extend(value_failure_seeds(
                    rust_data.get("diagnostics"),
                    &canon(&rust_root),
                    ws_root,
                ));
            }
            if has_js {
                let js_dir = detected
                    .js_manifest
                    .as_deref()
                    .and_then(Path::parent)
                    .unwrap_or(detected.root.as_path());
                seeds.extend(value_failure_seeds(
                    js_data.get("diagnostics"),
                    &canon(js_dir),
                    ws_root,
                ));
            }
            for data in [&py_data, &go_data] {
                if let Some(worktree) = data.get("worktree").and_then(Value::as_str) {
                    seeds.extend(value_failure_seeds(
                        data.get("diagnostics"),
                        Path::new(worktree),
                        ws_root,
                    ));
                }
            }
            seeds
        },
    );
    let started = host.clock.wall_ms();
    let diagnostics = Value::Array(diagnostics);
    let tests = Value::Array(tests);
    let artifacts = Value::Array(artifacts);
    let mut phase = serde_json::Map::new();
    phase.insert("ecosystem".to_string(), json!("polyglot"));
    phase.insert("diagnostics".to_string(), diagnostics.clone());
    phase.insert("tests".to_string(), tests.clone());
    phase.insert("artifacts".to_string(), artifacts.clone());
    if has_rust {
        phase.insert(
            "rust".to_string(),
            json!({
                "exit": rust_exit,
                "evidence": rust_data.get("evidence").cloned().unwrap_or(Value::Null),
                "state": rust_data.get("state").cloned().unwrap_or(Value::Null),
            }),
        );
    }
    if has_js {
        phase.insert(
            "js".to_string(),
            json!({
                "exit": js_exit,
                "buildkey": js_data.get("buildkey").cloned().unwrap_or(Value::Null),
                "nm_key": js_data.get("nm_key").cloned().unwrap_or(Value::Null),
                "network": false,
            }),
        );
    }
    if has_py {
        phase.insert(
            "python".to_string(),
            json!({
                "exit": py_exit,
                "buildkey": py_data.get("buildkey").cloned().unwrap_or(Value::Null),
                "env_key": py_data.get("env_key").cloned().unwrap_or(Value::Null),
                "network": false,
            }),
        );
    }
    if has_go {
        phase.insert(
            "go".to_string(),
            json!({
                "exit": go_exit,
                "buildkey": go_data.get("buildkey").cloned().unwrap_or(Value::Null),
                "modcache_key": go_data.get("modcache_key").cloned().unwrap_or(Value::Null),
                "network": false,
            }),
        );
    }
    if let Some(report) = &failure_context {
        phase.insert("failure_context".to_string(), json!(report));
    }
    let body = xqua_record::EvidenceBody {
        v: 1,
        kind: "action".to_string(),
        actor: actor_for(&context),
        subject: subject_for(&context),
        command: xqua_record::CommandSpec {
            tool: "xqua".to_string(),
            argv: cli.argv.clone(),
            cwd: ".".to_string(),
        },
        inputs: json!({}),
        outputs: json!([]),
        exit,
        started_at: started,
        ended_at: host.clock.wall_ms(),
        body: Value::Object(phase),
        proof: None,
    };
    let evidence = xqua_record::EvidenceLog::new(home, host).append(body)?.id;
    let mut data = serde_json::Map::new();
    data.insert("ecosystem".to_string(), json!("polyglot"));
    data.insert("exit".to_string(), json!(exit));
    data.insert("evidence".to_string(), json!(evidence));
    data.insert("diagnostics".to_string(), diagnostics);
    data.insert("tests".to_string(), tests);
    data.insert("artifacts".to_string(), artifacts);
    if let Some(report) = failure_context {
        data.insert("failure_context".to_string(), json!(report));
    }
    let parts: Vec<&Value> = [
        (has_rust, &rust_data),
        (has_js, &js_data),
        (has_py, &py_data),
        (has_go, &go_data),
    ]
    .into_iter()
    .filter_map(|(present, part)| present.then_some(part))
    .collect();
    if let Some(first) = parts.first()
        && parts.iter().all(|part| part["affected_empty"] == true)
    {
        data.insert("affected_empty".to_string(), json!(true));
        data.insert("changed_files".to_string(), first["changed_files"].clone());
    }
    if has_rust {
        data.insert("rust".to_string(), rust_data);
    }
    if has_js {
        data.insert("js".to_string(), js_data);
    }
    if has_py {
        data.insert("python".to_string(), py_data);
    }
    if has_go {
        data.insert("go".to_string(), go_data);
    }
    Ok((Value::Object(data), exit))
}

fn run_js_bridge(home: &Home, host: &Host<'_>, cli: &BridgeCli) -> Result<(Value, i32)> {
    run_js_bridge_inner(home, host, cli, true)
}

fn run_js_bridge_inner(
    home: &Home,
    host: &Host<'_>,
    cli: &BridgeCli,
    seal: bool,
) -> Result<(Value, i32)> {
    if argv_has_via_cargo(&cli.argv) {
        return Err(Error::usage(
            "eco.unsupported_flag",
            "--via cargo is not supported on a JavaScript/TypeScript target",
        ));
    }
    let sub = cli.argv.get(1).map(String::as_str).unwrap_or("");
    let mode = js_mode_from_sub(sub)?;
    let cwd = effective_cwd(cli)?;
    let manifest = argv_flag_path(&cli.argv, "--manifest-path");
    let context = resolve_context(home, host, cli.input.as_deref(), &cwd)?;
    let ceiling = context
        .session
        .as_ref()
        .map(|_| canon_simplified(host, &context.worktree));
    let mut gran_js_args: Vec<String> = Vec::new();
    if cli.affected {
        let request = xqua_intel::ImpactRequest {
            base_ref: cli.base.clone(),
            session_base_commit: session_base_commit(&context),
            ..xqua_intel::ImpactRequest::default()
        };
        if let Ok(impact) = crate::intel::compute_impact_auto(
            home,
            host,
            &cwd,
            &request,
            cli.allow_daemon_auto_start,
        ) {
            let widened = impact.widened == xqua_intel::WideningScope::Workspace;
            let selected = match mode {
                xqua_engine::js::JsMode::Test => !impact.affected_packages.is_empty(),
                xqua_engine::js::JsMode::Check | xqua_engine::js::JsMode::Lint => {
                    !impact.affected_check_packages.is_empty()
                        || !impact.affected_check_targets.is_empty()
                }
                xqua_engine::js::JsMode::Build => true,
            };
            if !widened && !selected {
                let mut data = json!({
                    "ecosystem": "js",
                    "engine": "js",
                    "exit": 0,
                    "replayed": false,
                    "skipped": "affected",
                    "widened": impact.widened.as_str(),
                    "diagnostics": [],
                    "tests": [],
                    "artifacts": [],
                    "network": false,
                });
                if mode == xqua_engine::js::JsMode::Test {
                    note_affected_empty(&mut data, &impact);
                }
                return Ok((data, 0));
            }
            if mode == xqua_engine::js::JsMode::Test
                && cli.granularity == Some(xqua_intel::TestGranularity::Test)
                && let Ok(reach) = xqua_intel::compute_test_reachability(home, host, &cwd, &impact)
            {
                for files in reach.js_test_files.into_values() {
                    gran_js_args.extend(files);
                }
            }
        }
    }
    let config = home.config(host)?;
    let sandbox = cli.tool_sandbox(config.build_sandbox);
    let read_patch = cli.read_patch.unwrap_or(config.build_read_patch);
    let mut options = xqua_engine::js::JsRunOptions::new(mode, &cwd);
    options.ceiling = ceiling;
    options.manifest_path = manifest.clone();
    options.sandbox = sandbox;
    options.read_patch = read_patch;
    if mode == xqua_engine::js::JsMode::Test {
        options.capability_profile = crate::capabilities::resolve_runtime_capability_profile(
            home,
            host,
            Some(&context),
            &cwd,
            cli.capability_profile.as_deref(),
        )?;
    }
    if !gran_js_args.is_empty() && trailing_argv(&cli.argv).is_empty() {
        options.extra_args = gran_js_args;
    }
    if manifest_selects_js(manifest.as_deref())
        && manifest
            .as_ref()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .is_some_and(|name| name.contains("tsconfig"))
    {
        options.tsconfig = manifest;
    }
    let js_policy = resolve_workspace_for_policy(home, host, Some(&context), &cwd)?
        .map(|ws| ws.js)
        .unwrap_or_default();
    options.lint_tool = js_lint_tool(js_policy.linter.as_deref());
    options.test_runner = js_test_runner(js_policy.test_runner.as_deref());
    if let Ok(exe) = std::env::current_exe() {
        options.supervisor = Some(exe);
    }
    let cas = xqua_cas::Cas::new(home, host);
    let prepared = xqua_engine::js::prepare_js(host, home, &cas, &options)?;
    crate::native::require_inside(host, "the workspace root", prepared.worktree())?;
    let buildkey = prepared.buildkey().to_string();
    let nm_key = prepared.nm_key().to_string();
    let network = prepared.sandbox_policy().network;
    let worktree = prepared.worktree().to_path_buf();
    let tool_binary_hash = prepared.action_spec().tool.file_hash.clone();
    let extra_args = json!(prepared.action_spec().argv);
    let tsconfig_rel = argv_flag_value(&prepared.action_spec().argv, "-p").unwrap_or_default();
    let source_digest = js_source_digest(host, &worktree).unwrap_or_default();
    let worktree_label = worktree.to_string_lossy().into_owned();
    let stamp_path = home
        .path("build/js/dirs")
        .join(&buildkey)
        .join(xqua_engine::REPLAY_STAMP_FILE);
    let stored = host
        .fs
        .read(&stamp_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    let replay_stamp = {
        let identity = JsReplayIdentity {
            tool_binary_hash: &tool_binary_hash,
            nm_key: &nm_key,
            mode: mode.as_str(),
            sandbox_mode: sandbox.as_str(),
            read_patch_mode: read_patch.as_str(),
            extra_args: &extra_args,
            tsconfig_rel: &tsconfig_rel,
            worktree: &worktree_label,
            source_digest: &source_digest,
        };
        stored.filter(|stamp| js_stamp_replayable(&cas, &worktree, stamp, &identity))
    };
    let (
        unit_exit,
        diagnostics,
        tests,
        outside_root,
        nondet_probes,
        read_patch_status,
        from_replay,
    ) = if let Some(stamp) = replay_stamp {
        (
            0,
            stamp.get("diagnostics").cloned().unwrap_or(json!([])),
            stamp.get("tests").cloned().unwrap_or(json!([])),
            stamp
                .get("outside_root")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            stamp
                .get("nondet_probes")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            stamp
                .get("read_patch_status")
                .and_then(|v| v.as_str())
                .unwrap_or("replayed")
                .to_string(),
            true,
        )
    } else {
        let unit = prepared.execute(host)?;
        let diagnostics = json!(unit.diagnostics);
        let tests = if mode == xqua_engine::js::JsMode::Test {
            unit_test_diffs(&unit.diagnostics)
        } else {
            json!([])
        };
        let read_patch_blob =
            if unit.read_patch_status == "verified" && !unit.read_patch_canon.is_empty() {
                cas.put_blob(unit.read_patch_canon.as_bytes())
                    .map(|key| key.as_str().to_string())
                    .unwrap_or_default()
            } else {
                String::new()
            };
        let stamp_ok = unit.exit_code == 0
            && !source_digest.is_empty()
            && (unit.read_patch_status != "verified" || !read_patch_blob.is_empty());
        let payload = json!({
            "exit": unit.exit_code,
            "diagnostics": diagnostics,
            "tests": tests,
            "outside_root": unit.outside_root,
            "nondet_probes": unit.nondet_probes,
            "read_patch_status": unit.read_patch_status,
            "read_patch_blob": read_patch_blob,
            "tool_binary_hash": tool_binary_hash,
            "nm_key": nm_key.clone(),
            "mode": mode.as_str(),
            "sandbox_mode": sandbox.as_str(),
            "read_patch_mode": read_patch.as_str(),
            "extra_args": extra_args,
            "tsconfig_rel": tsconfig_rel,
            "worktree": worktree_label,
            "source_digest": source_digest,
        });
        if stamp_ok {
            if let Some(parent) = stamp_path.parent() {
                let _ = host.fs.create_dir_all(parent);
            }
            if let Ok(bytes) = serde_json::to_vec(&payload) {
                let _ = xqua_os::atomic_write(
                    host.fs,
                    &home.cas_tmp(),
                    &stamp_path,
                    &bytes,
                    xqua_os::FileMode::Private,
                );
            }
        }
        (
            unit.exit_code,
            diagnostics,
            tests,
            unit.outside_root,
            unit.nondet_probes,
            unit.read_patch_status,
            false,
        )
    };
    drop(prepared);
    let failure_context = if seal {
        failure_context_for(
            home,
            host,
            cli.failure_budget(),
            unit_exit,
            cli.json,
            &worktree,
            |ws_root| value_failure_seeds(Some(&diagnostics), &worktree, ws_root),
        )
    } else {
        None
    };
    let started = host.clock.wall_ms();
    let evidence = if seal {
        let mut body = json!({
            "ecosystem": "js",
            "diagnostics": diagnostics,
            "tests": tests,
            "artifacts": [],
            "js": {
                "exit": unit_exit,
                "buildkey": buildkey,
                "nm_key": nm_key,
                "network": network,
            },
        });
        insert_failure_context(&mut body, failure_context.as_ref());
        let body = xqua_record::EvidenceBody {
            v: 1,
            kind: "action".to_string(),
            actor: actor_for(&context),
            subject: subject_for(&context),
            command: xqua_record::CommandSpec {
                tool: "xqua".to_string(),
                argv: cli.argv.clone(),
                cwd: ".".to_string(),
            },
            inputs: json!({"nm_key": nm_key}),
            outputs: json!([]),
            exit: unit_exit,
            started_at: started,
            ended_at: host.clock.wall_ms(),
            body,
            proof: None,
        };
        xqua_record::EvidenceLog::new(home, host).append(body)?.id
    } else {
        String::new()
    };
    let mut data = json!({
        "ecosystem": "js",
        "engine": "js",
        "exit": unit_exit,
        "evidence": evidence,
        "replayed": from_replay,
        "buildkey": buildkey,
        "nm_key": nm_key,
        "network": network,
        "diagnostics": diagnostics,
        "tests": tests,
        "artifacts": [],
        "outside_root": outside_root,
        "nondet_probes": nondet_probes,
        "read_patch_status": read_patch_status,
        "sandbox": sandbox.as_str(),
    });
    insert_failure_context(&mut data, failure_context.as_ref());
    Ok((data, unit_exit))
}

fn insert_failure_context(value: &mut Value, report: Option<&xqua_intel::FailureContextReport>) {
    if let Some(report) = report
        && let Some(map) = value.as_object_mut()
    {
        map.insert("failure_context".to_string(), json!(report));
    }
}

fn py_mode_from_sub(sub: &str) -> Result<xqua_engine::PyMode> {
    match sub {
        "check" => Ok(xqua_engine::PyMode::Check),
        "lint" | "clippy" => Ok(xqua_engine::PyMode::Lint),
        "fmt" => Ok(xqua_engine::PyMode::Fmt),
        "test" => Ok(xqua_engine::PyMode::Test),
        "build" => Ok(xqua_engine::PyMode::Build),
        "run" => Ok(xqua_engine::PyMode::Run),
        "rustc" => Err(Error::usage(
            "eco.unsupported_flag",
            "xqua rustc is not supported on a Python target",
        )),
        other => Err(Error::usage(
            "eco.unsupported_flag",
            format!("`{other}` is not a Python build command"),
        )),
    }
}

fn trailing_argv(argv: &[String]) -> Vec<String> {
    argv.iter()
        .position(|token| token == "--")
        .map(|index| argv[index + 1..].to_vec())
        .unwrap_or_default()
}

/// Replay gate for `build/py/dirs/<buildkey>/cli-replay-v2.json`.
///
/// The digest is `xqua/py-source/v1`. A `verified` stamp is replayed only when
/// [`xqua_engine::verify_stored_read_patch`] still reports fresh.
fn py_stamp_replayable(
    stamp: &xqua_engine::PyReplayStamp,
    cas: &Cas<'_>,
    worktree: &Path,
    source_digest: &str,
    expected: &xqua_engine::PyReplayStamp,
) -> bool {
    if source_digest.is_empty() {
        return false;
    }
    xqua_engine::py_stamp_replayable(stamp, cas, worktree, source_digest, expected)
}

fn run_py_bridge(home: &Home, host: &Host<'_>, cli: &BridgeCli) -> Result<(Value, i32)> {
    run_py_bridge_inner(home, host, cli, true)
}

fn run_py_bridge_inner(
    home: &Home,
    host: &Host<'_>,
    cli: &BridgeCli,
    seal: bool,
) -> Result<(Value, i32)> {
    if argv_has_via_cargo(&cli.argv) {
        return Err(Error::usage(
            "eco.unsupported_flag",
            "--via cargo is not supported on a Python target",
        ));
    }
    let sub = cli.argv.get(1).map(String::as_str).unwrap_or("");
    let mode = py_mode_from_sub(sub)?;
    let cwd = effective_cwd(cli)?;
    let manifest = argv_flag_path(&cli.argv, "--manifest-path");
    let context = resolve_context(home, host, cli.input.as_deref(), &cwd)?;
    let detected = discover_workspace(
        host,
        &cwd,
        context.session.as_ref().map(|_| context.worktree.as_path()),
        manifest.as_deref(),
    )?;
    xqua_eco_js::detect::check_py_lock_supported(&detected)?;
    let mut gran_py_args: Vec<String> = Vec::new();
    if cli.affected {
        let request = xqua_intel::ImpactRequest {
            base_ref: cli.base.clone(),
            session_base_commit: session_base_commit(&context),
            ..xqua_intel::ImpactRequest::default()
        };
        if let Ok(impact) = crate::intel::compute_impact_auto(
            home,
            host,
            &cwd,
            &request,
            cli.allow_daemon_auto_start,
        ) {
            let widened = impact.widened == xqua_intel::WideningScope::Workspace;
            let selected = match mode {
                xqua_engine::PyMode::Test => !impact.affected_packages.is_empty(),
                xqua_engine::PyMode::Check | xqua_engine::PyMode::Lint => {
                    !impact.affected_check_packages.is_empty()
                        || !impact.affected_check_targets.is_empty()
                }
                xqua_engine::PyMode::Build
                | xqua_engine::PyMode::Fmt
                | xqua_engine::PyMode::Run => true,
            };
            if !widened && !selected {
                let mut data = json!({
                    "ecosystem": "python",
                    "engine": "python",
                    "exit": 0,
                    "replayed": false,
                    "skipped": "affected",
                    "widened": impact.widened.as_str(),
                    "diagnostics": [],
                    "tests": [],
                    "artifacts": [],
                    "network": false,
                });
                if mode == xqua_engine::PyMode::Test {
                    note_affected_empty(&mut data, &impact);
                }
                return Ok((data, 0));
            }
            if mode == xqua_engine::PyMode::Test
                && cli.granularity == Some(xqua_intel::TestGranularity::Test)
                && let Ok(reach) = xqua_intel::compute_test_reachability(home, host, &cwd, &impact)
            {
                for files in reach.py_test_files.into_values() {
                    gran_py_args.extend(files);
                }
            }
        }
    }
    let config = home.config(host)?;
    let sandbox = cli.tool_sandbox(config.build_sandbox);
    let read_patch = cli.read_patch.unwrap_or(config.build_read_patch);
    let mut options = xqua_engine::PyRunOptions::new(mode, &cwd);
    options.manifest_path = manifest.clone().or(detected.py_manifest.clone());
    options.sandbox = sandbox;
    if mode == xqua_engine::PyMode::Test {
        options.capability_profile = crate::capabilities::resolve_runtime_capability_profile(
            home,
            host,
            Some(&context),
            &cwd,
            cli.capability_profile.as_deref(),
        )?;
    }
    if !gran_py_args.is_empty() && trailing_argv(&cli.argv).is_empty() {
        options.extra_args = gran_py_args;
    }
    options.read_patch = read_patch;
    options.extra_args = trailing_argv(&cli.argv);
    options.check = mode == xqua_engine::PyMode::Fmt
        && cli
            .argv
            .iter()
            .take_while(|token| *token != "--")
            .any(|token| token == "--check");
    options.offline = true;
    if let Ok(exe) = std::env::current_exe() {
        options.supervisor = Some(exe);
    }
    let cas = xqua_cas::Cas::new(home, host);
    let prepared = xqua_engine::prepare_py(host, home, &cas, &options)?;
    crate::native::require_inside(
        host,
        "the workspace root",
        Path::new(&prepared.worktree_label()),
    )?;
    let buildkey = prepared.buildkey().to_string();
    let env_key = prepared.env_key().to_string();
    let network = prepared.sandbox_policy().network;
    let tool_binary_hash = prepared.tool_binary_hash().to_string();
    let python_binary_hash = prepared.python_binary_hash().to_string();
    let argv = prepared.argv().to_vec();
    let manifest_rel = prepared.manifest_rel().to_string();
    let worktree_label = prepared.worktree_label();
    let worktree = PathBuf::from(&worktree_label);
    let source_digest = xqua_engine::py_source_digest(host, Path::new(&worktree_label))
        .or_else(|_| xqua_engine::py_source_digest(host, &cwd))
        .unwrap_or_default();
    let expected = xqua_engine::PyReplayStamp {
        exit: 0,
        tool_binary_hash: tool_binary_hash.clone(),
        python_binary_hash: python_binary_hash.clone(),
        env_key: env_key.clone(),
        mode: mode.as_str().to_string(),
        sandbox_mode: sandbox.as_str().to_string(),
        read_patch_mode: read_patch.as_str().to_string(),
        argv: argv.clone(),
        manifest_rel: manifest_rel.clone(),
        worktree: worktree_label.clone(),
        source_digest: source_digest.clone(),
        read_patch_status: String::new(),
        read_patch_blob: String::new(),
    };
    let stamp_path = home
        .path("build/py/dirs")
        .join(&buildkey)
        .join(xqua_engine::REPLAY_STAMP_FILE);
    let stored = host
        .fs
        .read(&stamp_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<xqua_engine::PyReplayStamp>(&bytes).ok());
    let replay_stamp = stored
        .filter(|stamp| py_stamp_replayable(stamp, &cas, &worktree, &source_digest, &expected));
    let (unit_exit, diagnostics, tests, read_patch_status, from_replay) =
        if let Some(stamp) = replay_stamp {
            (
                0,
                json!([]),
                json!([]),
                stamp.read_patch_status.clone(),
                true,
            )
        } else {
            let unit = prepared.execute(host)?;
            let diagnostics = json!(unit.diagnostics);
            let tests = if mode == xqua_engine::PyMode::Test {
                unit_test_diffs(&unit.diagnostics)
            } else {
                json!([])
            };
            let read_patch_blob =
                if unit.read_patch_status == "verified" && !unit.read_patch_canon.is_empty() {
                    cas.put_blob(unit.read_patch_canon.as_bytes())
                        .map(|key| key.as_str().to_string())
                        .unwrap_or_default()
                } else {
                    String::new()
                };
            let stamp_ok = unit.exit_code == 0
                && !source_digest.is_empty()
                && (unit.read_patch_status != "verified" || !read_patch_blob.is_empty());
            let payload = xqua_engine::PyReplayStamp {
                exit: unit.exit_code,
                tool_binary_hash: tool_binary_hash.clone(),
                python_binary_hash: python_binary_hash.clone(),
                env_key: env_key.clone(),
                mode: mode.as_str().to_string(),
                sandbox_mode: sandbox.as_str().to_string(),
                read_patch_mode: read_patch.as_str().to_string(),
                argv: argv.clone(),
                manifest_rel: manifest_rel.clone(),
                worktree: worktree_label.clone(),
                source_digest: source_digest.clone(),
                read_patch_status: unit.read_patch_status.clone(),
                read_patch_blob,
            };
            if stamp_ok && let Ok(bytes) = serde_json::to_vec(&payload) {
                if let Some(parent) = stamp_path.parent() {
                    let _ = host.fs.create_dir_all(parent);
                }
                let _ = xqua_os::atomic_write(
                    host.fs,
                    &home.cas_tmp(),
                    &stamp_path,
                    &bytes,
                    xqua_os::FileMode::Private,
                );
            }
            (
                unit.exit_code,
                diagnostics,
                tests,
                unit.read_patch_status,
                false,
            )
        };
    drop(prepared);
    let failure_context = if seal {
        failure_context_for(
            home,
            host,
            cli.failure_budget(),
            unit_exit,
            cli.json,
            &worktree,
            |ws_root| value_failure_seeds(Some(&diagnostics), &worktree, ws_root),
        )
    } else {
        None
    };
    let started = host.clock.wall_ms();
    let evidence = if seal {
        let mut body = json!({
            "ecosystem": "python",
            "diagnostics": diagnostics,
            "tests": tests,
            "artifacts": [],
            "python": {
                "exit": unit_exit,
                "buildkey": buildkey,
                "env_key": env_key,
                "network": network,
                "source_digest": source_digest,
            },
        });
        insert_failure_context(&mut body, failure_context.as_ref());
        let body = xqua_record::EvidenceBody {
            v: 1,
            kind: "action".to_string(),
            actor: actor_for(&context),
            subject: subject_for(&context),
            command: xqua_record::CommandSpec {
                tool: "xqua".to_string(),
                argv: cli.argv.clone(),
                cwd: ".".to_string(),
            },
            inputs: json!({"env_key": env_key}),
            outputs: json!([]),
            exit: unit_exit,
            started_at: started,
            ended_at: host.clock.wall_ms(),
            body,
            proof: None,
        };
        xqua_record::EvidenceLog::new(home, host).append(body)?.id
    } else {
        String::new()
    };
    let mut data = json!({
        "ecosystem": "python",
        "engine": "python",
        "exit": unit_exit,
        "evidence": evidence,
        "replayed": from_replay,
        "buildkey": buildkey,
        "env_key": env_key,
        "network": network,
        "diagnostics": diagnostics,
        "tests": tests,
        "artifacts": [],
        "read_patch_status": read_patch_status,
        "sandbox": sandbox.as_str(),
        "tool_binary_hash": tool_binary_hash,
        "python_binary_hash": python_binary_hash,
        "argv": argv,
        "manifest_rel": manifest_rel,
        "worktree": worktree_label,
        "source_digest": source_digest,
        "mode": mode.as_str(),
    });
    insert_failure_context(&mut data, failure_context.as_ref());
    Ok((data, unit_exit))
}

fn go_mode_from_sub(sub: &str) -> Result<xqua_engine::GoMode> {
    match sub {
        "check" => Ok(xqua_engine::GoMode::Check),
        "lint" | "clippy" => Ok(xqua_engine::GoMode::Lint),
        "fmt" => Ok(xqua_engine::GoMode::Fmt),
        "test" => Ok(xqua_engine::GoMode::Test),
        "build" => Ok(xqua_engine::GoMode::Build),
        "run" => Ok(xqua_engine::GoMode::Run),
        "rustc" => Err(Error::usage(
            "eco.unsupported_flag",
            "xqua rustc is not supported on a Go target",
        )),
        other => Err(Error::usage(
            "eco.unsupported_flag",
            format!("`{other}` is not a Go build command"),
        )),
    }
}

/// Replay gate for `build/go/dirs/<buildkey>/cli-replay-v2.json`.
///
/// The digest is `xqua/go-source/v1`. A `verified` stamp is replayed only when
/// [`xqua_engine::verify_stored_read_patch`] still reports fresh. Test stamps
/// that were not verified are never replayed.
fn go_stamp_replayable(
    stamp: &xqua_engine::GoReplayStamp,
    cas: &Cas<'_>,
    worktree: &Path,
    source_digest: &str,
    expected: &xqua_engine::GoReplayStamp,
) -> bool {
    if source_digest.is_empty() {
        return false;
    }
    xqua_engine::go_stamp_replayable(stamp, cas, worktree, source_digest, expected)
}

fn run_go_bridge(home: &Home, host: &Host<'_>, cli: &BridgeCli) -> Result<(Value, i32)> {
    run_go_bridge_inner(home, host, cli, true)
}

fn run_go_bridge_inner(
    home: &Home,
    host: &Host<'_>,
    cli: &BridgeCli,
    seal: bool,
) -> Result<(Value, i32)> {
    if argv_has_via_cargo(&cli.argv) {
        return Err(Error::usage(
            "eco.unsupported_flag",
            "--via cargo is not supported on a Go target",
        ));
    }
    let sub = cli.argv.get(1).map(String::as_str).unwrap_or("");
    let mode = go_mode_from_sub(sub)?;
    let cwd = effective_cwd(cli)?;
    let manifest = argv_flag_path(&cli.argv, "--manifest-path");
    let context = resolve_context(home, host, cli.input.as_deref(), &cwd)?;
    let detected = discover_workspace(
        host,
        &cwd,
        context.session.as_ref().map(|_| context.worktree.as_path()),
        manifest.as_deref(),
    )?;
    xqua_eco_js::detect::check_go_lock_supported(&detected)?;
    let mut gran_go_args: Vec<String> = Vec::new();
    if cli.affected {
        let request = xqua_intel::ImpactRequest {
            base_ref: cli.base.clone(),
            session_base_commit: session_base_commit(&context),
            ..xqua_intel::ImpactRequest::default()
        };
        if let Ok(impact) = crate::intel::compute_impact_auto(
            home,
            host,
            &cwd,
            &request,
            cli.allow_daemon_auto_start,
        ) {
            let widened = impact.widened == xqua_intel::WideningScope::Workspace;
            let selected = match mode {
                xqua_engine::GoMode::Test => !impact.affected_packages.is_empty(),
                xqua_engine::GoMode::Check | xqua_engine::GoMode::Lint => {
                    !impact.affected_check_packages.is_empty()
                        || !impact.affected_check_targets.is_empty()
                }
                xqua_engine::GoMode::Build
                | xqua_engine::GoMode::Fmt
                | xqua_engine::GoMode::Run => true,
            };
            if !widened && !selected {
                let mut data = json!({
                    "ecosystem": "go",
                    "engine": "go",
                    "exit": 0,
                    "replayed": false,
                    "skipped": "affected",
                    "widened": impact.widened.as_str(),
                    "diagnostics": [],
                    "tests": [],
                    "artifacts": [],
                    "network": false,
                });
                if mode == xqua_engine::GoMode::Test {
                    note_affected_empty(&mut data, &impact);
                }
                return Ok((data, 0));
            }
            if mode == xqua_engine::GoMode::Test
                && cli.granularity == Some(xqua_intel::TestGranularity::Test)
                && let Ok(reach) = xqua_intel::compute_test_reachability(home, host, &cwd, &impact)
            {
                let pats: Vec<String> = reach.go_test_patterns.into_values().flatten().collect();
                if !pats.is_empty() {
                    gran_go_args.push("-run".to_string());
                    gran_go_args.push(format!("^({})$", pats.join("|")));
                }
            }
        }
    }
    let config = home.config(host)?;
    let sandbox = cli.tool_sandbox(config.build_sandbox);
    let read_patch = cli.read_patch.unwrap_or(config.build_read_patch);
    let mut options = xqua_engine::GoRunOptions::new(mode, &cwd);
    options.manifest_path = manifest.clone().or(detected.go_mod.clone());
    options.sandbox = sandbox;
    options.read_patch = read_patch;
    if mode == xqua_engine::GoMode::Test {
        options.capability_profile = crate::capabilities::resolve_runtime_capability_profile(
            home,
            host,
            Some(&context),
            &cwd,
            cli.capability_profile.as_deref(),
        )?;
    }
    options.extra_args = if !gran_go_args.is_empty() && trailing_argv(&cli.argv).is_empty() {
        gran_go_args
    } else {
        trailing_argv(&cli.argv)
    };
    options.check = mode == xqua_engine::GoMode::Fmt
        && cli
            .argv
            .iter()
            .take_while(|token| *token != "--")
            .any(|token| token == "--check");
    options.offline = true;
    if let Ok(exe) = std::env::current_exe() {
        options.supervisor = Some(exe);
    }
    let cas = xqua_cas::Cas::new(home, host);
    let prepared = xqua_engine::prepare_go(host, home, &cas, &options)?;
    crate::native::require_inside(
        host,
        "the workspace root",
        Path::new(&prepared.worktree_label()),
    )?;
    let buildkey = prepared.buildkey().to_string();
    let modcache_key = prepared.modcache_key().to_string();
    let network = prepared.sandbox_policy().network;
    let tool_binary_hash = prepared.tool_binary_hash().to_string();
    let go_binary_hash = prepared.go_binary_hash().to_string();
    let cgo_enabled = prepared.cgo_enabled().to_string();
    let goos = prepared.goos().to_string();
    let goarch = prepared.goarch().to_string();
    let argv = prepared.argv().to_vec();
    let manifest_rel = prepared.manifest_rel().to_string();
    let worktree_label = prepared.worktree_label();
    let worktree = PathBuf::from(&worktree_label);
    let source_digest = xqua_engine::go_source_digest(host, Path::new(&worktree_label), mode)
        .or_else(|_| xqua_engine::go_source_digest(host, &cwd, mode))
        .unwrap_or_default();
    let expected = xqua_engine::GoReplayStamp {
        exit: 0,
        tool_binary_hash: tool_binary_hash.clone(),
        go_binary_hash: go_binary_hash.clone(),
        modcache_key: modcache_key.clone(),
        mode: mode.as_str().to_string(),
        cgo_enabled: cgo_enabled.clone(),
        goos: goos.clone(),
        goarch: goarch.clone(),
        sandbox_mode: sandbox.as_str().to_string(),
        read_patch_mode: read_patch.as_str().to_string(),
        argv: argv.clone(),
        manifest_rel: manifest_rel.clone(),
        worktree: worktree_label.clone(),
        source_digest: source_digest.clone(),
        read_patch_status: String::new(),
        read_patch_blob: String::new(),
    };
    let stamp_path = home
        .path("build/go/dirs")
        .join(&buildkey)
        .join(xqua_engine::REPLAY_STAMP_FILE);
    let stored = host
        .fs
        .read(&stamp_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<xqua_engine::GoReplayStamp>(&bytes).ok());
    let replay_stamp = stored
        .filter(|stamp| go_stamp_replayable(stamp, &cas, &worktree, &source_digest, &expected));
    let (unit_exit, diagnostics, tests, read_patch_status, from_replay) =
        if let Some(stamp) = replay_stamp {
            (
                0,
                json!([]),
                json!([]),
                stamp.read_patch_status.clone(),
                true,
            )
        } else {
            let unit = prepared.execute(host)?;
            let diagnostics = json!(unit.diagnostics);
            let tests = if mode == xqua_engine::GoMode::Test {
                unit_test_diffs(&unit.diagnostics)
            } else {
                json!([])
            };
            let read_patch_blob =
                if unit.read_patch_status == "verified" && !unit.read_patch_canon.is_empty() {
                    cas.put_blob(unit.read_patch_canon.as_bytes())
                        .map(|key| key.as_str().to_string())
                        .unwrap_or_default()
                } else {
                    String::new()
                };
            let stamp_ok = unit.exit_code == 0
                && !source_digest.is_empty()
                && (mode != xqua_engine::GoMode::Test
                    || unit.read_patch_status == "verified" && !read_patch_blob.is_empty())
                && (unit.read_patch_status != "verified" || !read_patch_blob.is_empty());
            let payload = xqua_engine::GoReplayStamp {
                exit: unit.exit_code,
                tool_binary_hash: tool_binary_hash.clone(),
                go_binary_hash: go_binary_hash.clone(),
                modcache_key: modcache_key.clone(),
                mode: mode.as_str().to_string(),
                cgo_enabled: cgo_enabled.clone(),
                goos: goos.clone(),
                goarch: goarch.clone(),
                sandbox_mode: sandbox.as_str().to_string(),
                read_patch_mode: read_patch.as_str().to_string(),
                argv: argv.clone(),
                manifest_rel: manifest_rel.clone(),
                worktree: worktree_label.clone(),
                source_digest: source_digest.clone(),
                read_patch_status: unit.read_patch_status.clone(),
                read_patch_blob,
            };
            if stamp_ok && let Ok(bytes) = serde_json::to_vec(&payload) {
                if let Some(parent) = stamp_path.parent() {
                    let _ = host.fs.create_dir_all(parent);
                }
                let _ = xqua_os::atomic_write(
                    host.fs,
                    &home.cas_tmp(),
                    &stamp_path,
                    &bytes,
                    xqua_os::FileMode::Private,
                );
            }
            (
                unit.exit_code,
                diagnostics,
                tests,
                unit.read_patch_status,
                false,
            )
        };
    drop(prepared);
    let failure_context = if seal {
        failure_context_for(
            home,
            host,
            cli.failure_budget(),
            unit_exit,
            cli.json,
            &worktree,
            |ws_root| value_failure_seeds(Some(&diagnostics), &worktree, ws_root),
        )
    } else {
        None
    };
    let started = host.clock.wall_ms();
    let evidence = if seal {
        let mut body = json!({
            "ecosystem": "go",
            "diagnostics": diagnostics,
            "tests": tests,
            "artifacts": [],
            "go": {
                "exit": unit_exit,
                "buildkey": buildkey,
                "modcache_key": modcache_key,
                "network": network,
                "source_digest": source_digest,
            },
        });
        insert_failure_context(&mut body, failure_context.as_ref());
        let body = xqua_record::EvidenceBody {
            v: 1,
            kind: "action".to_string(),
            actor: actor_for(&context),
            subject: subject_for(&context),
            command: xqua_record::CommandSpec {
                tool: "xqua".to_string(),
                argv: cli.argv.clone(),
                cwd: ".".to_string(),
            },
            inputs: json!({"modcache_key": modcache_key}),
            outputs: json!([]),
            exit: unit_exit,
            started_at: started,
            ended_at: host.clock.wall_ms(),
            body,
            proof: None,
        };
        xqua_record::EvidenceLog::new(home, host).append(body)?.id
    } else {
        String::new()
    };
    let mut data = json!({
        "ecosystem": "go",
        "engine": "go",
        "exit": unit_exit,
        "evidence": evidence,
        "replayed": from_replay,
        "buildkey": buildkey,
        "modcache_key": modcache_key,
        "network": network,
        "diagnostics": diagnostics,
        "tests": tests,
        "artifacts": [],
        "read_patch_status": read_patch_status,
        "sandbox": sandbox.as_str(),
        "tool_binary_hash": tool_binary_hash,
        "go_binary_hash": go_binary_hash,
        "cgo_enabled": cgo_enabled,
        "goos": goos,
        "goarch": goarch,
        "argv": argv,
        "manifest_rel": manifest_rel,
        "worktree": worktree_label,
        "source_digest": source_digest,
        "mode": mode.as_str(),
    });
    insert_failure_context(&mut data, failure_context.as_ref());
    Ok((data, unit_exit))
}

/// Affected-scope metadata attached to [`EngineDone`] before sealing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AffectedProofMeta {
    /// Base commit used for impact computation.
    pub base_commit: String,
    /// Widening scope (`none`, `package`, or `workspace`).
    pub widened: String,
    /// Number of affected targets selected.
    pub selected_count: usize,
}

/// What one engine run produced.
pub struct EngineDone {
    /// The engine's report.
    pub run: xqua_engine::EngineRun,
    /// The run's input trees.
    pub inputs: BTreeMap<Mount, TreeHash>,
    /// The enginekey.
    pub enginekey: String,
    /// The canonical bridge root (session worktree, checkout root, or workspace root).
    pub root: PathBuf,
    /// The canonical Cargo workspace root for this run.
    pub workspace_root: PathBuf,
    /// Effective target directory resolved for this run.
    pub target_dir: PathBuf,
    /// Set when no sandbox may open `target_dir` to the programs it runs.
    pub withheld_target_dir: Option<xqua_bridge::WithheldTargetDir>,
    /// Runnable test targets selected in the unit graph (for `xqua test --affected`).
    pub selected_test_targets: Vec<xqua_engine::AffectedTarget>,
    /// Checkable targets selected in the unit graph (for `xqua check|clippy --affected`).
    pub selected_check_targets: Vec<xqua_engine::AffectedCheckTarget>,
    /// Whether outbound network was permitted for this engine run.
    pub network: bool,
    /// Affected-scope metadata when invoked via `--affected`.
    pub affected_proof: Option<AffectedProofMeta>,
    /// One-shot failure context of a failing `xqua test`, sealed into evidence.
    pub failure_context: Option<xqua_intel::FailureContextReport>,
    /// Non-fatal check-mutation sentinel report for `xqua test` when triggered.
    pub check_mutated: Option<xqua_intel::CheckMutationReport>,
    /// The remote cache that was not used, because it is not approved.
    pub remote_unapproved: Option<crate::remote::UnapprovedRemote>,
}

/// One-shot failure context for a failed `xqua test`, or `None` when the run
/// passed, the caller disabled it (`budget == None`), or no structured test
/// failure exists. Passing runs never reach intel or `xquad`.
///
/// `seeds` receives the intel workspace root resolved from `start_dir` (the
/// root `xqua-intel` itself resolves) so seed files are relative to it.
fn failure_context_for(
    home: &Home,
    host: &Host<'_>,
    budget: Option<usize>,
    exit: i32,
    json: bool,
    start_dir: &Path,
    seeds: impl FnOnce(&Path) -> Vec<xqua_intel::FailureSeed>,
) -> Option<xqua_intel::FailureContextReport> {
    let budget_bytes = budget.filter(|_| exit != 0)?;
    let ws_root = intel_ws_root(host, start_dir).unwrap_or_else(|| start_dir.to_path_buf());
    let seeds = seeds(&ws_root);
    if seeds.is_empty() {
        return None;
    }
    let report = crate::intel::build_failure_context_nonfatal(
        home,
        host,
        &ws_root,
        &xqua_intel::FailureContextRequest {
            seeds,
            budget_bytes,
        },
    );
    if !json {
        match &report.reason_code {
            Some(code) => eprintln!("failure context: unavailable ({code})"),
            None => eprintln!(
                "failure context: {} frame(s), {}B",
                report.frames.len(),
                report.used_bytes
            ),
        }
        for frame in &report.frames {
            let file = frame.file.as_deref().unwrap_or("?");
            match frame.focus_line.or(frame.start_line) {
                Some(line) => eprintln!("  {file}:{line} {}", frame.test),
                None => eprintln!("  {file} {}", frame.test),
            }
        }
    }
    Some(report)
}

/// The workspace root `xqua-intel` resolves from `start_dir` (Cargo workspace
/// root for Rust, detected ecosystem root otherwise), canonicalized.
fn intel_ws_root(host: &Host<'_>, start_dir: &Path) -> Option<PathBuf> {
    let detected = discover_workspace(host, start_dir, None, None).ok()?;
    let raw = if detected.kind == EcosystemKind::Rust {
        xqua_eco_rust::manifest::discover_root(host, Some(start_dir))
            .ok()?
            .0
    } else {
        detected.root
    };
    Some(xqua_intel::normalize_fs_path(
        &host.fs.canonicalize(&raw).unwrap_or(raw),
    ))
}

/// Failure-context seeds of a serialized `DiagnosticsReport`.
fn value_failure_seeds(
    diagnostics: Option<&Value>,
    eco_root: &Path,
    ws_root: &Path,
) -> Vec<xqua_intel::FailureSeed> {
    diagnostics
        .cloned()
        .and_then(|value| serde_json::from_value::<xqua_build::DiagnosticsReport>(value).ok())
        .map(|report| crate::intel::failure_seeds(&report, eco_root, ws_root))
        .unwrap_or_default()
}

pub(crate) fn js_lint_tool(name: Option<&str>) -> Option<xqua_build::JsLintTool> {
    match name {
        Some("oxlint") => Some(xqua_build::JsLintTool::Oxlint),
        Some("biome") => Some(xqua_build::JsLintTool::Biome),
        Some("eslint") => Some(xqua_build::JsLintTool::Eslint),
        _ => None,
    }
}

fn js_test_runner(name: Option<&str>) -> Option<xqua_build::JsTestRunner> {
    match name {
        Some("node") => Some(xqua_build::JsTestRunner::Node),
        Some("bun") => Some(xqua_build::JsTestRunner::Bun),
        Some("deno") => Some(xqua_build::JsTestRunner::Deno),
        Some("vitest") => Some(xqua_build::JsTestRunner::Vitest),
        _ => None,
    }
}

/// `data.tests` of a non-Rust test run: the normalized `test_diff` entries of
/// the unit diagnostics (never a CLI re-parse of raw tool output).
fn unit_test_diffs(diagnostics: &xqua_build::DiagnosticsReport) -> Value {
    json!(
        diagnostics
            .items
            .iter()
            .filter_map(|item| item.test_diff.clone())
            .collect::<Vec<_>>()
    )
}

pub(crate) fn resolve_workspace_for_policy(
    home: &Home,
    host: &Host<'_>,
    context: Option<&Context>,
    policy_dir: &Path,
) -> Result<Option<xqua_workspace::Workspace>> {
    if let Some(ctx) = context
        && let Some(workspace) = ctx.gate_workspace.as_ref()
    {
        return Ok(Some(workspace.clone()));
    }
    if let Some(ctx) = context
        && let Some(workspace) = ctx.session_workspace(home, host)?
    {
        return Ok(Some(workspace));
    }
    xqua_workspace::Workspaces::new(home, host).find_nearest(policy_dir)
}

fn apply_dev_filter_prune(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    cwd: &Path,
    args: &mut xqua_engine::EngineArgs,
) -> Result<()> {
    if args.mode() != xqua_engine::Mode::Test || has_no_run_flag(args) || args.no_test_prune() {
        return Ok(());
    }
    let config = home.config(host)?;
    let policy_dir_buf = args
        .manifest_path()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf);
    let policy_dir = policy_dir_buf.as_deref().unwrap_or(cwd);
    let ws_policy = resolve_workspace_for_policy(home, host, Some(context), policy_dir)?;
    let filter_prune = ws_policy
        .as_ref()
        .and_then(|ws| ws.test.filter_prune)
        .unwrap_or(config.test.filter_prune);
    if !filter_prune {
        return Ok(());
    }
    let parsed_filter = xqua_engine::parse_libtest_filter(args);
    if (parsed_filter.filters.is_empty() && parsed_filter.skips.is_empty())
        || parsed_filter.list_only
        || parsed_filter.unknown_flag
    {
        return Ok(());
    }
    let start_dir = args.manifest_path().unwrap_or(cwd);
    if let Some((pruned_targets, pruned_doctests)) =
        compute_filter_prune(home, host, start_dir, &parsed_filter)?
    {
        args.set_filter_prune(pruned_targets, pruned_doctests);
    }
    Ok(())
}

fn has_no_run_flag(args: &xqua_engine::EngineArgs) -> bool {
    args.argv()
        .iter()
        .take_while(|t| t.as_str() != "--")
        .any(|t| t == "--no-run")
}

fn compute_filter_prune(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    parsed: &xqua_engine::ParsedTestFilter,
) -> Result<Option<(BTreeSet<xqua_engine::AffectedTarget>, BTreeSet<String>)>> {
    let Ok((_, root_manifest)) = xqua_eco_rust::manifest::discover_root(host, Some(start_dir))
    else {
        return Ok(None);
    };
    let Ok(ws) = xqua_eco_rust::manifest::load_workspace(host, &root_manifest) else {
        return Ok(None);
    };
    let mut candidates = Vec::new();
    for member in &ws.members {
        let Ok(manifest) = xqua_eco_rust::build_manifest::parse_build_manifest(
            host,
            &member.manifest_path,
            Some(&ws),
        ) else {
            return Ok(None);
        };
        if let Some(lib) = &manifest.lib {
            if lib.test {
                candidates.push(xqua_intel::PruneCandidateTarget {
                    pkg: manifest.name.clone(),
                    kind: xqua_intel::PruneTargetKind::Lib,
                    name: lib.name.clone(),
                    harness: lib.harness,
                });
            }
            if lib.doctest
                && !lib.proc_macro
                && lib
                    .crate_types
                    .iter()
                    .any(|ct| matches!(ct.as_str(), "lib" | "rlib" | "dylib"))
            {
                candidates.push(xqua_intel::PruneCandidateTarget {
                    pkg: manifest.name.clone(),
                    kind: xqua_intel::PruneTargetKind::Doctest,
                    name: lib.name.clone(),
                    harness: true,
                });
            }
        }
        for bin in &manifest.bins {
            if bin.test {
                candidates.push(xqua_intel::PruneCandidateTarget {
                    pkg: manifest.name.clone(),
                    kind: xqua_intel::PruneTargetKind::Bin,
                    name: bin.name.clone(),
                    harness: bin.harness,
                });
            }
        }
        for test in &manifest.tests {
            candidates.push(xqua_intel::PruneCandidateTarget {
                pkg: manifest.name.clone(),
                kind: xqua_intel::PruneTargetKind::Test,
                name: test.name.clone(),
                harness: test.harness,
            });
        }
    }
    if candidates.is_empty() {
        return Ok(None);
    }
    let req = xqua_intel::TestFilterPruneRequest {
        filters: parsed.filters.clone(),
        exact: parsed.exact,
        skips: parsed.skips.clone(),
        list_only: parsed.list_only,
        unknown_flag: parsed.unknown_flag,
        include_doctests: true,
        candidates,
    };
    let plan = crate::intel::prune_test_targets_auto(home, host, start_dir, &req, false)?;
    let mut pruned_targets = BTreeSet::new();
    let mut pruned_doctests = BTreeSet::new();
    for target in plan.pruned_targets {
        let kind = match target.kind {
            xqua_intel::PruneTargetKind::Lib => xqua_engine::AffectedTargetKind::Lib,
            xqua_intel::PruneTargetKind::Bin => xqua_engine::AffectedTargetKind::Bin,
            xqua_intel::PruneTargetKind::Test => xqua_engine::AffectedTargetKind::Test,
            xqua_intel::PruneTargetKind::Doctest => {
                pruned_doctests.insert(target.pkg.clone());
                xqua_engine::AffectedTargetKind::Doctest
            }
        };
        pruned_targets.insert(xqua_engine::AffectedTarget {
            package: target.pkg,
            kind,
            name: target.name,
        });
    }
    Ok(Some((pruned_targets, pruned_doctests)))
}

fn run_quarantine_cmd(
    home: &Home,
    host: &Host<'_>,
    cli: &BridgeCli,
    engine: &xqua_engine::EngineArgs,
) -> Result<(Value, i32)> {
    let cwd = effective_cwd(cli)?;
    let (context, canon_mp) = resolve_context_for_manifest(
        home,
        host,
        cli.input.as_deref(),
        &cwd,
        engine.manifest_path(),
    )?;
    let policy_dir_buf = canon_mp
        .as_deref()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf);
    let policy_dir = policy_dir_buf.as_deref().unwrap_or(&cwd);
    let start_dir = canon_mp.as_deref().unwrap_or(&cwd);
    let ws_policy = resolve_workspace_for_policy(home, host, Some(&context), policy_dir)?;
    let ws_root = if context.session.is_some() {
        let bound = canon_simplified(host, &context.worktree);
        match xqua_eco_rust::manifest::discover_root_bounded(host, Some(start_dir), Some(&bound)) {
            Ok((root, _)) => root,
            Err(err) => match ws_policy.as_ref() {
                Some(ws) => ws.root.clone(),
                None => return Err(err),
            },
        }
    } else {
        match xqua_eco_rust::manifest::discover_root(host, Some(start_dir)) {
            Ok((root, _)) => root,
            Err(err) => match ws_policy.as_ref() {
                Some(ws) => ws.root.clone(),
                None => return Err(err),
            },
        }
    };
    let pinned: BTreeSet<String> = ws_policy
        .as_ref()
        .map(|ws| ws.test.quarantine.iter().cloned().collect())
        .unwrap_or_default();
    if let Some(target) = engine.quarantine_clear() {
        let report = xqua_engine::quarantine_clear(host, home, &ws_root, &pinned, target)?;
        let data = serde_json::to_value(&report)
            .map_err(|e| Error::operational("test.quarantine_encode", e.to_string()))?;
        return Ok((data, 0));
    }
    let report = xqua_engine::quarantine_list(host, home, &ws_root, &pinned)?;
    let data = serde_json::to_value(&report)
        .map_err(|e| Error::operational("test.quarantine_encode", e.to_string()))?;
    Ok((data, 0))
}

/// Result of a native engine build invoked by `xqua exec` or `xqua xtask`.
pub struct ExecBuild {
    /// The engine run details.
    pub done: EngineDone,
    /// The envelope payload for `--json`.
    pub data: Value,
}

/// Execute one engine run with optional `read_patch` and `RemoteFlags` overrides.
///
/// `defer_failed_event` leaves the failing run's rank-`90` `build.failed`
/// event to the caller, which appends it after sealing evidence.
#[allow(clippy::too_many_arguments)]
pub fn execute_engine_with_opts(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    args: &xqua_engine::EngineArgs,
    purpose: Purpose,
    inputs: Option<BTreeMap<Mount, TreeHash>>,
    json: bool,
    sandbox_mode: xqua_os::SandboxMode,
    network: bool,
    cwd: &Path,
    read_patch_override: Option<ReadPatchMode>,
    remote_flags: crate::remote::RemoteFlags,
    defer_failed_event: bool,
) -> Result<EngineDone> {
    if purpose == Purpose::Gate && host.deferred().is_some() {
        return Err(Error::invariant(
            "journal.deferred_gate",
            "a gate run must not use a deferring host",
        ));
    }
    let (ctx, canon_mp) =
        build_context_for_manifest(home, host, context, purpose, cwd, args.manifest_path())?;
    let mut effective_args = args.clone();
    if let Some(mp) = &canon_mp {
        effective_args.set_manifest_path(mp.clone());
    }
    if let Some(exe) = verified_self_exe_path(host) {
        effective_args.set_xqua_exe(exe);
    }
    if xqua_daemon::is_ci() {
        effective_args.set_incremental_off(xqua_engine::OffWhy::Ci);
    }
    let policy_dir_buf = canon_mp
        .as_deref()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf);
    let policy_dir = policy_dir_buf.as_deref().unwrap_or(cwd);
    let root = ctx.root.clone();
    let cas = Cas::new(home, host);
    let config = home.config(host)?;
    let ws_policy = resolve_workspace_for_policy(home, host, Some(context), policy_dir)?;
    if let Some(ws) = &ws_policy {
        let may = match purpose {
            Purpose::Gate => RepoMay::Override,
            Purpose::Dev => REPO_MAY,
        };
        let flag = args.test_sandbox_override();
        let resolved_test = ws.test.resolve(&config.test, flag, may);
        effective_args.set_test_config_override(resolved_test);
        effective_args.set_pinned_quarantine(ws.test.quarantine.iter().cloned().collect());
        if effective_args.test_inputs().is_empty() {
            effective_args.set_test_inputs(ws.test.inputs.clone());
        }
        if effective_args.dev_codegen().is_none()
            && let Some(mode) = ws.build.dev_codegen
        {
            effective_args.set_dev_codegen(mode, false);
        }
        if effective_args.link_splice().is_none()
            && let Some(mode) = ws.build.link_splice
        {
            effective_args.set_link_splice(mode, false);
        }
    }
    let args = &effective_args;
    let remote_resolved = crate::remote::resolve_remote(
        home,
        host,
        Some(context),
        policy_dir,
        &config,
        remote_flags,
    )?;
    let remote_store = crate::remote::open_remote_adapter(&remote_resolved)?;
    let plan = xqua_engine::plan_with_cwd(host, home, &cas, &ctx, args, &config, cwd)?;
    let workspace_root = plan.workspace_root().to_path_buf();
    let target_dir = plan.target_dir().to_path_buf();
    let withheld_target_dir = plan.withheld_target_dir();
    crate::native::require_build_dirs(
        home,
        host,
        &root,
        &workspace_root,
        &target_dir,
        args.target_dir().is_some(),
        withheld_target_dir.as_ref(),
    )?;
    let enginekey = plan.enginekey().to_string();
    let actor = actor_for(context);
    let subject = subject_for(context);
    let events = EventLog::new(home, host);
    if plan.unpinned() {
        let _ = emit_engine_event(
            &events,
            host,
            "build.toolchain_unpinned",
            actor.clone(),
            subject.clone(),
            json!({"toolchain_id": plan.toolchain_id(), "root": plan.workspace_root()}),
        );
    }
    emit_engine_event(
        &events,
        host,
        "build.requested",
        actor.clone(),
        subject.clone(),
        json!({
            "engine": "native",
            "sub": args.mode().as_str(),
            "purpose": purpose.as_str(),
            "enginekey": enginekey,
            "vendor_id": plan.vendor_id(),
        }),
    )
    .map_err(|error| {
        Error::operational(
            "event.append_failed",
            format!("build aborted, requested event failed: {}", error.message),
        )
    })?;
    #[cfg(feature = "test-hooks")]
    maybe_dev_kill_after("f2");
    let failed = |error: Error| {
        let renewed = home.renew_lock_deadline(host.clock.mono_ns());
        let events = EventLog::new(&renewed, host);
        let _ = events.append(
            "build.failed",
            actor.clone(),
            subject.clone(),
            json!({"code": error.code}),
        );
        error
    };
    let progress = xqua_engine::resolve_progress_level(
        args.progress(),
        args.quiet(),
        json,
        std::io::stderr().is_terminal(),
    );
    // A dev run's input tree (worktree file list, hashed into the CAS for the
    // evidence record) is computed on its own thread while GC, the vendor
    // verify, and the graph run on this one; a gate brings HEAD's tree.
    let (prepared, hashed) = std::thread::scope(|scope| {
        let hashing = inputs.is_none().then(|| {
            scope.spawn(|| -> Result<TreeHash> {
                let files = list_files(home, host, &root);
                let rels = validate_paths(&files)?;
                tree_from_paths(host.fs, &cas, &root, &rels)
            })
        });
        let prepared =
            xqua_engine::preflight_gc(host, home, &cas, &plan, &config).and_then(|notes| {
                emit_engine_notes(&events, host, &actor, &subject, notes.clone());
                xqua_engine::prepare(host, home, &cas, plan, progress).map(|mut prepared| {
                    prepared.record_preflight(notes);
                    prepared
                })
            });
        let hashed = hashing.map(|handle| {
            handle.join().unwrap_or_else(|_| {
                Err(Error::invariant(
                    "engine.inputs",
                    "the input tree thread panicked",
                ))
            })
        });
        (prepared, hashed)
    });
    let mut prepared = prepared.map_err(failed)?;
    if args.read_patch().is_none() {
        let effective = match read_patch_override {
            Some(mode) => Some(mode),
            None => crate::run::resolve_workspace_build_read_patch(home, host, context, policy_dir)
                .map_err(failed)?,
        };
        if let Some(mode) = effective {
            prepared.set_read_patch(mode);
        }
    }
    let selected_test_targets = prepared.plan().selected_test_targets();
    let selected_check_targets = prepared.plan().selected_check_targets();
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let cas = Cas::new(home, host);
    let events = EventLog::new(home, host);
    prepared.set_json_output(json);
    if purpose == Purpose::Dev {
        prepared.set_warm_hasher(Arc::new(DaemonWarmFileHasher::new(home)));
    }
    let remote_adapter = remote_store.clone();
    if let Some(remote_store) = remote_store {
        prepared.set_remote(remote_store.clone());
        prepared.set_remote_actions(remote_store);
    }
    emit_engine_notes(&events, host, &actor, &subject, prepared.take_notes());
    let inputs = match (inputs, hashed) {
        (Some(inputs), _) => inputs,
        (None, Some(tree)) => {
            let mut inputs = BTreeMap::new();
            inputs.insert(Mount::parse("worktree")?, tree.map_err(failed)?);
            inputs
        }
        (None, None) => {
            return Err(Error::invariant(
                "engine.inputs",
                "no input tree was computed",
            ));
        }
    };
    let budget = Budget::for_jobs(&config, Some(prepared.plan().jobs));
    let mut scheduler = Scheduler::new(home, host, budget);
    if let Ok(exe) = std::env::current_exe() {
        scheduler = scheduler.with_supervisor(exe);
    }
    // Ctrl-C, SIGTERM, and SIGHUP cancel every running unit and every wait;
    // the run then exits 130 with its locks released in order.
    xqua_os::install_termination_flag();
    let run = prepared
        .run(
            host,
            home,
            &cas,
            &scheduler,
            &config,
            xqua_build::CancelToken::new(),
            sandbox_mode,
            network,
        )
        .map_err(failed)?;
    // The build may have outlasted `--lock-timeout`; it bounds each wait.
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let events = EventLog::new(home, host);
    if let Some(ref adapter) = remote_adapter {
        for (code, message) in adapter.take_warnings() {
            let kind = if code == "remote.hash_mismatch" || code == "remote.corrupt" {
                "remote.hash_mismatch"
            } else {
                "remote.degraded"
            };
            let _ = emit_engine_event(
                &events,
                host,
                kind,
                actor.clone(),
                subject.clone(),
                json!({"enginekey": enginekey, "code": code, "message": message}),
            );
        }
    }
    // A successful dev run batches the receipt, build.completed, run notes,
    // and evidence into one journal append in `run_engine`.
    let batch = purpose == Purpose::Dev && host.deferred().is_some() && run.exit == 0;
    if !batch {
        emit_engine_notes(&events, host, &actor, &subject, run.notes.clone());
        let receipts = Receipts::new(home, host);
        let receipt_append = if let Some(deferred) = host.deferred() {
            receipts.append_deferred(&deferred, &run.confirmed, &run.receipt_path, &run.receipt)
        } else {
            receipts.append(&run.confirmed, &run.receipt_path, &run.receipt)
        };
        receipt_append.map_err(failed)?;
    }
    if run.exit == 0 && !batch {
        emit_engine_event(
            &events,
            host,
            "build.completed",
            actor,
            subject,
            json!({
                "receipt": run.receipt_path,
                "units": run.units.len(),
                "executed": run.executed,
                "fresh": run.fresh,
                "racy": run.racy,
            }),
        )
        .map_err(crate::output::event_after_change)?;
        #[cfg(feature = "test-hooks")]
        maybe_dev_kill_after("f4");
    } else if run.exit != 0 && !defer_failed_event {
        let _ = events.append("build.failed", actor, subject, engine_failed_event(&run));
    }
    Ok(EngineDone {
        run,
        inputs,
        enginekey,
        root,
        workspace_root,
        target_dir,
        withheld_target_dir,
        selected_test_targets,
        selected_check_targets,
        network,
        affected_proof: None,
        failure_context: None,
        check_mutated: None,
        remote_unapproved: remote_resolved.unapproved,
    })
}

/// `build.failed` payload of a failed engine run.
fn engine_failed_event(run: &xqua_engine::EngineRun) -> Value {
    let unit = run
        .units
        .iter()
        .find(|u| u.state == "failed")
        .map(|u| u.unit.clone());
    json!({
        "code": run.diagnosis,
        "exit": run.exit,
        "unit": unit,
        "receipt": run.receipt_path,
    })
}

fn emit_engine_event(
    events: &EventLog<'_>,
    host: &Host<'_>,
    kind: &str,
    actor: Actor,
    subject: Subject,
    data: Value,
) -> Result<u64> {
    if let Some(deferred) = host.deferred() {
        events.append_deferred(&deferred, kind, actor, subject, data)
    } else {
        events.append(kind, actor, subject, data)
    }
}

fn emit_engine_notes(
    events: &EventLog<'_>,
    host: &Host<'_>,
    actor: &Actor,
    subject: &Subject,
    notes: Vec<Note>,
) {
    for note in notes {
        let _ = emit_engine_event(
            events,
            host,
            note.kind,
            actor.clone(),
            subject.clone(),
            note.data,
        );
    }
}

pub(crate) fn engine_proof_summary(argv: &[String], done: &EngineDone) -> VerificationSummary {
    let run = &done.run;
    let sub = argv.get(1).map(String::as_str).unwrap_or("build");
    let mut executed = Vec::new();
    if run.executed > 0 {
        executed.push(format!("engine:{sub}:executed={}", run.executed));
    }
    let test_counts = run.tests.as_ref().map(|t| t.proof_counts());
    let mut replayed_verified = Vec::new();
    if run.fresh > 0 {
        replayed_verified.push(format!("engine:fresh_slots={}", run.fresh));
    }
    if run.shared_hits > 0 {
        replayed_verified.push(format!("engine:shared_store_hits={}", run.shared_hits));
    }
    if let Some(remote) = &run.remote
        && remote.hits > 0
    {
        replayed_verified.push(format!("engine:remote_shared_hits={}", remote.hits));
    }
    if let (Some(t), Some(counts)) = (&run.tests, test_counts)
        && !t.no_run
    {
        if counts.suites_executed > 0 || t.doctests_executed > 0 {
            executed.push(format!(
                "tests:suites={},passed={},failed={},doctests={}/{}",
                counts.suites_executed,
                counts.exec_passed,
                counts.exec_failed,
                counts.doc_exec_passed,
                counts.doc_exec_total,
            ));
        }
        let all_replayed_verified = t
            .suite_reports
            .iter()
            .filter(|r| r.status == "replayed_verified")
            .all(|r| r.read_patch_status == "verified");
        if (t.suites_replayed > 0 || t.doctests_replayed > 0) && all_replayed_verified {
            replayed_verified.push(format!(
                "tests:replayed_verified:suites={},passed={},doctests={}",
                counts.suites_replayed, counts.replayed_passed, counts.doc_replayed_passed,
            ));
        }
        let replayed_remote = t
            .suite_reports
            .iter()
            .filter(|r| r.cache_status == "replayed_remote")
            .count();
        if replayed_remote > 0 {
            replayed_verified.push(format!("tests:replayed_remote={replayed_remote}"));
        }
    }
    let has_confined_replay = test_counts.is_some_and(|counts| {
        run.tests.as_ref().is_some_and(|t| {
            !t.no_run
                && (counts.suites_replayed_confined > 0 || counts.doc_replayed_confined_passed > 0)
        })
    });
    let effective_rp_backend = if has_confined_replay && run.read_patch_backend == "unsupported" {
        "confined-seatbelt-v1"
    } else {
        run.read_patch_backend.as_str()
    };
    let mut assumptions = vec![
        format!("sandbox:{}", run.sandbox),
        format!("network:{}", done.network),
        format!("readpatch:{}", run.read_patch_mode),
        format!("readpatch_backend:{effective_rp_backend}"),
    ];
    if has_confined_replay && let Some(counts) = test_counts {
        for entry in [
            "readpatch:confined".to_string(),
            "readpatch_backend:confined-seatbelt-v1".to_string(),
            format!(
                "tests:replayed_confined={}",
                counts.suites_replayed_confined
            ),
        ] {
            if !assumptions.contains(&entry) {
                assumptions.push(entry);
            }
        }
    }
    if let Some(tests) = &run.tests
        && !tests.sandbox.is_empty()
    {
        assumptions.push(format!("tests:sandbox={}", tests.sandbox));
    }
    if let Some(remote) = &run.remote {
        assumptions.push(format!("remote:{}", remote.url));
    }
    if run.racy > 0 {
        assumptions.push(format!("engine:racy_units={}", run.racy));
    }
    if run.read_patch_verified > 0 && (run.fresh > 0 || run.shared_hits > 0) {
        replayed_verified.push(format!(
            "readpatch:verified_units={}",
            run.read_patch_verified
        ));
    }
    if let Some(aff) = &done.affected_proof {
        assumptions.push(format!(
            "affected:base={},widened={}",
            aff.base_commit, aff.widened
        ));
    }
    if run.external_path_deps > 0 {
        assumptions.push(format!("external_path_deps:{}", run.external_path_deps));
    }
    let mut unverified = Vec::new();
    if run.exit != 0 {
        unverified.push(format!("exit:{}", run.exit));
    }
    if let Some(t) = &run.tests {
        if t.no_run {
            unverified.push("tests:no_run".to_string());
        }
        if t.ignored > 0 {
            unverified.push(format!("tests:ignored={}", t.ignored));
        }
        if let Some(counts) = test_counts {
            if counts.untraced_suites > 0 {
                unverified.push(format!("tests:untraced_suites={}", counts.untraced_suites));
            }
            if counts.impure_suites > 0 {
                unverified.push(format!("tests:impure_suites={}", counts.impure_suites));
            }
        }
        if t.suites_quarantined > 0 {
            unverified.push(format!("tests:quarantined={}", t.suites_quarantined));
        }
        if t.quarantined_failed > 0 {
            unverified.push(format!("tests:quarantined_failed={}", t.quarantined_failed));
        }
        if t.flaky_suites > 0 {
            unverified.push(format!("tests:flaky={}", t.flaky_suites));
        }
        if t.suites_pruned > 0 && done.affected_proof.is_none() {
            unverified.push(format!("tests:pruned_by_filter={}", t.suites_pruned));
        }
        if t.suites_cancelled > 0 {
            unverified.push(format!("tests:cancelled={}", t.suites_cancelled));
        }
    }
    if run.test_witness_cap_exceeded() {
        unverified.push("test_witness_cap_exceeded".to_string());
    }
    if !xqua_os::is_enforced_sandbox_label(&run.sandbox) {
        unverified.push("sandbox:unenforced".to_string());
    }
    if run.read_patch_mode == "off" {
        unverified.push("readpatch:off".to_string());
    }
    if run.read_patch_untraced > 0 {
        unverified.push(format!("readpatch:unverified={}", run.read_patch_untraced));
    } else if test_counts.is_some_and(|c| c.untraced_suites > 0) && run.read_patch_mode != "off" {
        unverified.push("readpatch:unverified".to_string());
    }
    if run.read_patch_truncated > 0 {
        unverified.push(format!("readpatch:truncated={}", run.read_patch_truncated));
    }
    if done.affected_proof.is_some() {
        unverified.push("scope:affected_subset".to_string());
    }
    if run.external_path_deps > 0 {
        unverified.push("inputs:external_path_deps_outside_worktree".to_string());
    }
    if let Some(remote) = &run.remote
        && remote.errors > 0
    {
        unverified.push(format!("remote:errors={}", remote.errors));
    }
    let mut witnesses = BTreeMap::new();
    witnesses.insert("enginekey".to_string(), done.enginekey.clone());
    witnesses.insert(
        "receipt_path".to_string(),
        run.receipt_path.to_string_lossy().into_owned(),
    );
    if let Some((_, tree)) = done.inputs.iter().find(|(m, _)| m.as_str() == "worktree") {
        witnesses.insert("worktree_tree".to_string(), tree.as_str().to_string());
    }
    if let Some(aff) = &done.affected_proof {
        witnesses.insert(
            "affected_selected".to_string(),
            aff.selected_count.to_string(),
        );
    }
    if run.external_path_deps > 0 {
        witnesses.insert(
            "external_path_deps".to_string(),
            run.external_path_deps.to_string(),
        );
    }
    if let Some(remote) = &run.remote {
        witnesses.insert("remote_url".to_string(), remote.url.clone());
        witnesses.insert("remote_hits".to_string(), remote.hits.to_string());
        witnesses.insert("remote_pushes".to_string(), remote.pushes.to_string());
    }
    VerificationSummary {
        executed,
        replayed_verified,
        assumptions,
        unverified,
        witnesses,
        ..VerificationSummary::default()
    }
}

/// The action evidence body of an engine run.
fn action_body(
    actor: &Actor,
    subject: &Subject,
    argv: &[String],
    done: &EngineDone,
) -> EvidenceBody {
    let run = &done.run;
    EvidenceBody {
        v: 1,
        kind: "action".to_string(),
        actor: actor.clone(),
        subject: subject.clone(),
        command: CommandSpec {
            tool: "xqua".to_string(),
            argv: argv.to_vec(),
            cwd: ".".to_string(),
        },
        inputs: json!(
            done.inputs
                .iter()
                .map(|(mount, tree)| (mount.as_str().to_string(), tree.as_str().to_string()))
                .collect::<BTreeMap<String, String>>()
        ),
        outputs: json!([]),
        exit: run.exit,
        started_at: run.started_at,
        ended_at: run.ended_at,
        body: {
            let mut value = json!({
                "engine": "native",
                "enginekey": done.enginekey,
                "receipt": run.receipt_path,
                "state": run.state,
                "units": run.units.len(),
                "executed": run.executed,
                "fresh": run.fresh,
                "racy": run.racy,
                "unit_action_keys": run.units.iter().filter_map(|u| u.action_key.clone()).collect::<Vec<_>>(),
                "shared_hits": run.shared_hits,
                "executed_portable": run.executed_portable,
                "shared_from": run.shared_from,
            });
            if let Some(tests) = &run.tests
                && let Some(map) = value.as_object_mut()
            {
                map.insert("tests".to_string(), json!(tests));
            }
            if let Some(roots) = run.test_cache_roots()
                && (!roots.records.is_empty() || !roots.blobs.is_empty())
                && let Some(map) = value.as_object_mut()
            {
                map.insert(
                    "test_cache_roots".to_string(),
                    json!({
                        "records": roots.records,
                        "blobs": roots.blobs,
                    }),
                );
            }
            if run.external_path_deps > 0
                && let Some(map) = value.as_object_mut()
            {
                map.insert(
                    "external_path_deps".to_string(),
                    json!(run.external_path_deps),
                );
            }
            if let Some(remote) = &run.remote
                && let Some(map) = value.as_object_mut()
            {
                map.insert("remote".to_string(), json!(remote));
            }
            insert_failure_context(&mut value, done.failure_context.as_ref());
            value
        },
        proof: Some(engine_proof_summary(argv, done)),
    }
}

/// Seal the one action evidence record of an engine run.
pub fn seal_engine_run(
    home: &Home,
    host: &Host<'_>,
    actor: &Actor,
    subject: &Subject,
    argv: &[String],
    done: &EngineDone,
) -> Result<String> {
    let body = action_body(actor, subject, argv, done);
    Ok(EvidenceLog::new(home, host).append(body)?.id)
}

/// Batch a successful dev run's receipt, `build.completed`, run notes, and
/// evidence into one journal append. The f4 crash hook appends everything
/// except evidence, then aborts.
fn seal_dev_success(
    home: &Home,
    host: &Host<'_>,
    actor: &Actor,
    subject: &Subject,
    argv: &[String],
    done: &EngineDone,
) -> Result<String> {
    let run = &done.run;
    #[cfg(feature = "test-hooks")]
    let split_f4 = std::env::var("XQUA_TEST_HOOKS").ok().as_deref() == Some("1")
        && std::env::var("XQUA_TEST_DEV_KILL_AFTER").ok().as_deref() == Some("f4");
    #[cfg(not(feature = "test-hooks"))]
    let split_f4 = false;
    let mut events = vec![(
        "build.completed".to_string(),
        actor.clone(),
        subject.clone(),
        json!({
            "receipt": run.receipt_path,
            "units": run.units.len(),
            "executed": run.executed,
            "fresh": run.fresh,
            "racy": run.racy,
        }),
    )];
    for note in &run.notes {
        events.push((
            note.kind.to_string(),
            actor.clone(),
            subject.clone(),
            note.data.clone(),
        ));
    }
    let key = Receipts::new(home, host).path_key(&run.receipt_path);
    let body = (!split_f4).then(|| action_body(actor, subject, argv, done));
    let created =
        EvidenceLog::new(home, host).append_dev_batch(&key, &run.receipt, events, body)?;
    #[cfg(feature = "test-hooks")]
    if split_f4 {
        maybe_dev_kill_after("f4");
    }
    Ok(created
        .ok_or_else(|| Error::invariant("record.missing", "dev evidence was not appended"))?
        .id)
}

/// The envelope data of an engine run.
pub fn engine_value(done: &EngineDone, evidence: &str) -> Value {
    let run = &done.run;
    let mut data = json!({
        "engine": "native",
        "state": run.state,
        "exit": run.exit,
        "evidence": evidence,
        "receipt": run.receipt,
        "receipt_path": run.receipt_path,
        "enginekey": done.enginekey,
        "target_dir": done.target_dir,
        "units": run.units.len(),
        "executed": run.executed,
        "fresh": run.fresh,
        "racy": run.racy,
        "shared_hits": run.shared_hits,
        "executed_portable": run.executed_portable,
        "read_patch_mode": run.read_patch_mode,
        "read_patch_backend": run.read_patch_backend,
        "read_patch_verified": run.read_patch_verified,
        "read_patch_untraced": run.read_patch_untraced,
        "read_patch_truncated": run.read_patch_truncated,
        "diagnosis": run.diagnosis,
        "diagnostics": run.diagnostics,
        // The whole process so far: every durable write of the run,
        // including the events and evidence after the receipt (the 2-fsync warm no-op budget).
        "io": io_value(),
    });
    if let Some(artifacts) = &run.uplifted_artifacts
        && let Some(map) = data.as_object_mut()
    {
        map.insert("artifacts".to_string(), json!(artifacts));
    }
    if let Some(tests) = &run.tests
        && let Some(map) = data.as_object_mut()
    {
        map.insert("tests".to_string(), json!(tests));
    }
    if let Some(fallback) = &run.fallback_stderr
        && let Some(map) = data.as_object_mut()
    {
        map.insert("fallback_stderr".to_string(), json!(fallback));
    }
    if run.external_path_deps > 0
        && let Some(map) = data.as_object_mut()
    {
        map.insert(
            "external_path_deps".to_string(),
            json!(run.external_path_deps),
        );
    }
    if let Some(why_rerun) = &run.why_rerun
        && let Some(map) = data.as_object_mut()
    {
        map.insert("why_rerun".to_string(), json!(why_rerun));
    }
    if let Some(remote) = &run.remote
        && let Some(map) = data.as_object_mut()
    {
        map.insert("remote".to_string(), json!(remote));
    }
    crate::remote::insert_unapproved(&mut data, done.remote_unapproved.as_ref());
    insert_failure_context(&mut data, done.failure_context.as_ref());
    if let Some(cm) = &done.check_mutated
        && cm.triggered
        && let Some(map) = data.as_object_mut()
    {
        map.insert("check_mutated".to_string(), json!(cm));
    }
    data
}

/// Whether this system limits which paths a program in a sandbox of `mode` can
/// use.
pub(crate) fn sandbox_enforced(mode: xqua_os::SandboxMode, network: bool) -> bool {
    xqua_os::predict_status(&xqua_os::SandboxPolicy {
        mode,
        network,
        ..xqua_os::SandboxPolicy::default()
    })
    .is_ok_and(|status| status.is_enforced())
}

fn bridge_sandbox(
    paths: &(
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
    ),
    mode: xqua_os::SandboxMode,
    network: bool,
) -> xqua_os::SandboxPolicy {
    let (workspace_root, target_dir, build_dir, cargo_home, vendor_dir, rustc) = paths;
    let mut ro = Vec::new();
    if let Some(dir) = xqua_os::toolchain_root(rustc) {
        ro.push(dir);
    }
    if let Some(dir) = xqua_os::toolchain_link_root(rustc) {
        ro.push(dir);
    }
    ro.push(rustc.clone());
    let mut optional = xqua_os::system_optional_ro(network);
    optional.push(vendor_dir.clone());
    xqua_os::SandboxPolicy {
        mode,
        ro_paths: ro,
        rw_paths: vec![
            workspace_root.clone(),
            target_dir.clone(),
            build_dir.clone(),
            cargo_home.clone(),
        ],
        optional_ro_paths: optional,
        deny_ro_paths: Vec::new(),
        ro_override_paths: Vec::new(),
        rw_files: vec![xqua_os::dev_null()],
        network,
        own_loopback: false,
        own_pty: false,
        held_dirs: Vec::new(),
    }
}

fn io_value() -> Value {
    let io = xqua_os::io_stats();
    json!({"fsyncs": io.fsyncs, "dirs_read": io.dirs_read})
}

/// Run the native engine and seal its action evidence, flushing the
/// write-ahead barrier and dropping all engine locks before returning.
/// This is the only production site that constructs
/// [`xqua_os::WriteAhead`] and [`xqua_os::WalFs`].
#[allow(clippy::too_many_arguments)]
pub fn run_engine_exec(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    args: &xqua_engine::EngineArgs,
    json: bool,
    sandbox_mode: xqua_os::SandboxMode,
    cwd: &Path,
    remote_flags: crate::remote::RemoteFlags,
) -> Result<ExecBuild> {
    run_engine_exec_with_opts(
        home,
        host,
        context,
        args,
        json,
        sandbox_mode,
        cwd,
        None,
        remote_flags,
        true,
        None,
    )
}

/// Like [`run_engine_exec`], attaching optional `--affected` proof metadata
/// onto [`EngineDone`] before sealing the evidence record.
///
/// With `seal` and a `failure_budget`, a failing run flushes the write-ahead
/// barrier, assembles the one-shot failure context on the raw `host` (intel
/// ranks `31..32`), seals evidence (`80`), then appends `build.failed` (`90`).
#[allow(clippy::too_many_arguments)]
pub fn run_engine_exec_with_opts(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    args: &xqua_engine::EngineArgs,
    json: bool,
    sandbox_mode: xqua_os::SandboxMode,
    cwd: &Path,
    affected: Option<AffectedProofMeta>,
    remote_flags: crate::remote::RemoteFlags,
    seal: bool,
    failure_budget: Option<usize>,
) -> Result<ExecBuild> {
    let failure_path = seal && failure_budget.is_some();
    #[cfg(feature = "test-hooks")]
    let raw_hook_fs = WalFailFs::new(host.fs);
    #[cfg(feature = "test-hooks")]
    let base_fs: &dyn xqua_os::Fs = &raw_hook_fs;
    #[cfg(not(feature = "test-hooks"))]
    let base_fs: &dyn xqua_os::Fs = host.fs;

    let wal = xqua_os::WriteAhead::new();
    let wal_fs = xqua_os::WalFs::new(base_fs, &wal);
    let dev_host = Host::new(&wal_fs, host.clock, host.fp);
    let finish = (|| -> Result<ExecBuild> {
        let mut done = execute_engine_with_opts(
            home,
            &dev_host,
            context,
            args,
            Purpose::Dev,
            None,
            json,
            sandbox_mode,
            false,
            cwd,
            None,
            remote_flags,
            failure_path,
        )?;
        done.affected_proof = affected;
        let home = &home.renew_lock_deadline(dev_host.clock.mono_ns());
        let evidence = if !seal {
            String::new()
        } else if done.run.exit == 0 {
            seal_dev_success(
                home,
                &dev_host,
                &actor_for(context),
                &subject_for(context),
                args.argv(),
                &done,
            )?
        } else if failure_path {
            dev_host.barrier()?;
            done.failure_context = failure_context_for(
                home,
                host,
                failure_budget,
                done.run.exit,
                json,
                &done.workspace_root,
                |ws_root| {
                    crate::intel::failure_seeds(
                        &done.run.diagnostics,
                        &done.workspace_root,
                        ws_root,
                    )
                },
            );
            let home = &home.renew_lock_deadline(host.clock.mono_ns());
            let sealed = seal_engine_run(
                home,
                &dev_host,
                &actor_for(context),
                &subject_for(context),
                args.argv(),
                &done,
            );
            let _ = EventLog::new(home, &dev_host).append(
                "build.failed",
                actor_for(context),
                subject_for(context),
                engine_failed_event(&done.run),
            );
            sealed?
        } else {
            seal_engine_run(
                home,
                &dev_host,
                &actor_for(context),
                &subject_for(context),
                args.argv(),
                &done,
            )?
        };
        #[cfg(feature = "test-hooks")]
        maybe_dev_kill_after("f5");
        if done.run.tests.is_some() {
            let ws_opt = xqua_workspace::Workspaces::new(home, host)
                .find_nearest(&done.workspace_root)
                .ok()
                .flatten();
            let law_globs: Vec<String> = ws_opt
                .as_ref()
                .map(|ws| ws.laws.paths.clone())
                .unwrap_or_default();
            let session_base = context.session.as_ref().and_then(|rec| {
                rec.repos
                    .iter()
                    .find(|r| r.repo_id == context.repo_id)
                    .map(|r| r.base_commit.as_str())
            });
            if let Ok(cm) = xqua_intel::compute_check_mutation(
                home,
                host,
                &done.workspace_root,
                None,
                session_base,
                &law_globs,
            ) && cm.triggered
            {
                if !json {
                    eprintln!(
                        "warning: check_mutated: {} finding(s); run `xqua laws check` for details",
                        cm.findings.len()
                    );
                }
                done.check_mutated = Some(cm);
            }
        }
        let data = engine_value(&done, &evidence);
        Ok(ExecBuild { done, data })
    })();
    if !wal.is_unarmed() {
        let _ = dev_host.barrier();
    }
    let result = match finish {
        Ok(ok) => match wal.failure() {
            Some(failure) => Err(failure),
            None => Ok(ok),
        },
        Err(error) => Err(wal.failure().unwrap_or(error)),
    };
    if result.is_ok() {
        let home = &home.renew_lock_deadline(host.clock.mono_ns());
        let _ = EventLog::new(home, host).drain_notices_if_any();
    }
    result
}

/// Run `xqua build|check|test|clippy` on the native engine and seal its action
/// evidence.
fn run_engine(
    home: &Home,
    host: &Host<'_>,
    cli: &BridgeCli,
    args: &xqua_engine::EngineArgs,
    seal: bool,
) -> Result<(Value, i32)> {
    let cwd = effective_cwd(cli)?;
    let (context, canon_mp) =
        resolve_context_for_manifest(home, host, cli.input.as_deref(), &cwd, args.manifest_path())?;
    let mut effective_args = args.clone();
    if let Some(mp) = canon_mp {
        effective_args.set_manifest_path(mp);
    }
    apply_dev_filter_prune(home, host, &context, &cwd, &mut effective_args)?;
    let sandbox_mode = home.config(host)?.build_sandbox;
    let built = run_engine_exec_with_opts(
        home,
        host,
        &context,
        &effective_args,
        cli.json,
        sandbox_mode,
        &cwd,
        None,
        crate::remote::RemoteFlags {
            no_remote: cli.no_remote,
            remote_require: cli.remote_require,
        },
        seal,
        cli.failure_budget(),
    )?;
    let exit = built.done.run.exit;
    Ok((built.data, exit))
}

pub(crate) fn session_base_commit(context: &Context) -> Option<String> {
    context.session.as_ref().and_then(|record| {
        record
            .repos
            .iter()
            .find(|r| r.repo_id == context.repo_id)
            .map(|r| r.base_commit.clone())
    })
}

fn to_engine_affected_filter(
    targets: &[xqua_intel::AffectedTarget],
) -> xqua_engine::AffectedFilter {
    let set = targets
        .iter()
        .map(|t| xqua_engine::AffectedTarget {
            package: t.package.clone(),
            kind: match t.kind {
                xqua_intel::AffectedTargetKind::Lib => xqua_engine::AffectedTargetKind::Lib,
                xqua_intel::AffectedTargetKind::Bin => xqua_engine::AffectedTargetKind::Bin,
                xqua_intel::AffectedTargetKind::Test => xqua_engine::AffectedTargetKind::Test,
                xqua_intel::AffectedTargetKind::Doctest => xqua_engine::AffectedTargetKind::Doctest,
            },
            name: t.name.clone(),
        })
        .collect();
    xqua_engine::AffectedFilter::Test(set)
}

fn intel_check_kind_to_engine(kind: xqua_intel::CheckTargetKind) -> xqua_engine::CheckTargetKind {
    match kind {
        xqua_intel::CheckTargetKind::Lib => xqua_engine::CheckTargetKind::Lib,
        xqua_intel::CheckTargetKind::LibTest => xqua_engine::CheckTargetKind::LibTest,
        xqua_intel::CheckTargetKind::Bin => xqua_engine::CheckTargetKind::Bin,
        xqua_intel::CheckTargetKind::BinTest => xqua_engine::CheckTargetKind::BinTest,
        xqua_intel::CheckTargetKind::Test => xqua_engine::CheckTargetKind::Test,
    }
}

fn engine_check_kind_to_intel(kind: xqua_engine::CheckTargetKind) -> xqua_intel::CheckTargetKind {
    match kind {
        xqua_engine::CheckTargetKind::Lib => xqua_intel::CheckTargetKind::Lib,
        xqua_engine::CheckTargetKind::LibTest => xqua_intel::CheckTargetKind::LibTest,
        xqua_engine::CheckTargetKind::Bin => xqua_intel::CheckTargetKind::Bin,
        xqua_engine::CheckTargetKind::BinTest => xqua_intel::CheckTargetKind::BinTest,
        xqua_engine::CheckTargetKind::Test => xqua_intel::CheckTargetKind::Test,
    }
}

pub(crate) fn to_engine_affected_check_filter(
    targets: &[xqua_intel::AffectedCheckTarget],
) -> xqua_engine::AffectedFilter {
    let set = targets
        .iter()
        .map(|t| xqua_engine::AffectedCheckTarget {
            package: t.package.clone(),
            kind: intel_check_kind_to_engine(t.kind),
            name: t.name.clone(),
        })
        .collect();
    xqua_engine::AffectedFilter::Check(set)
}

fn engine_target_to_intel(t: &xqua_engine::AffectedTarget) -> xqua_intel::AffectedTarget {
    xqua_intel::AffectedTarget {
        package: t.package.clone(),
        kind: match t.kind {
            xqua_engine::AffectedTargetKind::Lib => xqua_intel::AffectedTargetKind::Lib,
            xqua_engine::AffectedTargetKind::Bin => xqua_intel::AffectedTargetKind::Bin,
            xqua_engine::AffectedTargetKind::Test => xqua_intel::AffectedTargetKind::Test,
            xqua_engine::AffectedTargetKind::Doctest => xqua_intel::AffectedTargetKind::Doctest,
        },
        name: t.name.clone(),
    }
}

pub(crate) fn engine_check_target_to_intel(
    t: &xqua_engine::AffectedCheckTarget,
) -> xqua_intel::AffectedCheckTarget {
    xqua_intel::AffectedCheckTarget {
        package: t.package.clone(),
        kind: engine_check_kind_to_intel(t.kind),
        name: t.name.clone(),
    }
}

pub(crate) enum SelectedAffectedTargets<'a> {
    Test(&'a [xqua_intel::AffectedTarget]),
    Check(&'a [xqua_intel::AffectedCheckTarget]),
}

pub(crate) fn affected_metadata_json(
    impact: &xqua_intel::ImpactReport,
    granularity: &str,
    selected_targets: SelectedAffectedTargets<'_>,
    skipped_all: bool,
) -> Value {
    let (affected_packages, affected_targets, selected_value) = match selected_targets {
        SelectedAffectedTargets::Test(selected) => (
            json!(impact.affected_packages),
            json!(impact.affected_targets),
            json!(selected),
        ),
        SelectedAffectedTargets::Check(selected) => (
            json!(impact.affected_check_packages),
            json!(impact.affected_check_targets),
            json!(selected),
        ),
    };
    json!({
        "base_commit": impact.base_commit,
        "base_source": impact.base_source,
        "granularity": granularity,
        "widened": impact.widened,
        "fallback_reasons": impact.fallback_reasons,
        "changed_files": impact.changed_files.len(),
        "affected_packages": affected_packages,
        "affected_targets": affected_targets,
        "selected_targets": selected_value,
        "skipped_all": skipped_all,
    })
}

/// Mark the data of a `test --affected` run that selected no test although files
/// changed, so that exit `0` is not mistaken for a tested change.
fn note_affected_empty(data: &mut Value, impact: &xqua_intel::ImpactReport) {
    if impact.changed_files.is_empty() {
        return;
    }
    if let Some(map) = data.as_object_mut() {
        map.insert("affected_empty".to_string(), json!(true));
        map.insert(
            "changed_files".to_string(),
            json!(impact.changed_files.len()),
        );
    }
}

pub(crate) fn relevant_engine_check_targets(
    argv: &[String],
    targets: &[xqua_intel::AffectedCheckTarget],
) -> Vec<xqua_intel::AffectedCheckTarget> {
    let rest = argv.get(2..).unwrap_or(&[]);
    let before_sep = match rest.iter().position(|t| t == "--") {
        Some(pos) => &rest[..pos],
        None => rest,
    };
    let has_lib = before_sep.iter().any(|t| t == "--lib");
    let has_bins = before_sep.iter().any(|t| t == "--bins");
    let has_bin = before_sep
        .iter()
        .any(|t| t == "--bin" || t.starts_with("--bin="));
    let has_tests = before_sep.iter().any(|t| t == "--tests");
    let has_test = before_sep
        .iter()
        .any(|t| t == "--test" || t.starts_with("--test="));
    let has_examples = before_sep.iter().any(|t| t == "--examples");
    let has_example = before_sep
        .iter()
        .any(|t| t == "--example" || t.starts_with("--example="));
    let has_all_targets = before_sep.iter().any(|t| t == "--all-targets");
    let any_selector = has_lib
        || has_bins
        || has_bin
        || has_tests
        || has_test
        || has_examples
        || has_example
        || has_all_targets;

    targets
        .iter()
        .filter(|t| match t.kind {
            xqua_intel::CheckTargetKind::Lib => {
                !any_selector || has_lib || has_tests || has_all_targets
            }
            xqua_intel::CheckTargetKind::LibTest => has_tests || has_all_targets,
            xqua_intel::CheckTargetKind::Bin => {
                !any_selector || has_bins || has_all_targets || has_bin
            }
            xqua_intel::CheckTargetKind::BinTest => has_tests || has_all_targets,
            xqua_intel::CheckTargetKind::Test => has_tests || has_all_targets || has_test,
        })
        .cloned()
        .collect()
}

/// Add the affected targets with `test = false` when `argv` names targets, since
/// `test = false` only takes them out of the default selection. Which of them the
/// flags select is up to the engine or cargo.
fn include_named_targets(impact: &mut xqua_intel::ImpactReport, argv: &[String]) {
    let names_targets = argv.iter().take_while(|t| *t != "--").any(|t| {
        matches!(
            t.as_str(),
            "--lib" | "--bin" | "--bins" | "--example" | "--examples" | "--test" | "--all-targets"
        ) || t.starts_with("--bin=")
            || t.starts_with("--example=")
            || t.starts_with("--test=")
    });
    if !names_targets {
        return;
    }
    let named = std::mem::take(&mut impact.disabled_targets);
    impact
        .affected_packages
        .extend(named.iter().map(|t| t.package.clone()));
    impact.affected_packages.sort();
    impact.affected_packages.dedup();
    impact.affected_targets.extend(named);
    impact.affected_targets.sort();
}

/// Run `xqua check|clippy|test --affected` on the native engine (R8, R10).
fn run_engine_affected(
    home: &Home,
    host: &Host<'_>,
    cli: &BridgeCli,
    args: &mut xqua_engine::EngineArgs,
    seal: bool,
) -> Result<(Value, i32)> {
    let cwd = effective_cwd(cli)?;
    let (context, canon_mp) =
        resolve_context_for_manifest(home, host, cli.input.as_deref(), &cwd, args.manifest_path())?;
    if let Some(mp) = &canon_mp {
        args.set_manifest_path(mp.clone());
    }
    let policy_dir_buf = canon_mp
        .as_deref()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf);
    let policy_dir = policy_dir_buf.as_deref().unwrap_or(&cwd);
    let session_base = if cli.base.is_none() {
        session_base_commit(&context)
    } else {
        None
    };
    let mut impact = crate::intel::compute_impact_auto(
        home,
        host,
        policy_dir,
        &xqua_intel::ImpactRequest {
            base_ref: cli.base.clone(),
            session_base_commit: session_base,
            files: None,
        },
        cli.allow_daemon_auto_start,
    )?;

    let is_check_mode = matches!(
        args.mode(),
        xqua_engine::Mode::Check | xqua_engine::Mode::Clippy
    );
    let widen_reason = if is_check_mode {
        crate::affected_guard::lockfile_delta_widen_reason(
            host,
            home,
            Path::new(&impact.workspace_root),
            args.mode() == xqua_engine::Mode::Clippy,
            args.argv(),
            &impact.fallback_reasons,
        )
    } else {
        None
    };
    let mut selected_tests_plan: Option<Vec<xqua_intel::SelectedTargetTests>> = None;
    let granularity_label =
        if !is_check_mode && cli.granularity == Some(xqua_intel::TestGranularity::Test) {
            "test"
        } else {
            "target"
        };
    let (targets_empty, selected_count) = if let Some(reason) = widen_reason {
        if !impact.fallback_reasons.iter().any(|r| r == reason) {
            impact.fallback_reasons.push(reason.to_string());
        }
        impact.widened = xqua_intel::WideningScope::Workspace;
        args.affected_filter = None;
        (false, impact.affected_check_targets.len())
    } else if is_check_mode {
        args.affected_filter = Some(to_engine_affected_check_filter(
            &impact.affected_check_targets,
        ));
        let count =
            relevant_engine_check_targets(args.argv(), &impact.affected_check_targets).len();
        (count == 0, count)
    } else {
        include_named_targets(&mut impact, args.argv());
        if cli.granularity == Some(xqua_intel::TestGranularity::Test) {
            let reach = xqua_intel::compute_test_reachability(home, host, policy_dir, &impact)?;
            let mut keep = std::collections::BTreeSet::new();
            let mut per_target = std::collections::BTreeMap::new();
            for st in &reach.per_target {
                if st.wide_target || !st.tests.is_empty() {
                    keep.insert((st.package.clone(), st.target_kind, st.target_name.clone()));
                }
                if !st.wide_target && !st.tests.is_empty() {
                    let kind_str = match st.target_kind {
                        xqua_intel::AffectedTargetKind::Lib => "lib",
                        xqua_intel::AffectedTargetKind::Bin => "bin",
                        xqua_intel::AffectedTargetKind::Test => "test",
                        xqua_intel::AffectedTargetKind::Doctest => "doctest",
                    };
                    per_target.insert(
                        (
                            st.package.clone(),
                            kind_str.to_string(),
                            st.target_name.clone(),
                        ),
                        st.tests.clone(),
                    );
                }
            }
            impact
                .affected_targets
                .retain(|t| keep.contains(&(t.package.clone(), t.kind, t.name.clone())));
            args.set_per_target_tests(per_target);
            selected_tests_plan = Some(reach.per_target);
        }
        args.affected_filter = Some(to_engine_affected_filter(&impact.affected_targets));
        let count = impact.affected_targets.len();
        (count == 0, count)
    };

    // R10: even on empty diff (or #[cfg(test)]-only edits in default check/clippy),
    // validate manifests, packages, targets, and features via plan + prepare before
    // returning exit 0 (zero rustc or test runs).
    if targets_empty {
        let (ctx, _) = build_context_for_manifest(
            home,
            host,
            &context,
            Purpose::Dev,
            &cwd,
            args.manifest_path(),
        )?;
        let cas = Cas::new(home, host);
        let config = home.config(host)?;
        let plan = xqua_engine::plan_with_cwd(host, home, &cas, &ctx, args, &config, &cwd)?;
        let progress = xqua_engine::resolve_progress_level(
            args.progress(),
            args.quiet(),
            cli.json,
            std::io::stderr().is_terminal(),
        );
        let prepared = xqua_engine::prepare(host, home, &cas, plan, progress)?;
        drop(prepared);

        let mut data = if is_check_mode {
            json!({
                "engine": "native",
                "state": "exited",
                "exit": 0,
                "units": 0,
                "executed": 0,
                "fresh": 0,
                "racy": 0,
                "diagnostics": xqua_build::DiagnosticsReport::default(),
                "affected": affected_metadata_json(
                    &impact,
                    "target",
                    SelectedAffectedTargets::Check(&[]),
                    true,
                ),
            })
        } else {
            let no_run = args.argv().iter().any(|t| t == "--no-run");
            json!({
                "engine": "native",
                "state": "exited",
                "exit": 0,
                "units": 0,
                "executed": 0,
                "fresh": 0,
                "racy": 0,
                "diagnostics": xqua_build::DiagnosticsReport::default(),
                "tests": {
                    "suites": 0,
                    "passed": 0,
                    "failed": 0,
                    "ignored": 0,
                    "doctests_passed": 0,
                    "doctests_failed": 0,
                    "no_run": no_run,
                },
                "affected": affected_metadata_json(
                    &impact,
                    granularity_label,
                    SelectedAffectedTargets::Test(&[]),
                    true,
                ),
            })
        };
        if !is_check_mode {
            note_affected_empty(&mut data, &impact);
        }
        if args.why_rerun()
            && let Some(map) = data.as_object_mut()
        {
            map.insert("why_rerun".to_string(), json!([]));
        }
        return Ok((data, 0));
    }

    let sandbox_mode = home.config(host)?.build_sandbox;
    apply_dev_filter_prune(home, host, &context, &cwd, args)?;
    let affected_proof = AffectedProofMeta {
        base_commit: impact.base_commit.clone().unwrap_or_default(),
        widened: impact.widened.as_str().to_string(),
        selected_count,
    };
    let built = run_engine_exec_with_opts(
        home,
        host,
        &context,
        args,
        cli.json,
        sandbox_mode,
        &cwd,
        Some(affected_proof),
        crate::remote::RemoteFlags {
            no_remote: cli.no_remote,
            remote_require: cli.remote_require,
        },
        seal,
        cli.failure_budget(),
    )?;
    let affected = if is_check_mode {
        let selected_targets: Vec<xqua_intel::AffectedCheckTarget> = built
            .done
            .selected_check_targets
            .iter()
            .map(engine_check_target_to_intel)
            .collect();
        let skipped_all = selected_targets.is_empty();
        affected_metadata_json(
            &impact,
            "target",
            SelectedAffectedTargets::Check(&selected_targets),
            skipped_all,
        )
    } else {
        let selected_targets: Vec<xqua_intel::AffectedTarget> = built
            .done
            .selected_test_targets
            .iter()
            .map(engine_target_to_intel)
            .collect();
        let skipped_all = selected_targets.is_empty();
        let mut meta = affected_metadata_json(
            &impact,
            granularity_label,
            SelectedAffectedTargets::Test(&selected_targets),
            skipped_all,
        );
        if let Some(ref sel) = selected_tests_plan
            && let Some(obj) = meta.as_object_mut()
        {
            obj.insert("selected_tests".to_string(), json!(sel));
        }
        meta
    };
    let mut data = built.data;
    if !is_check_mode && affected["skipped_all"] == true {
        note_affected_empty(&mut data, &impact);
    }
    if let Some(map) = data.as_object_mut() {
        map.insert("affected".to_string(), affected);
    }
    Ok((data, built.done.run.exit))
}

/// Run `xqua check|clippy|test --affected --via cargo` enforcing the R10 Subset Law.
fn run_bridge_affected(
    home: &Home,
    host: &Host<'_>,
    cli: &BridgeCli,
    args: &BridgeArgs,
) -> Result<(Value, i32)> {
    let is_check_mode = match args.sub() {
        xqua_bridge::Sub::Check | xqua_bridge::Sub::Clippy => true,
        xqua_bridge::Sub::Test => false,
        xqua_bridge::Sub::Build | xqua_bridge::Sub::Rustc => {
            return Err(Error::usage(
                "intel.unsupported_affected_subcommand",
                "--affected is only supported on `xqua check`, `xqua lint`, `xqua clippy`, and `xqua test`",
            ));
        }
    };
    let cwd = effective_cwd(cli)?;
    let canon_cwd = host.fs.canonicalize(&cwd).unwrap_or_else(|_| cwd.clone());
    let context = resolve_context(home, host, cli.input.as_deref(), &cwd)?;
    let session_base = if cli.base.is_none() {
        session_base_commit(&context)
    } else {
        None
    };
    let mut impact = crate::intel::compute_impact_auto(
        home,
        host,
        &cwd,
        &xqua_intel::ImpactRequest {
            base_ref: cli.base.clone(),
            session_base_commit: session_base,
            files: None,
        },
        cli.allow_daemon_auto_start,
    )?;
    if !is_check_mode {
        include_named_targets(&mut impact, args.cargo_args());
    }

    let skipped_json = |impact: &xqua_intel::ImpactReport| -> Value {
        let selected = if is_check_mode {
            SelectedAffectedTargets::Check(&[])
        } else {
            SelectedAffectedTargets::Test(&[])
        };
        let mut data = json!({
            "state": "exited",
            "exit": 0,
            "affected": affected_metadata_json(impact, "package", selected, true),
        });
        if !is_check_mode {
            note_affected_empty(&mut data, impact);
        }
        data
    };

    let (relevant_check_targets, relevant_packages): (
        Vec<xqua_intel::AffectedCheckTarget>,
        Vec<String>,
    ) = if is_check_mode {
        let sep_pos = args
            .cargo_args()
            .iter()
            .position(|t| t == "--")
            .unwrap_or(args.cargo_args().len());
        let before = &args.cargo_args()[..sep_pos];
        let include_tests = before.iter().any(|t| {
            t == "--tests" || t == "--all-targets" || t == "--test" || t.starts_with("--test=")
        });
        let relevant_targets: Vec<xqua_intel::AffectedCheckTarget> = impact
            .affected_check_targets
            .iter()
            .filter(|t| {
                include_tests
                    || matches!(
                        t.kind,
                        xqua_intel::CheckTargetKind::Lib | xqua_intel::CheckTargetKind::Bin
                    )
            })
            .cloned()
            .collect();
        if relevant_targets.is_empty() {
            return Ok((skipped_json(&impact), 0));
        }
        let pkgs: Vec<String> = relevant_targets
            .iter()
            .map(|t| t.package.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        (relevant_targets, pkgs)
    } else {
        if impact.affected_targets.is_empty() {
            return Ok((skipped_json(&impact), 0));
        }
        (Vec::new(), impact.affected_packages.clone())
    };

    let ws_root = PathBuf::from(&impact.workspace_root);
    let root_manifest = ws_root.join("Cargo.toml");
    let ws = xqua_eco_rust::manifest::load_workspace(host, &root_manifest)?;
    let root_info = xqua_eco_rust::build_manifest::parse_root(host, &root_manifest)?;

    let (effective_args, surviving_pkgs) = if impact.widened == xqua_intel::WideningScope::Workspace
    {
        let surviving = rewrite_cargo_args_for_affected(
            args.cargo_args(),
            &ws,
            root_info.default_members.as_deref(),
            &canon_cwd,
            &relevant_packages,
        )?
        .map(|(_, pkgs)| pkgs)
        .unwrap_or_default();
        (args.clone(), surviving)
    } else {
        let Some((rewritten, surviving)) = rewrite_cargo_args_for_affected(
            args.cargo_args(),
            &ws,
            root_info.default_members.as_deref(),
            &canon_cwd,
            &relevant_packages,
        )?
        else {
            return Ok((skipped_json(&impact), 0));
        };
        let mut full = vec![
            "xqua".to_string(),
            args.sub().as_str().to_string(),
            "--via".to_string(),
            "cargo".to_string(),
        ];
        full.extend(rewritten);
        let parsed = xqua_bridge::parse_bridge_argv(&full)?
            .ok_or_else(|| Error::invariant("intel.bridge_rewrite", "bridge rewrite failed"))?;
        (parsed, surviving)
    };

    let surviving_set: BTreeSet<&str> = surviving_pkgs.iter().map(String::as_str).collect();
    let sandbox_mode = home.config(host)?.build_sandbox;
    let done = execute_bridge(
        home,
        host,
        &context,
        &effective_args,
        Purpose::Dev,
        None,
        cli.json,
        sandbox_mode,
        false,
        &cwd,
    )?;
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let actor = actor_for(&context);
    let subject = subject_for(&context);
    let evidence = seal_action(
        home,
        host,
        &actor,
        &subject,
        &done.spec,
        &done.record,
        false,
    )?;
    let exit = done.record.outcome.exit_code();
    let affected = if is_check_mode {
        let selected_targets: Vec<xqua_intel::AffectedCheckTarget> = relevant_check_targets
            .into_iter()
            .filter(|t| surviving_set.contains(t.package.as_str()))
            .collect();
        affected_metadata_json(
            &impact,
            "package",
            SelectedAffectedTargets::Check(&selected_targets),
            false,
        )
    } else {
        let selected_targets: Vec<xqua_intel::AffectedTarget> = impact
            .affected_targets
            .iter()
            .filter(|t| surviving_set.contains(t.package.as_str()))
            .cloned()
            .collect();
        affected_metadata_json(
            &impact,
            "package",
            SelectedAffectedTargets::Test(&selected_targets),
            false,
        )
    };
    let data = json!({
        "key": done.record.key,
        "replayed": false,
        "state": done.record.outcome.as_str(),
        "exit": exit,
        "stdout_blob": done.record.stdout_blob,
        "stderr_blob": done.record.stderr_blob,
        "stdout_truncated": done.record.stdout_truncated,
        "stderr_truncated": done.record.stderr_truncated,
        "session": done.record.session,
        "checkout": done.record.checkout,
        "evidence": evidence,
        "receipt": done.receipt,
        "receipt_path": done.receipt_path,
        "buildkey": done.receipt.get("buildkey"),
        "vendor_id": done.receipt.get("vendor_id"),
        "diagnosis": done.diagnosis,
        "affected": affected,
    });
    Ok((data, exit))
}

/// R10 Subset Law for `--via cargo`: compute user scope (`-p`, `--workspace`, `cwd`,
/// `default-members`), subtract `--exclude`, intersect with `affected_packages`, and
/// rewrite cargo args before `--` to pass `-p <pkg>` for each surviving package.
/// Returns `(rewritten_cargo_args, surviving_packages)` when at least one package survives.
fn rewrite_cargo_args_for_affected(
    cargo_args: &[String],
    ws: &xqua_eco_rust::manifest::Workspace,
    default_members: Option<&[PathBuf]>,
    cwd: &Path,
    affected_packages: &[String],
) -> Result<Option<(Vec<String>, Vec<String>)>> {
    let sep_pos = cargo_args
        .iter()
        .position(|t| t == "--")
        .unwrap_or(cargo_args.len());
    let before = &cargo_args[..sep_pos];
    let after = &cargo_args[sep_pos..];

    let mut user_pkgs: Vec<String> = Vec::new();
    let mut user_workspace = false;
    let mut excludes: BTreeSet<String> = BTreeSet::new();
    let mut stripped_before: Vec<String> = Vec::new();

    let mut i = 0;
    while i < before.len() {
        let tok = before[i].as_str();
        if tok == "--workspace" || tok == "--all" {
            user_workspace = true;
            i += 1;
        } else if tok == "-p" || tok == "--package" {
            if let Some(val) = before.get(i + 1) {
                user_pkgs.push(val.clone());
                i += 2;
            } else {
                stripped_before.push(tok.to_string());
                i += 1;
            }
        } else if let Some(val) = tok.strip_prefix("--package=") {
            user_pkgs.push(val.to_string());
            i += 1;
        } else if let Some(val) = tok.strip_prefix("-p")
            && !val.is_empty()
        {
            user_pkgs.push(val.to_string());
            i += 1;
        } else if tok == "--exclude" {
            if let Some(val) = before.get(i + 1) {
                excludes.insert(val.clone());
                i += 2;
            } else {
                stripped_before.push(tok.to_string());
                i += 1;
            }
        } else if let Some(val) = tok.strip_prefix("--exclude=") {
            excludes.insert(val.to_string());
            i += 1;
        } else {
            stripped_before.push(tok.to_string());
            i += 1;
        }
    }

    let norm_cwd = xqua_intel::normalize_fs_path(cwd);
    let all_members: Vec<String> = ws.members.iter().map(|m| m.name.clone()).collect();
    let cwd_member = ws
        .members
        .iter()
        .filter(|m| norm_cwd.starts_with(xqua_intel::normalize_fs_path(&m.dir)))
        .max_by_key(|m| m.dir.components().count())
        .map(|m| m.name.clone());
    let norm_root = xqua_intel::normalize_fs_path(&ws.root);
    let root_package = ws
        .members
        .iter()
        .find(|m| xqua_intel::normalize_fs_path(&m.dir) == norm_root)
        .map(|m| m.name.clone());

    let base_scope: BTreeSet<String> = if !user_pkgs.is_empty() {
        user_pkgs.into_iter().collect()
    } else if user_workspace {
        all_members.into_iter().collect()
    } else if let Some(member) = cwd_member
        && Some(&member) != root_package.as_ref()
    {
        BTreeSet::from([member])
    } else if let Some(defaults) = default_members {
        let norm_defaults: BTreeSet<PathBuf> = defaults
            .iter()
            .map(|p| xqua_intel::normalize_fs_path(p))
            .collect();
        ws.members
            .iter()
            .filter(|m| norm_defaults.contains(&xqua_intel::normalize_fs_path(&m.dir)))
            .map(|m| m.name.clone())
            .collect()
    } else if let Some(root) = root_package {
        BTreeSet::from([root])
    } else {
        all_members.into_iter().collect()
    };

    let affected_set: BTreeSet<&str> = affected_packages.iter().map(String::as_str).collect();
    let surviving: Vec<String> = base_scope
        .into_iter()
        .filter(|pkg| !excludes.contains(pkg) && affected_set.contains(pkg.as_str()))
        .collect();

    if surviving.is_empty() {
        return Ok(None);
    }

    let mut out = stripped_before;
    for pkg in &surviving {
        out.push("-p".to_string());
        out.push(pkg.clone());
    }
    out.extend(after.iter().cloned());
    Ok(Some((out, surviving)))
}

#[cfg(feature = "test-hooks")]
fn maybe_dev_kill_after(stage: &str) {
    if std::env::var("XQUA_TEST_HOOKS").ok().as_deref() == Some("1")
        && std::env::var("XQUA_TEST_DEV_KILL_AFTER").ok().as_deref() == Some(stage)
    {
        std::process::abort();
    }
}

#[cfg(feature = "test-hooks")]
struct WalFailFs<'a> {
    inner: &'a dyn xqua_os::Fs,
    fail_wal: bool,
}

#[cfg(feature = "test-hooks")]
impl<'a> WalFailFs<'a> {
    fn new(inner: &'a dyn xqua_os::Fs) -> Self {
        let fail_wal = std::env::var("XQUA_TEST_HOOKS").ok().as_deref() == Some("1")
            && std::env::var("XQUA_TEST_WAL_FAIL").ok().as_deref() == Some("1");
        Self { inner, fail_wal }
    }
}

#[cfg(feature = "test-hooks")]
impl xqua_os::Fs for WalFailFs<'_> {
    fn read(&self, p: &Path) -> std::io::Result<Vec<u8>> {
        self.inner.read(p)
    }
    fn open_read(&self, p: &Path) -> std::io::Result<Box<dyn std::io::Read>> {
        self.inner.open_read(p)
    }
    fn read_range(&self, p: &Path, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
        self.inner.read_range(p, offset, len)
    }
    fn read_dir(&self, p: &Path) -> std::io::Result<Vec<xqua_os::DirEntry>> {
        self.inner.read_dir(p)
    }
    fn read_dir_strict(&self, p: &Path) -> std::io::Result<Vec<xqua_os::DirEntry>> {
        self.inner.read_dir_strict(p)
    }
    fn metadata(&self, p: &Path) -> std::io::Result<xqua_os::Meta> {
        self.inner.metadata(p)
    }
    fn is_symlink(&self, p: &Path) -> std::io::Result<bool> {
        self.inner.is_symlink(p)
    }
    fn is_regular_file(&self, p: &Path) -> std::io::Result<bool> {
        self.inner.is_regular_file(p)
    }
    fn create_dir_all(&self, p: &Path) -> std::io::Result<()> {
        self.inner.create_dir_all(p)
    }
    fn write_new(&self, p: &Path, bytes: &[u8], mode: xqua_os::FileMode) -> std::io::Result<()> {
        self.inner.write_new(p, bytes, mode)
    }
    fn create_writer(
        &self,
        p: &Path,
        mode: xqua_os::FileMode,
    ) -> std::io::Result<Box<dyn std::io::Write>> {
        self.inner.create_writer(p, mode)
    }
    fn append(&self, p: &Path, bytes: &[u8]) -> std::io::Result<()> {
        self.inner.append(p, bytes)
    }
    fn truncate(&self, p: &Path, len: u64) -> std::io::Result<()> {
        self.inner.truncate(p, len)
    }
    fn sync_file(&self, p: &Path) -> std::io::Result<()> {
        if self.fail_wal
            && p.extension().is_some_and(|e| e == "jnl")
            && p.parent()
                .and_then(|dir| dir.file_name())
                .is_some_and(|name| name == "journal")
        {
            return Err(std::io::Error::other("injected XQUA_TEST_WAL_FAIL"));
        }
        self.inner.sync_file(p)
    }
    fn sync_dir(&self, p: &Path) -> std::io::Result<()> {
        self.inner.sync_dir(p)
    }
    fn confirm_dir(
        &self,
        dir: &Path,
    ) -> std::io::Result<Box<dyn FnOnce() -> std::io::Result<()> + Send>> {
        self.inner.confirm_dir(dir)
    }
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.inner.rename(from, to)
    }
    fn remove_file(&self, p: &Path) -> std::io::Result<()> {
        self.inner.remove_file(p)
    }
    fn remove_dir_all(&self, p: &Path) -> std::io::Result<()> {
        self.inner.remove_dir_all(p)
    }
    fn write_below(
        &self,
        root: Option<&Path>,
        dst: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> std::io::Result<()> {
        self.inner.write_below(root, dst, bytes, mode)
    }
    fn remove_below(&self, root: &Path, path: &Path) -> std::io::Result<()> {
        self.inner.remove_below(root, path)
    }
    fn hard_link(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.inner.hard_link(from, to)
    }
    fn set_readonly(&self, p: &Path, on: bool) -> std::io::Result<()> {
        self.inner.set_readonly(p, on)
    }
    fn fs_kind(&self, p: &Path) -> std::io::Result<xqua_os::FsKind> {
        self.inner.fs_kind(p)
    }
    fn canonicalize(&self, p: &Path) -> std::io::Result<PathBuf> {
        self.inner.canonicalize(p)
    }
    fn open_lock(&self, p: &Path) -> std::io::Result<Box<dyn xqua_os::LockHandle>> {
        self.inner.open_lock(p)
    }
    fn file_mode(&self, p: &Path) -> std::io::Result<Option<u32>> {
        self.inner.file_mode(p)
    }
    fn set_file_mode(&self, p: &Path, bits: u32) -> std::io::Result<()> {
        self.inner.set_file_mode(p, bits)
    }
}

struct DaemonHasherState {
    client: Option<xqua_daemon::WatchClient>,
    fallback: bool,
}

/// Warm file hasher backed by `xquad` watch/hash-cache IPC for dev runs.
///
/// Never auto-starts `xquad`; latches in-process fallback on the first
/// disabled environment, stopped daemon, or IPC/watch error.
pub struct DaemonWarmFileHasher {
    home: Home,
    state: Mutex<DaemonHasherState>,
}

fn daemon_watch_disabled_with(get_env: impl Fn(&str) -> Option<String>) -> bool {
    xqua_daemon::is_ci_with(&get_env)
        || matches!(
            xqua_daemon::auto_start_policy_with(&xqua_home::Config::default(), get_env),
            xqua_daemon::DaemonPolicy::DisabledByEnv { .. }
        )
}

fn ensure_watch_client<'a>(
    state: &'a mut DaemonHasherState,
    home: &Home,
) -> Option<&'a mut xqua_daemon::WatchClient> {
    if state.fallback {
        return None;
    }
    if state.client.is_none() {
        if !xqua_daemon::is_running(home) {
            state.fallback = true;
            return None;
        }
        match xqua_daemon::WatchClient::connect(home) {
            Ok(client) => state.client = Some(client),
            Err(_) => {
                state.fallback = true;
                return None;
            }
        }
    }
    state.client.as_mut()
}

impl DaemonWarmFileHasher {
    /// Create a warm hasher for `home`, latching fallback immediately if
    /// daemon watch hashing is disabled by environment.
    pub fn new(home: &Home) -> Self {
        Self::new_with_env(home, |name| std::env::var(name).ok())
    }

    fn new_with_env(home: &Home, get_env: impl Fn(&str) -> Option<String>) -> Self {
        let disabled = daemon_watch_disabled_with(get_env);
        Self {
            home: home.clone(),
            state: Mutex::new(DaemonHasherState {
                client: None,
                fallback: disabled,
            }),
        }
    }

    #[cfg(test)]
    fn is_fallback(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fallback
    }

    fn hash_local_files(paths: &[PathBuf]) -> Result<Vec<Option<String>>> {
        paths
            .iter()
            .map(|path| hash_regular_file_blob(path))
            .collect()
    }
}

impl WarmFileHasher for DaemonWarmFileHasher {
    fn hash_file(&self, workdir: &Path, path: &Path) -> Result<Option<String>> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(client) = ensure_watch_client(&mut guard, &self.home) else {
            drop(guard);
            return hash_regular_file_blob(path);
        };
        match client.hash_files(workdir, &[path.to_path_buf()]) {
            Ok(mut hashes) if hashes.len() == 1 => Ok(hashes.pop().flatten()),
            Ok(_) | Err(_) => {
                guard.client = None;
                guard.fallback = true;
                drop(guard);
                hash_regular_file_blob(path)
            }
        }
    }

    fn hash_files(&self, workdir: &Path, paths: &[PathBuf]) -> Result<Vec<Option<String>>> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(client) = ensure_watch_client(&mut guard, &self.home) else {
            drop(guard);
            return Self::hash_local_files(paths);
        };
        match client.hash_files(workdir, paths) {
            Ok(hashes) if hashes.len() == paths.len() => Ok(hashes),
            Ok(_) | Err(_) => {
                guard.client = None;
                guard.fallback = true;
                drop(guard);
                Self::hash_local_files(paths)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::{BridgeCli, SandboxMode, TestSandboxMode, split_argv};

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    /// In a mixed workspace the option reaches only the Rust phase.
    #[test]
    fn sandbox_trace_is_for_rust_tests() {
        let trace = split_argv(&os(&["xqua", "test", "--sandbox", "trace"])).unwrap();
        assert_eq!(trace.sandbox, Some(TestSandboxMode::Trace));
        assert_eq!(
            trace.tool_sandbox(SandboxMode::Require),
            SandboxMode::Require
        );
        assert_eq!(trace.parse_error, None);
        let auto = split_argv(&os(&["xqua", "test", "--sandbox=auto"])).unwrap();
        assert_eq!(auto.tool_sandbox(SandboxMode::Off), SandboxMode::Auto);
        for sub in ["build", "check", "clippy"] {
            let refused = split_argv(&os(&["xqua", sub, "--sandbox=trace"])).unwrap();
            assert!(refused.parse_error.is_some(), "{sub}");
        }
    }

    #[test]
    fn test_split_argv_extracts_flags_after_via_and_guards_via_value() {
        assert_eq!(
            split_argv(&os(&[
                "xqua",
                "check",
                "--via",
                "cargo",
                "--json",
                "-p",
                "flow-i18n"
            ])),
            Some(BridgeCli {
                argv: vec![
                    "xqua".into(),
                    "check".into(),
                    "--via".into(),
                    "cargo".into(),
                    "-p".into(),
                    "flow-i18n".into(),
                ],
                input: None,
                json: true,
                lock_timeout: None,
                affected: false,
                base: None,
                parse_error: None,
                read_patch: None,
                incremental: None,
                no_remote: false,
                remote_require: false,
                cwd: None,
                eco: xqua_eco_js::EcosystemFilter::Auto,
                sandbox: None,
                allow_daemon_auto_start: true,
                no_failure_context: false,
                context_budget_bytes: None,
                ceiling: None,
                granularity: None,
                dev_codegen: None,
                link_splice: None,
                capability_profile: None,
            })
        );

        assert_eq!(
            split_argv(&os(&[
                "xqua",
                "build",
                "--via=cargo",
                "--json",
                "--in",
                "sess1",
                "--lock-timeout",
                "5",
                "-p",
                "app",
                "--",
                "--json",
                "--help",
            ])),
            Some(BridgeCli {
                argv: vec![
                    "xqua".into(),
                    "build".into(),
                    "--via=cargo".into(),
                    "-p".into(),
                    "app".into(),
                    "--".into(),
                    "--json".into(),
                    "--help".into(),
                ],
                input: Some("sess1".into()),
                json: true,
                lock_timeout: Some(5),
                affected: false,
                base: None,
                parse_error: None,
                read_patch: None,
                incremental: None,
                no_remote: false,
                remote_require: false,
                cwd: None,
                eco: xqua_eco_js::EcosystemFilter::Auto,
                sandbox: None,
                allow_daemon_auto_start: true,
                no_failure_context: false,
                context_budget_bytes: None,
                ceiling: None,
                granularity: None,
                dev_codegen: None,
                link_splice: None,
                capability_profile: None,
            })
        );

        // `--via --json` must consume `--json` as `--via`'s value, not as a CLI flag.
        assert_eq!(
            split_argv(&os(&["xqua", "check", "--via", "--json"])),
            Some(BridgeCli {
                argv: vec![
                    "xqua".into(),
                    "check".into(),
                    "--via".into(),
                    "--json".into(),
                ],
                input: None,
                json: false,
                lock_timeout: None,
                affected: false,
                base: None,
                parse_error: None,
                read_patch: None,
                incremental: None,
                no_remote: false,
                remote_require: false,
                cwd: None,
                eco: xqua_eco_js::EcosystemFilter::Auto,
                sandbox: None,
                allow_daemon_auto_start: true,
                no_failure_context: false,
                context_budget_bytes: None,
                ceiling: None,
                granularity: None,
                dev_codegen: None,
                link_splice: None,
                capability_profile: None,
            })
        );

        // `--via -- --json` must stop at `--` without consuming `--` as `--via`'s value.
        assert_eq!(
            split_argv(&os(&["xqua", "check", "--via", "--", "--json"])),
            Some(BridgeCli {
                argv: vec![
                    "xqua".into(),
                    "check".into(),
                    "--via".into(),
                    "--".into(),
                    "--json".into(),
                ],
                input: None,
                json: false,
                lock_timeout: None,
                affected: false,
                base: None,
                parse_error: None,
                read_patch: None,
                incremental: None,
                no_remote: false,
                remote_require: false,
                cwd: None,
                eco: xqua_eco_js::EcosystemFilter::Auto,
                sandbox: None,
                allow_daemon_auto_start: true,
                no_failure_context: false,
                context_budget_bytes: None,
                ceiling: None,
                granularity: None,
                dev_codegen: None,
                link_splice: None,
                capability_profile: None,
            })
        );

        // `-h`/`--help` before `--via` hands off to clap; after `--via` passes through to cargo.
        assert_eq!(split_argv(&os(&["xqua", "check", "--help"])), None);
        assert_eq!(
            split_argv(&os(&["xqua", "check", "--via", "cargo", "--help"])),
            Some(BridgeCli {
                argv: vec![
                    "xqua".into(),
                    "check".into(),
                    "--via".into(),
                    "cargo".into(),
                    "--help".into(),
                ],
                input: None,
                json: false,
                lock_timeout: None,
                affected: false,
                base: None,
                parse_error: None,
                read_patch: None,
                incremental: None,
                no_remote: false,
                remote_require: false,
                cwd: None,
                eco: xqua_eco_js::EcosystemFilter::Auto,
                sandbox: None,
                allow_daemon_auto_start: true,
                no_failure_context: false,
                context_budget_bytes: None,
                ceiling: None,
                granularity: None,
                dev_codegen: None,
                link_splice: None,
                capability_profile: None,
            })
        );

        // Everything from `--` onward stays untouched.
        assert_eq!(
            split_argv(&os(&[
                "xqua",
                "test",
                "--via",
                "cargo",
                "--",
                "--nocapture",
                "--json"
            ])),
            Some(BridgeCli {
                argv: vec![
                    "xqua".into(),
                    "test".into(),
                    "--via".into(),
                    "cargo".into(),
                    "--".into(),
                    "--nocapture".into(),
                    "--json".into(),
                ],
                input: None,
                json: false,
                lock_timeout: None,
                affected: false,
                base: None,
                parse_error: None,
                read_patch: None,
                incremental: None,
                no_remote: false,
                remote_require: false,
                cwd: None,
                eco: xqua_eco_js::EcosystemFilter::Auto,
                sandbox: None,
                allow_daemon_auto_start: true,
                no_failure_context: false,
                context_budget_bytes: None,
                ceiling: None,
                granularity: None,
                dev_codegen: None,
                link_splice: None,
                capability_profile: None,
            })
        );

        // R10: --affected, --base <ref>, --base=<ref>, and missing --base value.
        let aff = split_argv(&os(&[
            "xqua",
            "test",
            "--affected",
            "--base=HEAD~1",
            "--json",
            "--",
            "--affected",
        ]))
        .unwrap();
        assert!(aff.affected);
        assert_eq!(aff.base.as_deref(), Some("HEAD~1"));
        assert!(aff.json);
        assert_eq!(aff.parse_error, None);
        assert_eq!(aff.argv, vec!["xqua", "test", "--", "--affected"]);

        let missing_base = split_argv(&os(&["xqua", "test", "--affected", "--base"])).unwrap();
        assert_eq!(
            missing_base.parse_error.as_ref().map(|(c, _)| *c),
            Some("intel.bad_base_ref")
        );

        // --via --affected treats --affected as --via's value.
        let via_guard = split_argv(&os(&["xqua", "test", "--via", "--affected"])).unwrap();
        assert!(!via_guard.affected);
        assert_eq!(via_guard.argv, vec!["xqua", "test", "--via", "--affected"]);

        // --read-patch <mode> and --read-patch=<mode> are stripped before --.
        let rp = split_argv(&os(&[
            "xqua",
            "build",
            "--read-patch",
            "require",
            "--read-patch=off",
            "--",
            "--read-patch",
            "bogus",
        ]))
        .unwrap();
        assert_eq!(rp.read_patch, Some(xqua_os::ReadPatchMode::Off));
        assert_eq!(rp.parse_error, None);
        assert_eq!(
            rp.argv,
            vec!["xqua", "build", "--", "--read-patch", "bogus"]
        );

        let bad_rp = split_argv(&os(&["xqua", "check", "--read-patch=bogus"])).unwrap();
        assert_eq!(
            bad_rp.parse_error.as_ref().map(|(c, _)| *c),
            Some("run.bad_read_patch")
        );

        let lint = split_argv(&os(&[
            "xqua",
            "lint",
            "--workspace",
            "--exclude",
            "b",
            "--affected",
            "--json",
        ]))
        .unwrap();
        assert!(lint.affected);
        assert!(lint.json);
        assert_eq!(
            lint.argv,
            vec!["xqua", "lint", "--workspace", "--exclude", "b"]
        );

        let rem = split_argv(&os(&[
            "xqua",
            "build",
            "--no-remote",
            "--remote-require",
            "--via",
            "--no-remote",
            "--",
            "--no-remote",
            "--remote-require",
        ]))
        .unwrap();
        assert!(rem.no_remote);
        assert!(rem.remote_require);
        assert_eq!(
            rem.argv,
            vec![
                "xqua",
                "build",
                "--via",
                "--no-remote",
                "--",
                "--no-remote",
                "--remote-require",
            ]
        );

        let via_remote_guard =
            split_argv(&os(&["xqua", "check", "--via", "--remote-require"])).unwrap();
        assert!(!via_remote_guard.remote_require);
        assert!(!via_remote_guard.no_remote);
        assert_eq!(
            via_remote_guard.argv,
            vec!["xqua", "check", "--via", "--remote-require"]
        );
    }

    #[test]
    fn test_rewrite_cargo_args_subset_law_defaults_exclude_and_symlink_cwd() {
        let dir = xqua_test_support::scratch("bridge-subset-law");
        let ws_dir = dir.join("real-ws");
        std::fs::create_dir_all(ws_dir.join("a/src")).unwrap();
        std::fs::create_dir_all(ws_dir.join("b/src")).unwrap();
        std::fs::create_dir_all(ws_dir.join("c/src")).unwrap();
        std::fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\", \"c\"]\ndefault-members = [\"a\", \"b\"]\n",
        )
        .unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(
                ws_dir.join(format!("{name}/Cargo.toml")),
                format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
            )
            .unwrap();
            std::fs::write(ws_dir.join(format!("{name}/src/lib.rs")), "").unwrap();
        }

        let fs = xqua_os::RealFs;
        let clock = xqua_os::RealClock;
        let fp = xqua_os::NoFailpoints;
        let host = xqua_os::Host::new(&fs, &clock, &fp);
        let ws_canon = host.fs.canonicalize(&ws_dir).unwrap();
        let root_manifest = ws_canon.join("Cargo.toml");
        let ws = xqua_eco_rust::manifest::load_workspace(&host, &root_manifest).unwrap();
        let root_info = xqua_eco_rust::build_manifest::parse_root(&host, &root_manifest).unwrap();
        let affected = vec!["a".to_string(), "b".to_string(), "c".to_string()];

        // 1. default-members restricts root invocation to ["a", "b"] (excludes "c").
        let (rewritten, surviving) = super::rewrite_cargo_args_for_affected(
            &[],
            &ws,
            root_info.default_members.as_deref(),
            &ws_canon,
            &affected,
        )
        .unwrap()
        .expect("surviving packages");
        assert_eq!(surviving, vec!["a", "b"]);
        assert_eq!(rewritten, vec!["-p", "a", "-p", "b"]);

        // 2. --workspace --exclude b removes "b" and preserves flags after `--`.
        let (rewritten, surviving) = super::rewrite_cargo_args_for_affected(
            &[
                "--workspace".into(),
                "--exclude".into(),
                "b".into(),
                "--".into(),
                "--nocapture".into(),
            ],
            &ws,
            root_info.default_members.as_deref(),
            &ws_canon,
            &affected,
        )
        .unwrap()
        .expect("surviving packages");
        assert_eq!(surviving, vec!["a", "c"]);
        assert_eq!(rewritten, vec!["-p", "a", "-p", "c", "--", "--nocapture"]);

        // 3. cwd inside member `b` restricts to `b` alone (even when default-members includes `a`).
        let (rewritten, surviving) = super::rewrite_cargo_args_for_affected(
            &[],
            &ws,
            root_info.default_members.as_deref(),
            &ws_canon.join("b"),
            &affected,
        )
        .unwrap()
        .expect("surviving packages");
        assert_eq!(surviving, vec!["b"]);
        assert_eq!(rewritten, vec!["-p", "b"]);

        // 4. Attached `-p<pkg>` form obeys the Subset Law (M4).
        let (rewritten, surviving) = super::rewrite_cargo_args_for_affected(
            &["-pa".into(), "-pc".into()],
            &ws,
            root_info.default_members.as_deref(),
            &ws_canon,
            &["b".into(), "c".into()],
        )
        .unwrap()
        .expect("surviving packages");
        assert_eq!(surviving, vec!["c"]);
        assert_eq!(rewritten, vec!["-p", "c"]);

        // A root package is selected alone at the root, unless there are
        // default-members; --workspace still selects all.
        std::fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"root\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\nmembers = [\"a\", \"b\", \"c\"]\n",
        )
        .unwrap();
        let rooted = xqua_eco_rust::manifest::load_workspace(&host, &root_manifest).unwrap();
        let all = ["a", "b", "c", "root"].map(String::from);
        let defaults = [ws_canon.join("b")];
        for (argv, defaults, cwd, want) in [
            (vec![], None, ws_canon.clone(), vec!["root"]),
            (vec![], Some(&defaults[..]), ws_canon.clone(), vec!["b"]),
            (vec![], None, ws_canon.join("c"), vec!["c"]),
            (
                vec!["--workspace".to_string()],
                None,
                ws_canon.clone(),
                vec!["a", "b", "c", "root"],
            ),
        ] {
            let (_, surviving) =
                super::rewrite_cargo_args_for_affected(&argv, &rooted, defaults, &cwd, &all)
                    .unwrap()
                    .expect("surviving packages");
            assert_eq!(surviving, want);
        }

        // 5. Symlinked cwd canonicalized via host.fs preserves cwd-member Subset Law.
        #[cfg(unix)]
        {
            let sym = dir.join("sym-ws");
            std::os::unix::fs::symlink(&ws_dir, &sym).unwrap();
            let sym_cwd = sym.join("c");
            let canon_cwd = host.fs.canonicalize(&sym_cwd).unwrap();
            let (rewritten, surviving) = super::rewrite_cargo_args_for_affected(
                &[],
                &ws,
                root_info.default_members.as_deref(),
                &canon_cwd,
                &affected,
            )
            .unwrap()
            .expect("surviving packages");
            assert_eq!(surviving, vec!["c"]);
            assert_eq!(rewritten, vec!["-p", "c"]);
        }
    }

    #[test]
    fn test_daemon_warm_file_hasher_latches_fallback_when_stopped() {
        let dir = xqua_test_support::scratch("daemon-warm-hasher-stopped");
        let host = xqua_os::Host::real();
        let home_dir = dir.join("home");
        let env = xqua_home::MapEnv::new().with_var("XQUA_HOME", home_dir.to_str().expect("utf8"));
        let home = super::Home::resolve(&env, &host).expect("resolve home");
        home.ensure(&host).expect("ensure home");

        let workdir = dir.join("ws");
        std::fs::create_dir_all(&workdir).expect("mkdir workdir");
        let file = workdir.join("lib.rs");
        std::fs::write(&file, b"pub fn hello() {}\n").expect("write file");
        let expected = super::hash_regular_file_blob(&file).expect("local hash");

        let hasher = super::DaemonWarmFileHasher::new_with_env(&home, |_| None);
        assert!(!hasher.is_fallback());

        let got = super::WarmFileHasher::hash_file(&hasher, &workdir, &file).expect("hash_file");
        assert_eq!(got, expected);
        assert!(hasher.is_fallback());
        assert!(!xqua_daemon::is_running(&home));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_daemon_warm_file_hasher_latches_fallback_on_ci_and_env_disable() {
        let dir = xqua_test_support::scratch("daemon-warm-hasher-ci");
        let host = xqua_os::Host::real();
        let home_dir = dir.join("home");
        let env = xqua_home::MapEnv::new().with_var("XQUA_HOME", home_dir.to_str().expect("utf8"));
        let home = super::Home::resolve(&env, &host).expect("resolve home");
        home.ensure(&host).expect("ensure home");

        let workdir = dir.join("ws");
        std::fs::create_dir_all(&workdir).expect("mkdir workdir");
        let file_a = workdir.join("a.rs");
        let file_b = workdir.join("b.rs");
        std::fs::write(&file_a, b"pub fn a() {}\n").expect("write a");
        std::fs::write(&file_b, b"pub fn b() {}\n").expect("write b");

        let ci_hasher = super::DaemonWarmFileHasher::new_with_env(&home, |k| {
            (k == "CI").then(|| "true".to_string())
        });
        assert!(ci_hasher.is_fallback());

        let batch = super::WarmFileHasher::hash_files(
            &ci_hasher,
            &workdir,
            &[file_a.clone(), file_b.clone()],
        )
        .expect("hash_files");
        assert_eq!(
            batch,
            vec![
                super::hash_regular_file_blob(&file_a).expect("hash a"),
                super::hash_regular_file_blob(&file_b).expect("hash b"),
            ]
        );

        let no_daemon_hasher = super::DaemonWarmFileHasher::new_with_env(&home, |k| {
            (k == "XQUA_NO_DAEMON").then(|| "1".to_string())
        });
        assert!(no_daemon_hasher.is_fallback());

        let daemon_zero_hasher = super::DaemonWarmFileHasher::new_with_env(&home, |k| {
            (k == "XQUA_DAEMON").then(|| "0".to_string())
        });
        assert!(daemon_zero_hasher.is_fallback());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
