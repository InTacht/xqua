//! `xqua intel {index, symbols, impact, context}`: deterministic offline Rust code intelligence.

use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::json;
use xqua_home::{Config, Home};
use xqua_intel::{
    ContextRequest, DEFAULT_CONTEXT_BUDGET_BYTES, DEFAULT_CONTEXT_HOPS, DEFAULT_SYMBOLS_LIMIT,
    ImpactRequest, SymbolKind, SymbolQuery,
};
use xqua_os::{Error, Host, Result};
use xqua_session::{SessionId, Sessions};

use crate::{
    output::Output,
    run::{path_contains, resolve_context},
};

/// `xqua intel` arguments.
#[derive(Args, Debug)]
pub struct IntelArgs {
    #[command(subcommand)]
    pub cmd: IntelCmd,
}

#[derive(Subcommand, Debug)]
pub enum IntelCmd {
    /// Index the workspace (base commit index + live in-memory overlay).
    Index {
        /// Session to index; defaults to the session containing cwd or cwd itself.
        #[arg(long = "in")]
        input: Option<String>,
        /// Index a specific git ref instead of HEAD (skips worktree overlay).
        #[arg(long)]
        rev: Option<String>,
        /// Force rebuild of the cached base index.
        #[arg(long)]
        rebuild: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Query Rust symbols across the effective workspace view.
    Symbols {
        /// Optional case-insensitive substring match on name or qualified_name.
        query: Option<String>,
        /// Session to query.
        #[arg(long = "in")]
        input: Option<String>,
        /// Restrict to package(s).
        #[arg(short = 'p', long = "package")]
        packages: Vec<String>,
        /// Restrict to symbol kind(s).
        #[arg(long = "kind")]
        kinds: Vec<String>,
        /// Restrict to a normalized POSIX file path or prefix.
        #[arg(long)]
        file: Option<String>,
        /// Restrict to a source language: `rust`, `js`, `ts`, `py`, or `go`.
        #[arg(long = "lang", value_name = "LANG")]
        lang: Option<String>,
        /// Restrict to public symbols.
        #[arg(long = "public")]
        public_only: bool,
        /// Maximum symbols to return (1..=10000).
        #[arg(long, default_value_t = DEFAULT_SYMBOLS_LIMIT)]
        limit: usize,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Compute affected packages, test targets, and conservative widening reasons.
    Impact {
        /// Session to analyze.
        #[arg(long = "in")]
        input: Option<String>,
        /// Diff base git ref (mutually exclusive with --files).
        #[arg(long)]
        base: Option<String>,
        /// Explicit workspace-relative file paths for what-if impact analysis.
        #[arg(long = "files", num_args = 1..)]
        files: Option<Vec<String>>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Assemble a byte-budgeted code context cone around a query, file, package, or affected diff.
    Context {
        /// Optional symbol name or qualified_name query.
        query: Option<String>,
        /// Session to analyze.
        #[arg(long = "in")]
        input: Option<String>,
        /// Restrict to a normalized POSIX file path or prefix.
        #[arg(long)]
        file: Option<String>,
        /// Restrict to package(s).
        #[arg(short = 'p', long = "package")]
        packages: Vec<String>,
        /// Seed context from affected symbols (git diff vs base).
        #[arg(long)]
        affected: bool,
        /// Diff base git ref (requires --affected).
        #[arg(long)]
        base: Option<String>,
        /// Maximum context content byte budget (clamped to 1024..=65536).
        #[arg(long = "budget-bytes", default_value_t = DEFAULT_CONTEXT_BUDGET_BYTES)]
        budget_bytes: usize,
        /// Dependency hop depth (0..=2).
        #[arg(long, default_value_t = DEFAULT_CONTEXT_HOPS)]
        hops: u8,
        /// Include test symbols and dev-dependency edges.
        #[arg(long = "include-tests")]
        include_tests: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl IntelArgs {
    /// Whether `--json` was requested.
    pub fn json(&self) -> bool {
        match &self.cmd {
            IntelCmd::Index { json, .. }
            | IntelCmd::Symbols { json, .. }
            | IntelCmd::Impact { json, .. }
            | IntelCmd::Context { json, .. } => *json,
        }
    }

    /// Envelope command string.
    pub fn command(&self) -> &'static str {
        match &self.cmd {
            IntelCmd::Index { .. } => "intel.index",
            IntelCmd::Symbols { .. } => "intel.symbols",
            IntelCmd::Impact { .. } => "intel.impact",
            IntelCmd::Context { .. } => "intel.context",
        }
    }
}

/// Resolve workspace start directory and optional active session `base_commit`.
pub(crate) fn resolve_intel_target(
    home: &Home,
    host: &Host<'_>,
    session_arg: Option<&str>,
    cwd: &Path,
    explicit_cwd: bool,
) -> Result<(PathBuf, Option<String>)> {
    if let Some(id_str) = session_arg {
        let id = SessionId::parse(id_str.to_string())?;
        let status = Sessions::new(home, host).status(id.as_str())?;
        let record = status.record;
        if let Some(repo) = record
            .repos
            .iter()
            .find(|r| path_contains(host, Path::new(&r.worktree), cwd))
        {
            return Ok((
                PathBuf::from(&repo.worktree),
                Some(repo.base_commit.clone()),
            ));
        }
        if !explicit_cwd && record.repos.len() == 1 {
            let repo = &record.repos[0];
            return Ok((
                PathBuf::from(&repo.worktree),
                Some(repo.base_commit.clone()),
            ));
        }
        return Err(Error::usage(
            "run.cwd_outside_session",
            format!(
                "{} is not inside a worktree of session {}",
                cwd.display(),
                record.id
            ),
        ));
    }

    let ctx = resolve_context(home, host, None, cwd)?;
    let session_base = ctx.session.as_ref().and_then(|record| {
        record
            .repos
            .iter()
            .find(|r| r.repo_id == ctx.repo_id)
            .map(|r| r.base_commit.clone())
    });
    Ok((cwd.to_path_buf(), session_base))
}

fn daemon_config(home: &Home, host: &Host<'_>) -> Result<Config> {
    if home.path("config.toml").exists() {
        home.config(host)
    } else {
        Ok(Config::default())
    }
}

fn mismatched_intel(op: &str) -> Error {
    Error::operational(
        "daemon.unknown_frame",
        format!("intel response op did not match {op}"),
    )
}

/// Index via warm `xquad` when policy allows, otherwise in-process `xqua-intel`.
pub(crate) fn index_workspace_auto(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    rev: Option<&str>,
    rebuild: bool,
    allow_auto_start: bool,
) -> Result<xqua_intel::IndexReport> {
    let config = daemon_config(home, host)?;
    let req = xqua_intel::IntelRpcRequest::Index {
        start_dir: start_dir.to_path_buf(),
        rev: rev.map(str::to_string),
        rebuild,
    };
    match xqua_daemon::query_intel(home, &config, allow_auto_start, &req)? {
        Some(xqua_intel::IntelRpcResponse::Index(report)) => Ok(report),
        Some(_) => Err(mismatched_intel("index")),
        None => xqua_intel::index_workspace(home, host, start_dir, rev, rebuild),
    }
}

/// Query symbols via warm `xquad` when policy allows, otherwise in-process.
pub(crate) fn query_symbols_auto(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    query: &xqua_intel::SymbolQuery,
    allow_auto_start: bool,
) -> Result<xqua_intel::SymbolsReport> {
    if query.limit == 0 {
        return Err(Error::usage(
            "intel.bad_limit",
            "--limit must be at least 1",
        ));
    }
    let config = daemon_config(home, host)?;
    let req = xqua_intel::IntelRpcRequest::Symbols {
        start_dir: start_dir.to_path_buf(),
        query: query.clone(),
    };
    match xqua_daemon::query_intel(home, &config, allow_auto_start, &req)? {
        Some(xqua_intel::IntelRpcResponse::Symbols(report)) => Ok(report),
        Some(_) => Err(mismatched_intel("symbols")),
        None => xqua_intel::query_symbols(home, host, start_dir, query),
    }
}

/// Compute impact via warm `xquad` when policy allows, otherwise in-process.
pub(crate) fn compute_impact_auto(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    request: &xqua_intel::ImpactRequest,
    allow_auto_start: bool,
) -> Result<xqua_intel::ImpactReport> {
    if request.base_ref.is_some() && request.files.is_some() {
        return Err(Error::usage(
            "intel.conflicting_args",
            "--base and --files are mutually exclusive",
        ));
    }
    let config = daemon_config(home, host)?;
    let req = xqua_intel::IntelRpcRequest::Impact {
        start_dir: start_dir.to_path_buf(),
        request: request.clone(),
    };
    match xqua_daemon::query_intel(home, &config, allow_auto_start, &req)? {
        Some(xqua_intel::IntelRpcResponse::Impact(report)) => Ok(report),
        Some(_) => Err(mismatched_intel("impact")),
        None => xqua_intel::compute_impact(home, host, start_dir, request),
    }
}

/// Build a context cone via warm `xquad` when policy allows, otherwise in-process.
pub(crate) fn build_context_auto(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    request: &xqua_intel::ContextRequest,
    allow_auto_start: bool,
) -> Result<xqua_intel::ContextReport> {
    if request.base_ref.is_some() && !request.affected {
        return Err(Error::usage(
            "intel.base_requires_affected",
            "--base requires --affected",
        ));
    }
    if request.hops > xqua_intel::MAX_CONTEXT_HOPS {
        return Err(Error::usage(
            "intel.bad_hops",
            format!(
                "--hops must be between 0 and {}, got {}",
                xqua_intel::MAX_CONTEXT_HOPS,
                request.hops
            ),
        ));
    }
    let config = daemon_config(home, host)?;
    let req = xqua_intel::IntelRpcRequest::Context {
        start_dir: start_dir.to_path_buf(),
        request: request.clone(),
    };
    match xqua_daemon::query_intel(home, &config, allow_auto_start, &req)? {
        Some(xqua_intel::IntelRpcResponse::Context(report)) => Ok(report),
        Some(_) => Err(mismatched_intel("context")),
        None => xqua_intel::build_context(home, host, start_dir, request),
    }
}

/// Prune `xqua test -- <filter>` targets via a running warm `xquad`, else in-process.
pub(crate) fn prune_test_targets_auto(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    request: &xqua_intel::TestFilterPruneRequest,
    allow_auto_start: bool,
) -> Result<xqua_intel::TestFilterPrunePlan> {
    let config = daemon_config(home, host)?;
    let req = xqua_intel::IntelRpcRequest::PruneTestTargets {
        start_dir: start_dir.to_path_buf(),
        request: request.clone(),
    };
    match xqua_daemon::query_intel(home, &config, allow_auto_start, &req)? {
        Some(xqua_intel::IntelRpcResponse::PruneTestTargets(plan)) => Ok(plan),
        Some(_) => Err(mismatched_intel("prune_test_targets")),
        None => xqua_intel::prune_test_targets_for_filter(home, host, start_dir, request),
    }
}

/// One-shot failure context for a failing `xqua test`, never fatal to the run.
///
/// Queries a running `intel_v2` `xquad` without auto-starting it, else packs
/// in-process. Any intel error degrades to `status = "unavailable"` so the
/// caller keeps the real test exit code. Callers hold no engine (`19..35`),
/// evidence (`80`), or event (`90`) locks and pass the raw (non-`WalFs`) host.
pub(crate) fn build_failure_context_nonfatal(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    request: &xqua_intel::FailureContextRequest,
) -> xqua_intel::FailureContextReport {
    let resolved = (|| {
        let config = daemon_config(home, host)?;
        let req = xqua_intel::IntelRpcRequest::FailureContext {
            start_dir: start_dir.to_path_buf(),
            request: request.clone(),
        };
        match xqua_daemon::query_intel(home, &config, false, &req)? {
            Some(xqua_intel::IntelRpcResponse::FailureContext(report)) => Ok(report),
            Some(_) => Err(mismatched_intel("failure_context")),
            None => xqua_intel::build_failure_context(home, host, start_dir, request),
        }
    })();
    resolved.unwrap_or_else(|error| {
        xqua_intel::FailureContextReport::unavailable(&error.code, request.budget_bytes)
    })
}

/// Failure-context seeds from the structured test failures in `diagnostics`.
///
/// Diagnostic paths are relative to `eco_root`; seed files are rebased onto
/// workspace-relative POSIX paths under `ws_root` (`file://` and absolute
/// paths included). A path escaping `ws_root` leaves the seed assertion-only.
pub(crate) fn failure_seeds(
    diagnostics: &xqua_build::DiagnosticsReport,
    eco_root: &Path,
    ws_root: &Path,
) -> Vec<xqua_intel::FailureSeed> {
    diagnostics
        .items
        .iter()
        .filter_map(|item| {
            let diff = item.test_diff.as_ref()?;
            let (file, line, column) = match &item.primary_span {
                Some(span) => (
                    Some(span.file.clone()),
                    Some(span.line_start),
                    Some(span.col_start),
                ),
                None => diff
                    .panic_location
                    .as_deref()
                    .map(split_failure_location)
                    .unwrap_or_default(),
            };
            Some(xqua_intel::FailureSeed {
                suite: diff.suite.clone(),
                test: diff.test.clone(),
                file: file.and_then(|raw| rebase_seed_file(&raw, eco_root, ws_root)),
                line,
                column,
                message: diff.message.clone(),
                left: diff.left.clone(),
                right: diff.right.clone(),
            })
        })
        .collect()
}

/// Split `path[:line[:col]]`, peeling at most two numeric suffixes so a
/// Windows drive colon stays in the path.
fn split_failure_location(raw: &str) -> (Option<String>, Option<u32>, Option<u32>) {
    let mut path = raw;
    let mut nums = Vec::with_capacity(2);
    while nums.len() < 2 {
        match path.rsplit_once(':') {
            Some((head, tail)) if !head.is_empty() => match tail.parse::<u32>() {
                Ok(n) => {
                    nums.push(n);
                    path = head;
                }
                Err(_) => break,
            },
            _ => break,
        }
    }
    nums.reverse();
    (
        Some(path.to_string()),
        nums.first().copied(),
        nums.get(1).copied(),
    )
}

fn rebase_seed_file(raw: &str, eco_root: &Path, ws_root: &Path) -> Option<String> {
    let raw = raw.strip_prefix("file://").unwrap_or(raw);
    let path = Path::new(raw);
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        eco_root.join(path)
    };
    xqua_intel::to_workspace_rel(ws_root, &abs)
        .filter(|rel| !rel.is_empty() && rel != "." && !rel.starts_with("../"))
}

/// Execute `xqua intel ...`.
pub fn run(home: &Home, host: &Host<'_>, args: &IntelArgs) -> Result<Output> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("intel.cwd", e))?;
    run_in(home, host, args, &cwd, false)
}

/// Execute `xqua intel ...` with an explicit caller working directory.
///
/// CLI entry points auto-start `xquad` when `[daemon]` policy is `AutoStart`.
pub fn run_in(
    home: &Home,
    host: &Host<'_>,
    args: &IntelArgs,
    cwd: &Path,
    explicit_cwd: bool,
) -> Result<Output> {
    run_in_with_daemon(home, host, args, cwd, explicit_cwd, true)
}

/// Execute `xqua intel ...`, optionally refusing to auto-start `xquad`.
pub(crate) fn run_in_with_daemon(
    home: &Home,
    host: &Host<'_>,
    args: &IntelArgs,
    cwd: &Path,
    explicit_cwd: bool,
    allow_auto_start: bool,
) -> Result<Output> {
    match &args.cmd {
        IntelCmd::Index {
            input,
            rev,
            rebuild,
            json: json_mode,
        } => {
            let (start_dir, _) =
                resolve_intel_target(home, host, input.as_deref(), cwd, explicit_cwd)?;
            let report = index_workspace_auto(
                home,
                host,
                &start_dir,
                rev.as_deref(),
                *rebuild,
                allow_auto_start,
            )?;
            if !*json_mode && report.rebuilt_from_corrupt {
                eprintln!(
                    "warning: corrupt intel base index {} was rebuilt",
                    report.index_key.as_deref().unwrap_or("unknown"),
                );
            }
            let human = format!(
                "indexed {} packages, {} files ({} overlay), {} symbols (cached={}, commit={})",
                report.packages,
                report.files,
                report.overlay_files,
                report.symbols,
                report.cached,
                report.base_commit.as_deref().unwrap_or("none"),
            );
            Ok(Output::new(json!(report), human))
        }
        IntelCmd::Symbols {
            query,
            input,
            packages,
            kinds,
            file,
            lang,
            public_only,
            limit,
            ..
        } => {
            let mut parsed_kinds = Vec::with_capacity(kinds.len());
            for k in kinds {
                parsed_kinds.push(SymbolKind::parse(k)?);
            }
            let language = match lang.as_deref() {
                Some(text) => Some(xqua_intel::Language::parse(text)?),
                None => None,
            };
            let (start_dir, _) =
                resolve_intel_target(home, host, input.as_deref(), cwd, explicit_cwd)?;
            let report = query_symbols_auto(
                home,
                host,
                &start_dir,
                &SymbolQuery {
                    query: query.clone(),
                    packages: packages.clone(),
                    kinds: parsed_kinds,
                    file: file.clone(),
                    language,
                    public_only: *public_only,
                    limit: *limit,
                },
                allow_auto_start,
            )?;
            let mut lines = Vec::new();
            for sym in &report.symbols {
                lines.push(format!(
                    "{} {} {} {}:{}",
                    sym.package,
                    sym.kind.as_str(),
                    sym.qualified_name,
                    sym.file,
                    sym.start_line
                ));
            }
            if lines.is_empty() {
                lines.push("0 symbols matched".to_string());
            } else if report.truncated {
                lines.push(format!(
                    "... showing {} of {} matched symbols",
                    report.symbols.len(),
                    report.total_matched
                ));
            }
            Ok(Output::new(json!(report), lines.join("\n")))
        }
        IntelCmd::Impact {
            input, base, files, ..
        } => {
            if base.is_some() && files.is_some() {
                return Err(Error::usage(
                    "intel.conflicting_args",
                    "--base and --files are mutually exclusive",
                ));
            }
            let (start_dir, session_base) =
                resolve_intel_target(home, host, input.as_deref(), cwd, explicit_cwd)?;
            let report = compute_impact_auto(
                home,
                host,
                &start_dir,
                &ImpactRequest {
                    base_ref: base.clone(),
                    session_base_commit: session_base.clone(),
                    files: files.clone(),
                },
                allow_auto_start,
            )?;
            let ws_opt = xqua_workspace::Workspaces::new(home, host)
                .find_nearest(&start_dir)
                .ok()
                .flatten();
            let law_globs: Vec<String> = ws_opt
                .as_ref()
                .map(|ws| ws.laws.paths.clone())
                .unwrap_or_default();
            let check_mutated = xqua_intel::compute_check_mutation(
                home,
                host,
                &start_dir,
                base.as_deref(),
                if base.is_none() {
                    session_base.as_deref()
                } else {
                    None
                },
                &law_globs,
            )
            .unwrap_or_default();
            let taint = ws_opt.as_ref().and_then(|ws| {
                if ws.laws.governed.is_empty() {
                    None
                } else {
                    xqua_intel::compute_taint(
                        home,
                        host,
                        &start_dir,
                        &ws.laws.governed,
                        &law_globs,
                        false,
                    )
                    .ok()
                }
            });
            let human = format!(
                "base={} ({}) widened={} changed_files={} affected_packages={} affected_targets={}",
                report.base_commit.as_deref().unwrap_or("none"),
                report.base_source.as_str(),
                report.widened.as_str(),
                report.changed_files.len(),
                report.affected_packages.len(),
                report.affected_targets.len(),
            );
            let mut data = json!({
                "base_commit": report.base_commit,
                "base_source": report.base_source,
                "widened": report.widened,
                "fallback_reasons": report.fallback_reasons,
                "changed_files": report.changed_files,
                "changed_symbols": report.changed_symbols,
                "affected_packages": report.affected_packages,
                "affected_targets": report.affected_targets,
                "affected_check_packages": report.affected_check_packages,
                "affected_check_targets": report.affected_check_targets,
                "check_mutated": check_mutated,
            });
            if let Some(taint) = taint
                && let Some(map) = data.as_object_mut()
            {
                map.insert("taint".to_string(), json!(taint));
            }
            Ok(Output::new(data, human))
        }
        IntelCmd::Context {
            query,
            input,
            file,
            packages,
            affected,
            base,
            budget_bytes,
            hops,
            include_tests,
            ..
        } => {
            let (start_dir, session_base) =
                resolve_intel_target(home, host, input.as_deref(), cwd, explicit_cwd)?;
            let report = build_context_auto(
                home,
                host,
                &start_dir,
                &ContextRequest {
                    query: query.clone(),
                    packages: packages.clone(),
                    file: file.clone(),
                    affected: *affected,
                    base_ref: base.clone(),
                    session_base_commit: if base.is_none() && *affected {
                        session_base
                    } else {
                        None
                    },
                    budget_bytes: *budget_bytes,
                    hops: *hops,
                    include_tests: *include_tests,
                },
                allow_auto_start,
            )?;
            let mut lines = Vec::new();
            for item in &report.items {
                let role = match item.role {
                    xqua_intel::ContextRole::Primary => "primary",
                    xqua_intel::ContextRole::Dependency => "dependency",
                    xqua_intel::ContextRole::Caller => "caller",
                };
                let rep = match item.representation {
                    xqua_intel::ContextRepresentation::Full => "full",
                    xqua_intel::ContextRepresentation::Signature => "signature",
                };
                lines.push(format!(
                    "=== {role} {rep} {} {} ({}:{}-{}) [hop={}, bytes={}] ===",
                    item.package,
                    item.qualified_name,
                    item.file,
                    item.start_line,
                    item.end_line,
                    item.hop,
                    item.content_bytes,
                ));
                lines.push(item.content.clone());
            }
            lines.push(format!(
                "context: {} items, {}/{} bytes (hops={}, truncated={}, omitted={})",
                report.items.len(),
                report.used_bytes,
                report.budget_bytes,
                report.hops,
                report.truncated,
                report.omitted_items,
            ));
            Ok(Output::new(json!(report), lines.join("\n")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_location_split_and_rebase() {
        assert_eq!(
            split_failure_location("src/lib.rs:13:9"),
            (Some("src/lib.rs".to_string()), Some(13), Some(9))
        );
        assert_eq!(
            split_failure_location("C:\\ws\\a.ts:4"),
            (Some("C:\\ws\\a.ts".to_string()), Some(4), None)
        );
        assert_eq!(
            split_failure_location("math_test.go"),
            (Some("math_test.go".to_string()), None, None)
        );

        let ws = Path::new("/ws");
        let eco = Path::new("/ws/frontend");
        assert_eq!(
            rebase_seed_file("src/a.test.ts", eco, ws).as_deref(),
            Some("frontend/src/a.test.ts")
        );
        assert_eq!(
            rebase_seed_file("file:///ws/frontend/src/a.ts", eco, ws).as_deref(),
            Some("frontend/src/a.ts")
        );
        assert_eq!(rebase_seed_file("/elsewhere/a.ts", eco, ws), None);
        assert_eq!(rebase_seed_file("../../etc/passwd", eco, ws), None);
    }
}
