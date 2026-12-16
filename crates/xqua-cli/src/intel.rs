//! `xqua intel {index, symbols, impact, context}`: deterministic offline Rust code intelligence.

use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::json;
use xqua_home::Home;
use xqua_intel::{
    ContextRequest, DEFAULT_CONTEXT_BUDGET_BYTES, DEFAULT_CONTEXT_HOPS, DEFAULT_SYMBOLS_LIMIT,
    ImpactRequest, SymbolKind, SymbolQuery, build_context, compute_impact, index_workspace,
    query_symbols,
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

/// Execute `xqua intel ...`.
pub fn run(home: &Home, host: &Host<'_>, args: &IntelArgs) -> Result<Output> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("intel.cwd", e))?;
    run_in(home, host, args, &cwd, false)
}

/// Execute `xqua intel ...` with an explicit caller working directory.
pub fn run_in(
    home: &Home,
    host: &Host<'_>,
    args: &IntelArgs,
    cwd: &Path,
    explicit_cwd: bool,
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
            let report = index_workspace(home, host, &start_dir, rev.as_deref(), *rebuild)?;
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
            let report = query_symbols(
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
            let report = compute_impact(
                home,
                host,
                &start_dir,
                &ImpactRequest {
                    base_ref: base.clone(),
                    session_base_commit: session_base,
                    files: files.clone(),
                },
            )?;
            let human = format!(
                "base={} ({}) widened={} changed_files={} affected_packages={} affected_targets={}",
                report.base_commit.as_deref().unwrap_or("none"),
                report.base_source.as_str(),
                report.widened.as_str(),
                report.changed_files.len(),
                report.affected_packages.len(),
                report.affected_targets.len(),
            );
            let data = json!({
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
            });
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
            let report = build_context(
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
