#![forbid(unsafe_code)]
//! Deterministic, offline Rust code intelligence and affected-test analysis for `xqua`.
//!
//! - Immutable per-commit base indexes live under `<home>/intel/commits/<key>.json`
//!   with LRU sidecars under `<home>/intel/used/<key>` and ranked locks (`31` GC,
//!   `32` shard).
//! - Worktree edits live strictly in an in-memory overlay and never mutate the
//!   repository or cached base indexes.
//! - Conservative widening keeps false negatives of `xqua test --affected` rare, not zero: a
//!   Rust test that reads another package's file at run time is not selected when only that
//!   file changes.
//! - Python modules (`.py`, `.pyi`) are indexed at schema epoch [`PY_INDEX_SCHEMA`].
//! - Go packages (`.go`) are indexed at schema epoch [`GO_INDEX_SCHEMA`].

mod capabilities;
mod context;
mod go_index;
mod graph;
mod index;
mod lock_delta;
mod model;
mod overlay;
mod parse;
mod parse_js;
mod py_index;
mod sentinel;
mod store;
mod test_prune;
mod test_reach;
mod tree_fs;
mod warm;

use std::{collections::BTreeSet, path::Path};

pub use capabilities::{
    CapabilityFinding, CapabilityKind, CapabilityReport, CapabilityRule,
    MAX_CAPABILITY_SNIPPET_BYTES, compute_capabilities, scan_capabilities_bytes,
};
pub use context::{build_context, build_failure_context};
pub use graph::resolve_js_specifier;
pub use index::{
    GO_INDEX_SCHEMA, GoImportTarget, GoIndexedFile, GoLayout, GoOutline, GoWorkspaceIndex,
    PY_INDEX_SCHEMA, PyIndexedFile, PyOutline, PyWorkspaceIndex, assign_go_packages,
    build_go_workspace_index, build_py_workspace_index, deepest_go_package, deepest_py_package,
    discover_go_layout, discover_py_packages, embed_matches, embedding_package_names,
    go_import_graph, go_outline, import_graph, index_go_sources, index_module,
    index_python_sources, index_work_replaces, infer_py_packages, is_go_config_path,
    is_go_native_companion, is_go_path, is_py_path, is_testdata_path, package_for_path,
    packages_affected_by, parse_go_file_bytes, parse_py_file_bytes, py_outline, reindex_py_source,
    resolve_go_import, resolve_py_import, resolve_stored_go_import, resolve_stored_py_import,
    search_go_symbols, search_py_symbols, symlink_go_file_index, symlink_py_file_index,
    test_embedding_package_names, too_large_go_file_index, too_large_py_file_index,
    widen_go_change, widen_py_change,
};
pub use model::{
    AffectedCheckTarget, AffectedTarget, AffectedTargetKind, BaseIndexFile, BaseIndexPayload,
    BaseSource, ChangedFile, ChangedSymbol, CheckTargetKind, ContextItem, ContextReport,
    ContextRepresentation, ContextRequest, ContextRole, CrossLangEdge,
    DEFAULT_CONTEXT_BUDGET_BYTES, DEFAULT_CONTEXT_HOPS, DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES,
    DEFAULT_SYMBOLS_LIMIT, DOMAIN_INTEL_BASE, DOMAIN_INTEL_FILE, DOMAIN_INTEL_NONTEST,
    DOMAIN_INTEL_PAYLOAD, FALLBACK_SNIPPET_RADIUS_LINES, FailureCalleeSlice, FailureContextReport,
    FailureContextRequest, FailureFrameContext, FailureFrameKind, FailureSeed, FileIndex,
    FileSymbol, INDEX_SCHEMA, ImpactReport, ImpactRequest, IndexReport, IndexedExternalDep,
    IndexedGoModule, IndexedGoPackage, IndexedGoReplace, IndexedJsPackage, IndexedPackage,
    IndexedPyPackage, IndexedTarget, IndexedTsProject, IntelGraphNode, Language,
    MAX_CONTEXT_BUDGET_BYTES, MAX_CONTEXT_HOPS, MAX_FAILURE_CONTEXT_BUDGET_BYTES,
    MAX_FAILURE_CONTEXT_ITEMS, MAX_INDEX_FILE_BYTES, MAX_MOD_DEPTH, MAX_SYMBOL_REFS,
    MAX_SYMBOLS_LIMIT, MAX_TYPE_SIG_LINES, MIN_CONTEXT_BUDGET_BYTES,
    MIN_FAILURE_CONTEXT_BUDGET_BYTES, ModDecl, PARSER_VERSION, ParseErrorEntry, ParseStatus,
    ParsedTestFn, SelectedTargetTests, SymbolEntry, SymbolKind, SymbolQuery, SymbolsReport,
    TargetKind, TestGranularity, TestReachabilityPlan, Visibility, WideningScope,
    clamp_failure_budget, normalize_fs_path, normalize_posix_rel, to_workspace_rel,
    validate_rel_input,
};
pub use sentinel::{
    CheckMutationFinding, CheckMutationKind, CheckMutationReport, TaintFinding, TaintKind,
    TaintReport, analyze_check_mutation, glob_match as sentinel_glob_match, scan_taint_bytes,
    scan_workspace_taint,
};
pub use store::base_index_key;
pub use test_prune::{
    PruneCandidateTarget, PruneTargetKind, TestFilterPrunePlan, TestFilterPruneRequest,
    prune_test_targets_for_filter, prune_test_targets_with_payload,
};
pub use test_reach::{compute_test_reachability, compute_test_reachability_with_payload};
pub use warm::{
    IntelRpcRequest, IntelRpcResponse, MAX_DIRTY_BYTES_PER_REPO, MAX_DIRTY_FILE_ENTRIES_PER_REPO,
    MAX_SINGLE_WARM_ENTRY_BYTES, MAX_WARM_BYTES, MAX_WARM_COMMITS, MAX_WARM_REPOS,
    RACY_STAT_WINDOW_NS, WarmIntelEngine, WarmIntelStats,
};
use xqua_git::{DiffEntry, DiffStatus, Git};
use xqua_home::{Config, Home};
use xqua_os::{Error, Host, Result};

/// Read-only status of the offline symbol index for a workspace directory.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IndexFreshness {
    /// Cached commit index exists for `HEAD`.
    Fresh {
        base_commit: String,
        index_key: String,
    },
    /// Git commit `HEAD` is known, but its commit index has not been built yet.
    Missing {
        base_commit: String,
        index_key: String,
    },
    /// Directory is not inside a git repository with a resolved `HEAD`.
    NotGit,
    /// Directory is not inside a Rust, JavaScript, or polyglot workspace.
    /// Serialized as `"not_rust"` for backward compatibility.
    NotRust,
}

/// Inspect cached index freshness for `start_dir` without mutating the home or
/// acquiring any locks.
pub fn index_status(home: &Home, host: &Host<'_>, start_dir: &Path) -> Result<IndexFreshness> {
    let ws_git = match overlay::resolve_workspace_git(home, host, start_dir) {
        Ok(ctx) => ctx,
        Err(err) if err.code == "intel.not_workspace" || err.code.starts_with("manifest.") => {
            return Ok(IndexFreshness::NotRust);
        }
        Err(err) => return Err(err),
    };
    if ws_git.repo_root.is_none() {
        return Ok(IndexFreshness::NotGit);
    }
    let Some((base_commit, tree_oid)) = ws_git.head else {
        return Ok(IndexFreshness::NotGit);
    };
    let index_key = store::base_index_key(&tree_oid, &ws_git.workspace_rel);
    let path = home.path("intel/commits").join(format!("{index_key}.json"));
    if host.fs.metadata(&path).is_ok() {
        Ok(IndexFreshness::Fresh {
            base_commit,
            index_key,
        })
    } else {
        Ok(IndexFreshness::Missing {
            base_commit,
            index_key,
        })
    }
}

/// Index the workspace (commit base index + in-memory overlay, or explicit `--rev`).
pub fn index_workspace(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    rev: Option<&str>,
    rebuild: bool,
) -> Result<IndexReport> {
    let config = home.config(host)?;
    let ws_git = overlay::resolve_workspace_git(home, host, start_dir)?;
    let ws_root_str = ws_git.ws_root.to_string_lossy().into_owned();

    if let Some(spec) = rev {
        let Some(repo_root) = &ws_git.repo_root else {
            return Err(Error::usage(
                "intel.bad_base_ref",
                format!("cannot resolve --rev {spec:?} outside a git repository"),
            ));
        };
        let git = Git::new(home, host);
        let Some((commit_oid, tree_oid)) = git
            .rev_parse_commit(repo_root, spec)
            .map_err(|_| Error::usage("intel.bad_base_ref", format!("invalid git ref {spec:?}")))?
        else {
            return Err(Error::usage(
                "intel.bad_base_ref",
                format!("git ref {spec:?} does not resolve to a commit"),
            ));
        };
        let loaded = overlay::load_commit_index(
            home,
            host,
            &config,
            repo_root,
            &ws_git.ws_root,
            &ws_git.workspace_rel,
            &commit_oid,
            &tree_oid,
            rebuild,
            true,
        )?
        .expect("fail_on_file_cap=true returns Err on cap");

        let parse_errors = collect_parse_errors(&loaded.file.payload);
        let symbols = graph::count_projected_symbols(&loaded.file.payload);
        return Ok(IndexReport {
            workspace_root: ws_root_str,
            base_commit: Some(commit_oid),
            base_tree: Some(tree_oid),
            index_key: Some(loaded.file.key),
            schema: INDEX_SCHEMA,
            parser: PARSER_VERSION.to_string(),
            cached: loaded.cached,
            rebuilt_from_corrupt: loaded.rebuilt_from_corrupt,
            packages: loaded.file.payload.packages.len()
                + loaded.file.payload.js_packages.len()
                + loaded.file.payload.py_packages.len()
                + loaded.file.payload.go_packages.len(),
            files: loaded.file.payload.files.len(),
            overlay_files: 0,
            symbols,
            parse_errors,
            fallback_reasons: Vec::new(),
        });
    }

    let eff = overlay::load_effective_workspace(home, host, &config, &ws_git, rebuild, true)?;
    let parse_errors = collect_parse_errors(&eff.payload);
    let symbols = graph::count_projected_symbols(&eff.payload);
    let fallback_reasons = if eff.base_commit.is_none() {
        vec!["no_git_head".to_string()]
    } else {
        Vec::new()
    };

    Ok(IndexReport {
        workspace_root: ws_root_str,
        base_commit: eff.base_commit,
        base_tree: eff.base_tree,
        index_key: eff.index_key,
        schema: INDEX_SCHEMA,
        parser: PARSER_VERSION.to_string(),
        cached: eff.cached,
        rebuilt_from_corrupt: eff.rebuilt_from_corrupt,
        packages: eff.payload.packages.len()
            + eff.payload.js_packages.len()
            + eff.payload.py_packages.len()
            + eff.payload.go_packages.len(),
        files: eff.payload.files.len(),
        overlay_files: eff.overlay_replaced.len(),
        symbols,
        parse_errors,
        fallback_reasons,
    })
}

/// Query symbols across the effective workspace view (`HEAD` base + live overlay).
pub fn query_symbols(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    query: &SymbolQuery,
) -> Result<SymbolsReport> {
    if query.limit == 0 {
        return Err(Error::usage(
            "intel.bad_limit",
            "--limit must be at least 1",
        ));
    }
    let mut clamped = query.clone();
    clamped.limit = clamped.limit.min(MAX_SYMBOLS_LIMIT);

    let config = home.config(host)?;
    let ws_git = overlay::resolve_workspace_git(home, host, start_dir)?;
    let eff = overlay::load_effective_workspace(home, host, &config, &ws_git, false, true)?;

    Ok(graph::project_symbols(
        &eff.payload,
        &eff.overlay_replaced,
        eff.base_commit,
        &clamped,
    ))
}

/// Compute affected packages, test/check targets, and conservative widening reasons.
///
/// All intel locks (`31`/`32`) are released before this function returns.
pub fn compute_impact(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    request: &ImpactRequest,
) -> Result<ImpactReport> {
    let (report, _, _, _) = compute_impact_with_eff(home, host, start_dir, request, false)?;
    Ok(report)
}

/// Internal single-load impact helper returning the resolved [`overlay::EffectiveWorkspace`],
/// [`overlay::WorkspaceGit`], and [`Config`] so `build_context` reuses one load (R2).
///
/// All intel locks (`31`/`32`) are released before this function returns.
pub(crate) fn compute_impact_with_eff(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    request: &ImpactRequest,
    fail_on_file_cap: bool,
) -> Result<(
    ImpactReport,
    overlay::EffectiveWorkspace,
    overlay::WorkspaceGit,
    Config,
)> {
    if request.base_ref.is_some() && request.files.is_some() {
        return Err(Error::usage(
            "intel.conflicting_args",
            "--base and --files are mutually exclusive",
        ));
    }

    let config = home.config(host)?;
    let ws_git = overlay::resolve_workspace_git(home, host, start_dir)?;
    let ws_root_str = ws_git.ws_root.to_string_lossy().into_owned();
    let git = Git::new(home, host);

    // Explicit --files what-if mode (R13).
    if let Some(raw_files) = &request.files {
        let mut validated = BTreeSet::new();
        for raw in raw_files {
            validated.insert(validate_rel_input(raw)?);
        }
        let eff = overlay::load_effective_workspace(
            home,
            host,
            &config,
            &ws_git,
            false,
            fail_on_file_cap,
        )?;
        if eff.file_cap_exceeded {
            let report = graph::evaluate_impact(
                ws_root_str,
                eff.base_commit.clone(),
                BaseSource::Files,
                &eff.payload,
                None,
                &[],
                &eff.worktree_symlinks,
                true,
                Some((WideningScope::Workspace, "file_cap_exceeded")),
                None,
            );
            return Ok((report, eff, ws_git, config));
        }
        let mut symlinks = eff.worktree_symlinks.clone();
        let diff_entries: Vec<DiffEntry> = validated
            .into_iter()
            .map(|path| {
                let abs = overlay::join_ws_path(&ws_git.ws_root, &path);
                if overlay::is_worktree_symlink(host, &abs) {
                    symlinks.insert(path.clone());
                }
                DiffEntry {
                    path,
                    status: DiffStatus::Modified,
                }
            })
            .collect();
        let report = graph::evaluate_impact(
            ws_root_str,
            eff.base_commit.clone(),
            BaseSource::Files,
            &eff.payload,
            None,
            &diff_entries,
            &symlinks,
            true,
            None,
            None,
        );
        return Ok((report, eff, ws_git, config));
    }

    // Resolve diff_base with strict precedence: Explicit --base > Session > HEAD > NoGitHead.
    let (base_source, resolved_base, initial_widening) = if let Some(spec) = &request.base_ref {
        let Some(repo_root) = &ws_git.repo_root else {
            return Err(Error::usage(
                "intel.bad_base_ref",
                format!("cannot resolve --base {spec:?} outside a git repository"),
            ));
        };
        let parsed = git
            .rev_parse_commit(repo_root, spec)
            .map_err(|_| Error::usage("intel.bad_base_ref", format!("invalid git ref {spec:?}")))?;
        let Some(pair) = parsed else {
            return Err(Error::usage(
                "intel.bad_base_ref",
                format!("--base {spec:?} does not resolve to a commit"),
            ));
        };
        (BaseSource::Flag, Some(pair), None)
    } else if let Some(session_commit) = &request.session_base_commit {
        match &ws_git.repo_root {
            Some(repo_root) => match git.rev_parse_commit(repo_root, session_commit)? {
                Some(pair) => (BaseSource::Session, Some(pair), None),
                None => (
                    BaseSource::Session,
                    None,
                    Some((WideningScope::Workspace, "base_commit_unavailable")),
                ),
            },
            None => (
                BaseSource::None,
                None,
                Some((WideningScope::Workspace, "no_git_head")),
            ),
        }
    } else if let Some(head_pair) = &ws_git.head {
        (BaseSource::Head, Some(head_pair.clone()), None)
    } else {
        (
            BaseSource::None,
            None,
            Some((WideningScope::Workspace, "no_git_head")),
        )
    };

    let eff =
        overlay::load_effective_workspace(home, host, &config, &ws_git, false, fail_on_file_cap)?;
    if eff.file_cap_exceeded {
        let report = graph::evaluate_impact(
            ws_root_str,
            resolved_base.as_ref().map(|(c, _)| c.clone()),
            base_source,
            &eff.payload,
            None,
            &[],
            &eff.worktree_symlinks,
            false,
            Some((WideningScope::Workspace, "file_cap_exceeded")),
            None,
        );
        return Ok((report, eff, ws_git, config));
    }

    let Some((base_commit, base_tree)) = resolved_base else {
        let report = graph::evaluate_impact(
            ws_root_str,
            None,
            base_source,
            &eff.payload,
            None,
            &[],
            &eff.worktree_symlinks,
            false,
            initial_widening,
            None,
        );
        return Ok((report, eff, ws_git, config));
    };

    let repo_root = ws_git
        .repo_root
        .as_ref()
        .expect("resolved_base implies repo_root");

    // R3: load diff_base's BaseIndexFile through the exact same store path (works for HEAD and diff_base != HEAD).
    let Some(base_load) = overlay::load_commit_index(
        home,
        host,
        &config,
        repo_root,
        &ws_git.ws_root,
        &ws_git.workspace_rel,
        &base_commit,
        &base_tree,
        false,
        fail_on_file_cap,
    )?
    else {
        let report = graph::evaluate_impact(
            ws_root_str,
            Some(base_commit),
            base_source,
            &eff.payload,
            None,
            &[],
            &eff.worktree_symlinks,
            false,
            Some((WideningScope::Workspace, "file_cap_exceeded")),
            None,
        );
        return Ok((report, eff, ws_git, config));
    };

    let raw_diff = git
        .worktree_diff_status(repo_root, &base_commit)
        .map_err(|e| Error::operational("intel.git_failed", e.message))?;
    let mut symlinks = eff.worktree_symlinks.clone();
    let diff_entries = overlay::relativize_diff_entries(
        host,
        repo_root,
        &ws_git.ws_root,
        &ws_git.workspace_rel,
        &eff.payload.external_deps,
        &base_load.file.payload.external_deps,
        &raw_diff,
        &mut symlinks,
    );

    let cargo_lock = lock_delta::cargo_lock_from_diff(
        &git,
        host,
        repo_root,
        &ws_git.ws_root,
        &ws_git.workspace_rel,
        &base_commit,
        &diff_entries,
        &symlinks,
        &eff.payload,
    );
    let report = graph::evaluate_impact(
        ws_root_str,
        Some(base_commit),
        base_source,
        &eff.payload,
        Some(&base_load.file.payload),
        &diff_entries,
        &symlinks,
        false,
        initial_widening,
        cargo_lock.as_ref(),
    );
    Ok((report, eff, ws_git, config))
}

fn collect_parse_errors(payload: &BaseIndexPayload) -> Vec<ParseErrorEntry> {
    let mut out = Vec::new();
    for (file, idx) in &payload.files {
        if idx.parse_status != ParseStatus::Ok {
            out.push(ParseErrorEntry {
                file: file.clone(),
                status: idx.parse_status,
            });
        }
    }
    out
}

/// Compute check-mutation (reward-hacking) findings for the workspace containing `start_dir`.
pub fn compute_check_mutation(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    base_ref: Option<&str>,
    session_base_commit: Option<&str>,
    law_globs: &[String],
) -> Result<CheckMutationReport> {
    let config = home.config(host)?;
    let ws_git = overlay::resolve_workspace_git(home, host, start_dir)?;
    let git = Git::new(home, host);
    let Some(repo_root) = &ws_git.repo_root else {
        return Ok(CheckMutationReport::default());
    };
    let base_commit = if let Some(spec) = base_ref {
        let Some((commit, _)) = git
            .rev_parse_commit(repo_root, spec)
            .map_err(|_| Error::usage("intel.bad_base_ref", format!("invalid git ref {spec:?}")))?
        else {
            return Err(Error::usage(
                "intel.bad_base_ref",
                format!("--base {spec:?} does not resolve to a commit"),
            ));
        };
        Some(commit)
    } else if let Some(sc) = session_base_commit {
        git.rev_parse_commit(repo_root, sc)
            .ok()
            .flatten()
            .map(|(c, _)| c)
    } else {
        ws_git.head.as_ref().map(|(c, _)| c.clone())
    };
    let Some(base_commit) = base_commit else {
        return Ok(CheckMutationReport::default());
    };
    let eff = overlay::load_effective_workspace(home, host, &config, &ws_git, false, false)?;
    let raw_diff = git
        .worktree_diff_status(repo_root, &base_commit)
        .map_err(|e| Error::operational("intel.git_failed", e.message))?;
    let mut symlinks = eff.worktree_symlinks.clone();
    let diff_entries = overlay::relativize_diff_entries(
        host,
        repo_root,
        &ws_git.ws_root,
        &ws_git.workspace_rel,
        &eff.payload.external_deps,
        &eff.payload.external_deps,
        &raw_diff,
        &mut symlinks,
    );
    sentinel::analyze_check_mutation(
        home,
        host,
        &ws_git.ws_root,
        Some(repo_root.as_path()),
        Some(&base_commit),
        &diff_entries,
        law_globs,
    )
}

/// Scan governed workspace files (or all supported source files when `scan_all && governed_globs.is_empty()`)
/// for `unsafe`, FFI, or type-escape taint constructs.
pub fn compute_taint(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    governed_globs: &[String],
    law_globs: &[String],
    scan_all: bool,
) -> Result<TaintReport> {
    if governed_globs.is_empty() && !scan_all {
        return Ok(TaintReport::default());
    }
    let config = home.config(host)?;
    let ws_git = overlay::resolve_workspace_git(home, host, start_dir)?;
    let eff = overlay::load_effective_workspace(home, host, &config, &ws_git, false, false)?;
    sentinel::scan_workspace_taint(
        host,
        &ws_git.ws_root,
        &eff.payload.files,
        governed_globs,
        law_globs,
        scan_all,
    )
}
