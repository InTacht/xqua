//! Byte-budgeted context cone assembly (`xqua intel context`) with safe OS-seam
//! source reading, Cargo reachability pruning, and line/UTF-8 truncation (R2, R3).

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
};

use xqua_home::{Config, Home};
use xqua_os::{Error, Host, Result};

use crate::{
    graph,
    model::{
        BaseIndexPayload, ContextItem, ContextReport, ContextRepresentation, ContextRequest,
        ContextRole, ImpactReport, ImpactRequest, MAX_CONTEXT_BUDGET_BYTES, MAX_CONTEXT_HOPS,
        MAX_TYPE_SIG_LINES, MIN_CONTEXT_BUDGET_BYTES, ParseStatus, SymbolKind, Visibility,
        collapse_rel_posix, normalize_fs_path, validate_rel_input,
    },
    overlay,
};

mod failure;

pub use failure::build_failure_context;
pub(crate) use failure::finish_failure_context;

const MAX_PRIMARY_SEEDS: usize = 32;
const MAX_AMBIGUOUS_PER_REF: usize = 4;
const MIN_REMAINING_PACK_BYTES: usize = 64;

/// Build a byte-budgeted context cone around affected changes or a symbol/file query.
///
/// All intel locks (`31`/`32`) are released before any source file is read.
pub fn build_context(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    request: &ContextRequest,
) -> Result<ContextReport> {
    let prepared = prepare_context_request(request)?;

    // Single-load helper releases all 31/32 locks before returning.
    let (impact_opt, eff, ws_git, config) = if request.affected {
        let impact_req = ImpactRequest {
            base_ref: request.base_ref.clone(),
            session_base_commit: request.session_base_commit.clone(),
            files: None,
        };
        let (impact, eff, ws_git, config) =
            crate::compute_impact_with_eff(home, host, start_dir, &impact_req, true)?;
        (Some(impact), eff, ws_git, config)
    } else {
        let config = home.config(host)?;
        let ws_git = overlay::resolve_workspace_git(home, host, start_dir)?;
        let eff = overlay::load_effective_workspace(home, host, &config, &ws_git, false, true)?;
        (None, eff, ws_git, config)
    };

    finish_context(
        host,
        &config,
        &ws_git.ws_root,
        &eff.payload,
        eff.base_commit,
        &eff.overlay_replaced,
        &eff.worktree_symlinks,
        impact_opt.as_ref(),
        request,
        &prepared,
    )
}

/// Validated selector inputs shared by the cold path and [`crate::warm::WarmIntelEngine`].
pub(crate) struct PreparedContextRequest {
    pub query: Option<String>,
    pub file_filter: Option<String>,
}

pub(crate) fn prepare_context_request(request: &ContextRequest) -> Result<PreparedContextRequest> {
    if request.base_ref.is_some() && !request.affected {
        return Err(Error::usage(
            "intel.base_requires_affected",
            "--base requires --affected",
        ));
    }
    if request.hops > MAX_CONTEXT_HOPS {
        return Err(Error::usage(
            "intel.bad_hops",
            format!(
                "--hops must be between 0 and {MAX_CONTEXT_HOPS}, got {}",
                request.hops
            ),
        ));
    }

    let query = request
        .query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let file_filter = match request.file.as_deref() {
        Some(raw) => Some(validate_rel_input(raw)?),
        None => None,
    };

    if query.is_none() && file_filter.is_none() && request.packages.is_empty() && !request.affected
    {
        return Err(Error::usage(
            "intel.missing_selector",
            "xqua intel context requires at least one selector: QUERY, --file, -p/--package, or --affected",
        ));
    }
    Ok(PreparedContextRequest { query, file_filter })
}

/// Pack a context report from an already loaded effective workspace.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_context(
    host: &Host<'_>,
    config: &Config,
    ws_root: &Path,
    payload: &BaseIndexPayload,
    eff_base_commit: Option<String>,
    overlay_replaced: &BTreeSet<String>,
    worktree_symlinks: &BTreeSet<String>,
    impact_opt: Option<&ImpactReport>,
    request: &ContextRequest,
    prepared: &PreparedContextRequest,
) -> Result<ContextReport> {
    let budget_bytes = request
        .budget_bytes
        .clamp(MIN_CONTEXT_BUDGET_BYTES, MAX_CONTEXT_BUDGET_BYTES);

    let canon_ws_root = normalize_fs_path(
        &host
            .fs
            .canonicalize(ws_root)
            .map_err(|e| Error::from_io("intel.read_failed", e))?,
    );

    if let Some(ff) = &prepared.file_filter {
        validate_requested_file_not_symlink(host, ws_root, &canon_ws_root, ff, worktree_symlinks)?;
    }

    let base_commit = impact_opt
        .map(|i| i.base_commit.clone())
        .unwrap_or(eff_base_commit);

    let (projected, candidates) = select_cone(
        payload,
        overlay_replaced,
        impact_opt,
        request,
        prepared.query.as_deref(),
        prepared.file_filter.as_deref(),
    );

    let mut file_cache: BTreeMap<String, Option<Vec<String>>> = BTreeMap::new();
    let mut items = Vec::new();
    let mut used_bytes = 0usize;
    let mut truncated = false;
    let mut omitted_items = 0usize;

    for (idx_pos, cand) in candidates.iter().enumerate() {
        if !items.is_empty() && budget_bytes.saturating_sub(used_bytes) < MIN_REMAINING_PACK_BYTES {
            omitted_items += candidates.len() - idx_pos;
            truncated = true;
            break;
        }

        let sym = &projected[cand.sym_idx];
        let Some(lines) = read_safe_lines(
            host,
            ws_root,
            &canon_ws_root,
            config,
            &sym.file,
            &mut file_cache,
        )?
        else {
            // File was concurrently unlinked after index build.
            continue;
        };

        let content = format_symbol_slice(sym, lines, cand.representation);
        let content_bytes = content.len();

        if used_bytes + content_bytes <= budget_bytes {
            used_bytes += content_bytes;
            items.push(make_context_item(sym, cand, content, content_bytes));
        } else if items.is_empty() {
            let trimmed = trim_content_to_budget(&content, budget_bytes);
            let trimmed_bytes = trimmed.len();
            used_bytes += trimmed_bytes;
            truncated = true;
            items.push(make_context_item(sym, cand, trimmed, trimmed_bytes));
        } else {
            omitted_items += 1;
            truncated = true;
        }
    }

    debug_assert_eq!(
        used_bytes,
        items.iter().map(|i| i.content_bytes).sum::<usize>()
    );
    debug_assert!(used_bytes <= budget_bytes);

    Ok(ContextReport {
        workspace_root: ws_root.to_string_lossy().into_owned(),
        base_commit,
        overlay_files: overlay_replaced.len(),
        budget_bytes,
        used_bytes,
        hops: request.hops,
        include_tests: request.include_tests,
        truncated,
        omitted_items,
        items,
    })
}

fn make_context_item(
    sym: &ProjectedSymbol,
    cand: &ConeCandidate,
    content: String,
    content_bytes: usize,
) -> ContextItem {
    ContextItem {
        package: sym.package.clone(),
        qualified_name: sym.qualified_name.clone(),
        kind: sym.kind,
        visibility: sym.visibility,
        file: sym.file.clone(),
        start_line: sym.start_line,
        end_line: sym.end_line,
        sig_end_line: sym.sig_end_line,
        role: cand.role,
        representation: cand.representation,
        hop: cand.hop,
        source: sym.source.to_string(),
        content,
        content_bytes,
    }
}

fn validate_requested_file_not_symlink(
    host: &Host<'_>,
    ws_root: &Path,
    canon_ws_root: &Path,
    file_rel: &str,
    worktree_symlinks: &BTreeSet<String>,
) -> Result<()> {
    let prefix = format!("{file_rel}/");
    if worktree_symlinks
        .iter()
        .any(|s| s == file_rel || s.starts_with(&prefix))
    {
        return Err(Error::usage(
            "intel.bad_path",
            format!("refusing symlink path {file_rel:?}"),
        ));
    }
    let abs = overlay::join_ws_path(ws_root, file_rel);
    if overlay::is_worktree_symlink(host, &abs) {
        return Err(Error::usage(
            "intel.bad_path",
            format!("refusing symlink path {file_rel:?}"),
        ));
    }
    if host.fs.metadata(&abs).is_ok() {
        let canon = normalize_fs_path(
            &host
                .fs
                .canonicalize(&abs)
                .map_err(|e| Error::from_io("intel.read_failed", e))?,
        );
        let expected = normalize_fs_path(&overlay::join_ws_path(canon_ws_root, file_rel));
        if !canon.starts_with(canon_ws_root) || canon != expected {
            return Err(Error::usage(
                "intel.bad_path",
                format!("path {file_rel:?} resolves outside workspace or via symlink"),
            ));
        }
    }
    Ok(())
}

fn read_safe_lines<'a>(
    host: &Host<'_>,
    ws_root: &Path,
    canon_ws_root: &Path,
    config: &Config,
    file_rel: &str,
    cache: &'a mut BTreeMap<String, Option<Vec<String>>>,
) -> Result<Option<&'a [String]>> {
    if !cache.contains_key(file_rel) {
        let Some(clean_rel) = collapse_rel_posix(file_rel) else {
            return Err(Error::usage(
                "intel.bad_path",
                format!("source file {file_rel:?} escapes workspace root"),
            ));
        };
        if clean_rel.is_empty() || clean_rel == "." || file_rel.starts_with('/') {
            return Err(Error::usage(
                "intel.bad_path",
                format!("invalid workspace source path {file_rel:?}"),
            ));
        }

        let abs = overlay::join_ws_path(ws_root, &clean_rel);
        if overlay::is_worktree_symlink(host, &abs) {
            return Err(Error::usage(
                "intel.bad_path",
                format!("refusing symlink source file {file_rel:?}"),
            ));
        }

        let meta = match host.fs.metadata(&abs) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                cache.insert(file_rel.to_string(), None);
                return Ok(None);
            }
            Err(err) => return Err(Error::from_io("intel.read_failed", err)),
        };
        if meta.len > config.intel_max_file_bytes {
            return Err(Error::operational(
                "intel.file_too_large",
                format!(
                    "source file {file_rel:?} exceeds intel.max_file_bytes ({})",
                    config.intel_max_file_bytes
                ),
            ));
        }

        let canon_file = match host.fs.canonicalize(&abs) {
            Ok(p) => normalize_fs_path(&p),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                cache.insert(file_rel.to_string(), None);
                return Ok(None);
            }
            Err(err) => return Err(Error::from_io("intel.read_failed", err)),
        };
        let expected_canon = normalize_fs_path(&overlay::join_ws_path(canon_ws_root, &clean_rel));
        if !canon_file.starts_with(canon_ws_root) || canon_file != expected_canon {
            return Err(Error::usage(
                "intel.bad_path",
                format!("source file {file_rel:?} escapes workspace or traverses a symlink"),
            ));
        }

        let bytes = match host.fs.read(&canon_file) {
            Ok(b) => b,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                cache.insert(file_rel.to_string(), None);
                return Ok(None);
            }
            Err(err) => return Err(Error::from_io("intel.read_failed", err)),
        };
        if bytes.len() as u64 > config.intel_max_file_bytes {
            return Err(Error::operational(
                "intel.file_too_large",
                format!(
                    "source file {file_rel:?} exceeds intel.max_file_bytes ({})",
                    config.intel_max_file_bytes
                ),
            ));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            Error::operational(
                "intel.non_utf8",
                format!("source file {file_rel:?} is not valid UTF-8"),
            )
        })?;
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        cache.insert(file_rel.to_string(), Some(lines));
    }

    Ok(cache.get(file_rel).and_then(|v| v.as_deref()))
}

#[derive(Clone, Debug)]
struct ProjectedSymbol {
    package: String,
    qualified_name: String,
    name: String,
    kind: SymbolKind,
    visibility: Visibility,
    file: String,
    start_line: u32,
    end_line: u32,
    sig_end_line: u32,
    is_test: bool,
    refs: Vec<String>,
    source: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ConeCandidate {
    sym_idx: usize,
    role: ContextRole,
    representation: ContextRepresentation,
    hop: u8,
}

struct PkgReachability {
    known: BTreeSet<String>,
    trans_normal_build: BTreeMap<String, BTreeSet<String>>,
    trans_with_dev: BTreeMap<String, BTreeSet<String>>,
    rev_normal_build: BTreeMap<String, BTreeSet<String>>,
    rev_with_dev: BTreeMap<String, BTreeSet<String>>,
}

impl PkgReachability {
    fn build(payload: &BaseIndexPayload) -> Self {
        let mut normal_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut dev_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut known = BTreeSet::new();
        for pkg in &payload.packages {
            known.insert(pkg.name.clone());
            let mut normal = pkg.normal_deps.clone();
            normal.extend(pkg.build_deps.iter().cloned());
            normal_deps.insert(pkg.name.clone(), normal);
            dev_deps.insert(pkg.name.clone(), pkg.dev_deps.clone());
        }
        for pkg in &payload.js_packages {
            known.insert(pkg.name.clone());
            normal_deps.insert(pkg.name.clone(), pkg.local_deps.clone());
            dev_deps.insert(pkg.name.clone(), pkg.local_dev_deps.clone());
        }

        let mut trans_normal_build: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for name in &known {
            let mut visited = BTreeSet::new();
            let mut queue = VecDeque::new();
            visited.insert(name.clone());
            queue.push_back(name.clone());
            while let Some(cur) = queue.pop_front() {
                if let Some(deps) = normal_deps.get(&cur) {
                    for dep in deps {
                        if visited.insert(dep.clone()) {
                            queue.push_back(dep.clone());
                        }
                    }
                }
            }
            trans_normal_build.insert(name.clone(), visited);
        }

        let mut trans_with_dev: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for name in &known {
            let mut set = trans_normal_build.get(name).cloned().unwrap_or_default();
            if let Some(devs) = dev_deps.get(name) {
                for dev in devs {
                    if let Some(dev_trans) = trans_normal_build.get(dev) {
                        set.extend(dev_trans.iter().cloned());
                    } else {
                        set.insert(dev.clone());
                    }
                }
            }
            trans_with_dev.insert(name.clone(), set);
        }

        let mut rev_normal_build: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (src, deps) in &trans_normal_build {
            for dep in deps {
                rev_normal_build
                    .entry(dep.clone())
                    .or_default()
                    .insert(src.clone());
            }
        }

        let mut rev_with_dev: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (src, deps) in &trans_with_dev {
            for dep in deps {
                rev_with_dev
                    .entry(dep.clone())
                    .or_default()
                    .insert(src.clone());
            }
        }

        Self {
            known,
            trans_normal_build,
            trans_with_dev,
            rev_normal_build,
            rev_with_dev,
        }
    }

    fn can_reach_dep(&self, from_pkg: &str, to_pkg: &str, allow_dev: bool) -> bool {
        if from_pkg == to_pkg {
            return true;
        }
        if !self.known.contains(from_pkg) || !self.known.contains(to_pkg) {
            return false;
        }
        let map = if allow_dev {
            &self.trans_with_dev
        } else {
            &self.trans_normal_build
        };
        map.get(from_pkg).is_some_and(|set| set.contains(to_pkg))
    }

    fn can_reach_caller(&self, target_pkg: &str, caller_pkg: &str, allow_dev: bool) -> bool {
        if target_pkg == caller_pkg {
            return true;
        }
        if !self.known.contains(target_pkg) || !self.known.contains(caller_pkg) {
            return false;
        }
        let map = if allow_dev {
            &self.rev_with_dev
        } else {
            &self.rev_normal_build
        };
        map.get(target_pkg)
            .is_some_and(|set| set.contains(caller_pkg))
    }
}

fn project_context_symbols(
    payload: &BaseIndexPayload,
    overlay_replaced: &BTreeSet<String>,
    include_tests: bool,
) -> Vec<ProjectedSymbol> {
    let mut file_projections: BTreeMap<&str, BTreeSet<(&str, Vec<String>)>> = BTreeMap::new();
    for pkg in &payload.packages {
        for target in &pkg.targets {
            for file in &target.owned_files {
                let prefix = target.file_mod_paths.get(file).cloned().unwrap_or_default();
                file_projections
                    .entry(file.as_str())
                    .or_default()
                    .insert((pkg.name.as_str(), prefix));
            }
        }
    }

    type DedupeKey = (String, u32, u32, String, SymbolKind);
    let mut deduped: BTreeMap<DedupeKey, ProjectedSymbol> = BTreeMap::new();

    for (file_path, file_idx) in &payload.files {
        if file_idx.parse_status != ParseStatus::Ok {
            continue;
        }
        let source = if overlay_replaced.contains(file_path) {
            "overlay"
        } else {
            "base"
        };
        let projections: Vec<(&str, Vec<String>)> = match file_projections.get(file_path.as_str()) {
            Some(set) => set.iter().cloned().collect(),
            None => {
                let pkg_name = match file_idx.language {
                    crate::model::Language::Python => {
                        crate::py_index::deepest_py_package(&payload.py_packages, file_path)
                            .map(|pkg| pkg.name.as_str())
                            .unwrap_or("")
                    }
                    crate::model::Language::Rust => {
                        graph::deepest_enclosing_package(&payload.packages, file_path)
                            .map(|pkg| pkg.name.as_str())
                            .unwrap_or("")
                    }
                    crate::model::Language::Js | crate::model::Language::Ts => {
                        graph::deepest_js_package(&payload.js_packages, file_path)
                            .map(|pkg| pkg.name.as_str())
                            .unwrap_or("")
                    }
                    crate::model::Language::Go => {
                        crate::go_index::deepest_go_package(&payload.go_packages, file_path)
                            .map(|pkg| pkg.name.as_str())
                            .unwrap_or("")
                    }
                };
                vec![(pkg_name, Vec::new())]
            }
        };

        for (pkg_name, mod_prefix) in projections {
            for sym in &file_idx.symbols {
                if sym.is_test && !include_tests {
                    continue;
                }
                let qname = graph::combine_qualified(&mod_prefix, &sym.qualified_name);
                let key: DedupeKey = (
                    file_path.clone(),
                    sym.start_line,
                    sym.end_line,
                    qname.clone(),
                    sym.kind,
                );
                let candidate = ProjectedSymbol {
                    package: pkg_name.to_string(),
                    qualified_name: qname,
                    name: sym.name.clone(),
                    kind: sym.kind,
                    visibility: sym.visibility,
                    file: file_path.clone(),
                    start_line: sym.start_line,
                    end_line: sym.end_line,
                    sig_end_line: sym.sig_end_line.clamp(sym.start_line, sym.end_line),
                    is_test: sym.is_test,
                    refs: sym.refs.clone(),
                    source,
                };
                match deduped.get(&key) {
                    Some(existing)
                        if (&existing.package, &existing.qualified_name)
                            <= (&candidate.package, &candidate.qualified_name) => {}
                    _ => {
                        deduped.insert(key, candidate);
                    }
                }
            }
        }
    }

    let mut out: Vec<ProjectedSymbol> = deduped.into_values().collect();
    out.sort_by(|a, b| {
        (&a.package, &a.file, a.start_line, &a.qualified_name, a.kind).cmp(&(
            &b.package,
            &b.file,
            b.start_line,
            &b.qualified_name,
            b.kind,
        ))
    });
    out
}

fn select_cone(
    payload: &BaseIndexPayload,
    overlay_replaced: &BTreeSet<String>,
    impact_opt: Option<&ImpactReport>,
    request: &ContextRequest,
    query: Option<&str>,
    file_filter: Option<&str>,
) -> (Vec<ProjectedSymbol>, Vec<ConeCandidate>) {
    let projected = project_context_symbols(payload, overlay_replaced, request.include_tests);
    let reach = PkgReachability::build(payload);
    let query_lower = query.map(str::to_ascii_lowercase);

    let mut candidates: Vec<ConeCandidate> = Vec::new();
    let mut selected_indices: BTreeSet<usize> = BTreeSet::new();

    // Priority 1: Primary items (`Full`, `hop = 0`).
    let mut primary_ranked: Vec<(u8, usize)> = Vec::new();
    if let Some(impact) = impact_opt {
        let changed_keys: BTreeSet<(&str, &str, SymbolKind, &str)> = impact
            .changed_symbols
            .iter()
            .filter(|cs| cs.change != "removed")
            .map(|cs| {
                (
                    cs.package.as_str(),
                    cs.qualified_name.as_str(),
                    cs.kind,
                    cs.file.as_str(),
                )
            })
            .collect();
        for (idx, sym) in projected.iter().enumerate() {
            if !changed_keys.contains(&(
                sym.package.as_str(),
                sym.qualified_name.as_str(),
                sym.kind,
                sym.file.as_str(),
            )) {
                continue;
            }
            if let Some(tier) =
                match_symbol_filters(sym, &request.packages, file_filter, query_lower.as_deref())
            {
                primary_ranked.push((tier, idx));
            }
        }
    } else {
        for (idx, sym) in projected.iter().enumerate() {
            if let Some(tier) =
                match_symbol_filters(sym, &request.packages, file_filter, query_lower.as_deref())
            {
                primary_ranked.push((tier, idx));
            }
        }
    }

    primary_ranked.sort_by(|(t_a, idx_a), (t_b, idx_b)| {
        let a = &projected[*idx_a];
        let b = &projected[*idx_b];
        (
            t_a,
            &a.package,
            &a.file,
            a.start_line,
            &a.qualified_name,
            a.kind,
        )
            .cmp(&(
                t_b,
                &b.package,
                &b.file,
                b.start_line,
                &b.qualified_name,
                b.kind,
            ))
    });

    let mut primary_indices = Vec::with_capacity(primary_ranked.len());
    for (_, idx) in primary_ranked {
        if selected_indices.insert(idx) {
            primary_indices.push(idx);
            candidates.push(ConeCandidate {
                sym_idx: idx,
                role: ContextRole::Primary,
                representation: ContextRepresentation::Full,
                hop: 0,
            });
        }
    }

    if primary_indices.is_empty() {
        return (projected, candidates);
    }

    let seed_indices: Vec<usize> = primary_indices
        .iter()
        .copied()
        .take(MAX_PRIMARY_SEEDS)
        .collect();

    // Priority 2: Dependency cone (`Signature`, `hop = 1..=hops`).
    if request.hops > 0 {
        let mut frontier = seed_indices.clone();
        for hop in 1..=request.hops {
            let mut hop_matches: BTreeMap<usize, bool> = BTreeMap::new();
            for &src_idx in &frontier {
                let src = &projected[src_idx];
                let allow_dev = request.include_tests || src.is_test;
                for r in &src.refs {
                    let resolved = resolve_ref_candidates(r, src, &projected, &reach, allow_dev);
                    for cand_idx in resolved {
                        if selected_indices.contains(&cand_idx) {
                            continue;
                        }
                        let same_pkg = projected[cand_idx].package == src.package;
                        hop_matches
                            .entry(cand_idx)
                            .and_modify(|s| *s |= same_pkg)
                            .or_insert(same_pkg);
                    }
                }
            }

            if hop_matches.is_empty() {
                break;
            }

            let mut sorted_hop: Vec<(usize, bool)> = hop_matches.into_iter().collect();
            sorted_hop.sort_by(|(idx_a, same_a), (idx_b, same_b)| {
                let a = &projected[*idx_a];
                let b = &projected[*idx_b];
                (
                    !*same_a,
                    &a.package,
                    &a.file,
                    a.start_line,
                    &a.qualified_name,
                    a.kind,
                )
                    .cmp(&(
                        !*same_b,
                        &b.package,
                        &b.file,
                        b.start_line,
                        &b.qualified_name,
                        b.kind,
                    ))
            });

            let mut next_frontier = Vec::with_capacity(sorted_hop.len());
            for (cand_idx, _) in sorted_hop {
                if selected_indices.insert(cand_idx) {
                    candidates.push(ConeCandidate {
                        sym_idx: cand_idx,
                        role: ContextRole::Dependency,
                        representation: ContextRepresentation::Signature,
                        hop,
                    });
                    next_frontier.push(cand_idx);
                }
            }
            frontier = next_frontier;
            if frontier.is_empty() {
                break;
            }
        }
    }

    // Priority 3: Caller cone (`Signature`, `hop = 1`).
    let mut caller_matches: BTreeMap<usize, bool> = BTreeMap::new();
    for &seed_idx in &seed_indices {
        let seed = &projected[seed_idx];
        if seed.kind == SymbolKind::Impl {
            continue;
        }
        let suffix = format!("::{}", seed.name);
        for (cand_idx, cand) in projected.iter().enumerate() {
            if selected_indices.contains(&cand_idx) {
                continue;
            }
            if cand.package != seed.package {
                if seed.visibility == Visibility::Private {
                    continue;
                }
                let allow_dev = request.include_tests || cand.is_test;
                if !reach.can_reach_caller(&seed.package, &cand.package, allow_dev) {
                    continue;
                }
            }
            if cand
                .refs
                .iter()
                .any(|r| r == &seed.name || r.ends_with(&suffix))
            {
                let same_pkg = cand.package == seed.package;
                caller_matches
                    .entry(cand_idx)
                    .and_modify(|s| *s |= same_pkg)
                    .or_insert(same_pkg);
            }
        }
    }

    let mut sorted_callers: Vec<(usize, bool)> = caller_matches.into_iter().collect();
    sorted_callers.sort_by(|(idx_a, same_a), (idx_b, same_b)| {
        let a = &projected[*idx_a];
        let b = &projected[*idx_b];
        (
            !*same_a,
            &a.package,
            &a.file,
            a.start_line,
            &a.qualified_name,
            a.kind,
        )
            .cmp(&(
                !*same_b,
                &b.package,
                &b.file,
                b.start_line,
                &b.qualified_name,
                b.kind,
            ))
    });

    for (cand_idx, _) in sorted_callers {
        if selected_indices.insert(cand_idx) {
            candidates.push(ConeCandidate {
                sym_idx: cand_idx,
                role: ContextRole::Caller,
                representation: ContextRepresentation::Signature,
                hop: 1,
            });
        }
    }

    (projected, candidates)
}

fn match_symbol_filters(
    sym: &ProjectedSymbol,
    packages: &[String],
    file_filter: Option<&str>,
    query_lower: Option<&str>,
) -> Option<u8> {
    if !packages.is_empty() && !packages.iter().any(|p| p == &sym.package) {
        return None;
    }
    if let Some(ff) = file_filter {
        let prefix = format!("{ff}/");
        if sym.file != ff && !sym.file.starts_with(&prefix) {
            return None;
        }
    }
    let Some(needle) = query_lower else {
        return Some(0);
    };
    let name_l = sym.name.to_ascii_lowercase();
    let qname_l = sym.qualified_name.to_ascii_lowercase();
    if name_l == needle || qname_l == needle {
        Some(0)
    } else if qname_l.ends_with(&format!("::{needle}")) {
        Some(1)
    } else if name_l.starts_with(needle) || qname_l.starts_with(needle) {
        Some(2)
    } else if name_l.contains(needle) || qname_l.contains(needle) {
        Some(3)
    } else {
        None
    }
}

fn resolve_ref_candidates(
    raw_ref: &str,
    src: &ProjectedSymbol,
    projected: &[ProjectedSymbol],
    reach: &PkgReachability,
    allow_dev: bool,
) -> Vec<usize> {
    if raw_ref.contains("::") {
        let norm = raw_ref
            .strip_prefix("crate::")
            .or_else(|| raw_ref.strip_prefix("self::"))
            .unwrap_or(raw_ref);
        let tail_pat = format!("::{norm}");
        let mut out = Vec::new();
        for (idx, cand) in projected.iter().enumerate() {
            if cand.kind == SymbolKind::Impl {
                continue;
            }
            if cand.package != src.package && cand.visibility == Visibility::Private {
                continue;
            }
            if !reach.can_reach_dep(&src.package, &cand.package, allow_dev) {
                continue;
            }
            let crate_ident = cand.package.replace('-', "_");
            let crate_stripped = norm
                .strip_prefix(&crate_ident)
                .and_then(|rest| rest.strip_prefix("::"));
            let matched = cand.qualified_name == norm
                || cand.qualified_name.ends_with(&tail_pat)
                || crate_stripped.is_some_and(|tail| {
                    cand.qualified_name == tail
                        || cand.qualified_name.ends_with(&format!("::{tail}"))
                });
            if matched {
                out.push(idx);
            }
        }
        out
    } else {
        let mut out = Vec::new();
        for (idx, cand) in projected.iter().enumerate() {
            if cand.kind == SymbolKind::Impl {
                continue;
            }
            if cand.package != src.package && cand.visibility == Visibility::Private {
                continue;
            }
            if !reach.can_reach_dep(&src.package, &cand.package, allow_dev) {
                continue;
            }
            if cand.name == raw_ref {
                out.push(idx);
                if out.len() > MAX_AMBIGUOUS_PER_REF {
                    return Vec::new();
                }
            }
        }
        out
    }
}

fn format_symbol_slice(
    sym: &ProjectedSymbol,
    lines: &[String],
    repr: ContextRepresentation,
) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let max_line = lines.len() as u32;
    let start = sym.start_line.clamp(1, max_line);
    let end = sym.end_line.clamp(start, max_line);
    let sig_end = sym.sig_end_line.clamp(start, end);

    match repr {
        ContextRepresentation::Full => lines[(start as usize - 1)..=(end as usize - 1)].join("\n"),
        ContextRepresentation::Signature => {
            if matches!(
                sym.kind,
                SymbolKind::Struct
                    | SymbolKind::Enum
                    | SymbolKind::TypeAlias
                    | SymbolKind::Const
                    | SymbolKind::Static
            ) {
                let cap_end = start.saturating_add(MAX_TYPE_SIG_LINES - 1);
                if sig_end > cap_end {
                    let mut out = lines[(start as usize - 1)..=(cap_end as usize - 1)].join("\n");
                    out.push_str("\n// ...");
                    out
                } else {
                    lines[(start as usize - 1)..=(sig_end as usize - 1)].join("\n")
                }
            } else {
                lines[(start as usize - 1)..=(sig_end as usize - 1)].join("\n")
            }
        }
    }
}

fn trim_content_to_budget(content: &str, budget_bytes: usize) -> String {
    let mut out = String::new();
    for line in content.lines() {
        let needed = if out.is_empty() {
            line.len()
        } else {
            1 + line.len()
        };
        if out.len() + needed <= budget_bytes {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(line);
        } else {
            if out.is_empty() {
                out.push_str(truncate_utf8(line, budget_bytes));
            }
            break;
        }
    }
    out
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use xqua_home::MapEnv;
    use xqua_os::{NoFailpoints, RealClock, RealFs};

    use super::*;
    use crate::{
        model::{
            BaseSource, ChangedSymbol, DEFAULT_CONTEXT_BUDGET_BYTES, IndexedPackage, IndexedTarget,
            TargetKind, WideningScope,
        },
        parse::parse_rust_bytes,
    };

    fn make_pkg(
        name: &str,
        dir: &str,
        root_file: &str,
        normal_deps: Vec<&str>,
        dev_deps: Vec<&str>,
    ) -> IndexedPackage {
        let mut file_mod_paths = BTreeMap::new();
        file_mod_paths.insert(root_file.to_string(), Vec::new());
        IndexedPackage {
            name: name.to_string(),
            version: "0.1.0".to_string(),
            dir: dir.to_string(),
            manifest_path: format!("{dir}/Cargo.toml"),
            proc_macro: false,
            build_script: None,
            targets: vec![IndexedTarget {
                kind: TargetKind::Lib,
                name: name.to_string(),
                root_path: root_file.to_string(),
                test: true,
                doctest: false,
                rust_linkable: true,
                owned_files: vec![root_file.to_string()],
                file_mod_paths,
                conservative_wide: false,
                wide_reasons: Vec::new(),
            }],
            normal_deps: normal_deps.into_iter().map(str::to_string).collect(),
            dev_deps: dev_deps.into_iter().map(str::to_string).collect(),
            build_deps: Vec::new(),
            normal_dep_dirs: Vec::new(),
            dev_dep_dirs: Vec::new(),
            build_dep_dirs: Vec::new(),
        }
    }

    #[test]
    fn test_truncate_utf8_and_line_cap_with_crlf() {
        let text = "abcd\u{1F600}ef"; // 4 + 4 + 2 = 10 bytes
        assert_eq!(truncate_utf8(text, 6), "abcd");
        assert_eq!(truncate_utf8(text, 8), "abcd\u{1F600}");
        assert_eq!(truncate_utf8(text, 100), text);

        // Long struct exceeding MAX_TYPE_SIG_LINES (40) gets "\n// ..." marker.
        let mut big_struct = String::from("pub struct Big {\r\n");
        for i in 0..50 {
            big_struct.push_str(&format!("    pub f_{i}: u32,\r\n"));
        }
        big_struct.push_str("}\r\n");
        let lines: Vec<String> = big_struct.lines().map(str::to_string).collect();
        let sym = ProjectedSymbol {
            package: "a".into(),
            qualified_name: "Big".into(),
            name: "Big".into(),
            kind: SymbolKind::Struct,
            visibility: Visibility::Public,
            file: "a/src/lib.rs".into(),
            start_line: 1,
            end_line: lines.len() as u32,
            sig_end_line: lines.len() as u32,
            is_test: false,
            refs: Vec::new(),
            source: "base",
        };
        let sliced = format_symbol_slice(&sym, &lines, ContextRepresentation::Signature);
        assert!(sliced.ends_with("\n// ..."));
        assert_eq!(sliced.lines().count(), MAX_TYPE_SIG_LINES as usize + 1);
    }

    #[test]
    fn test_cone_hops_reachability_and_callers() {
        let mut files = BTreeMap::new();
        let a_src = r#"
pub fn core_helper() -> i32 { leaf_util() }
pub fn leaf_util() -> i32 { 7 }
fn private_fn() -> i32 { 1 }
"#;
        let b_src = r#"
pub fn entry() -> i32 { core_helper() }
#[cfg(test)]
mod tests {
    #[test]
    fn smoke_check() { let _ = entry(); }
}
"#;
        let unrelated_src = r#"
pub fn core_helper() -> i32 { 99 }
pub fn bystander() -> i32 { core_helper() }
"#;
        let c_dev_src = r#"
#[cfg(test)]
mod tests {
    #[test]
    fn dev_caller() { let _ = entry(); }
}
"#;
        files.insert(
            "a/src/lib.rs".into(),
            parse_rust_bytes("a/src/lib.rs", a_src.as_bytes(), 1024 * 1024),
        );
        files.insert(
            "b/src/lib.rs".into(),
            parse_rust_bytes("b/src/lib.rs", b_src.as_bytes(), 1024 * 1024),
        );
        files.insert(
            "unrelated/src/lib.rs".into(),
            parse_rust_bytes(
                "unrelated/src/lib.rs",
                unrelated_src.as_bytes(),
                1024 * 1024,
            ),
        );
        files.insert(
            "c/src/lib.rs".into(),
            parse_rust_bytes("c/src/lib.rs", c_dev_src.as_bytes(), 1024 * 1024),
        );

        let payload = BaseIndexPayload {
            packages: vec![
                make_pkg("a", "a", "a/src/lib.rs", vec![], vec![]),
                make_pkg("b", "b", "b/src/lib.rs", vec!["a"], vec![]),
                make_pkg(
                    "unrelated",
                    "unrelated",
                    "unrelated/src/lib.rs",
                    vec![],
                    vec![],
                ),
                make_pkg("c", "c", "c/src/lib.rs", vec![], vec!["b"]),
            ],
            external_deps: Vec::new(),
            files,
            ..BaseIndexPayload::default()
        };

        // Query `entry` with hops = 2, include_tests = false:
        // Primary: `b::entry`
        // Hop 1 dep: `a::core_helper` (NOT `unrelated::core_helper`, pruned by Cargo reachability!)
        // Hop 2 dep: `a::leaf_util`
        // Callers: none (because `b::smoke_check` and `c::dev_caller` are `is_test`, and `unrelated::bystander` has no dep on `b`)
        let req = ContextRequest {
            query: Some("entry".into()),
            hops: 2,
            budget_bytes: DEFAULT_CONTEXT_BUDGET_BYTES,
            include_tests: false,
            ..Default::default()
        };
        let (projected, cands) =
            select_cone(&payload, &BTreeSet::new(), None, &req, Some("entry"), None);
        let summary: Vec<(&str, &str, ContextRole, u8)> = cands
            .iter()
            .map(|c| {
                let s = &projected[c.sym_idx];
                (s.package.as_str(), s.qualified_name.as_str(), c.role, c.hop)
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("b", "entry", ContextRole::Primary, 0),
                ("a", "core_helper", ContextRole::Dependency, 1),
                ("a", "leaf_util", ContextRole::Dependency, 2),
            ]
        );

        // With `include_tests = true`, callers `b::tests::smoke_check` (same pkg first) and `c::tests::dev_caller` (dev_dep!) appear.
        let req_tests = ContextRequest {
            query: Some("entry".into()),
            hops: 1,
            budget_bytes: DEFAULT_CONTEXT_BUDGET_BYTES,
            include_tests: true,
            ..Default::default()
        };
        let (proj_t, cands_t) = select_cone(
            &payload,
            &BTreeSet::new(),
            None,
            &req_tests,
            Some("entry"),
            None,
        );
        let callers: Vec<(&str, &str)> = cands_t
            .iter()
            .filter(|c| c.role == ContextRole::Caller)
            .map(|c| {
                let s = &proj_t[c.sym_idx];
                (s.package.as_str(), s.qualified_name.as_str())
            })
            .collect();
        assert_eq!(
            callers,
            vec![("b", "tests::smoke_check"), ("c", "tests::dev_caller")]
        );
    }

    #[test]
    fn test_validation_and_symlink_refusal_end_to_end() {
        let scratch = xqua_test_support::scratch("intel-ctx");
        let home_dir = scratch.join("home");
        let ws = scratch.join("ws");
        std::fs::create_dir_all(ws.join("src")).expect("mkdir");
        std::fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write manifest");
        std::fs::write(
            ws.join("src/lib.rs"),
            "pub fn alpha(x: i32) -> i32 {\n    beta(x)\n}\npub fn beta(x: i32) -> i32 {\n    x + 1\n}\n",
        )
        .expect("write lib.rs");

        let fs = RealFs;
        let clock = RealClock;
        let fp = NoFailpoints;
        let host = Host::new(&fs, &clock, &fp);
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().as_ref());
        let home = Home::resolve(&env, &host).expect("resolve home");
        home.ensure(&host).expect("ensure home");

        // Missing selector.
        let err_missing = build_context(&home, &host, &ws, &ContextRequest::default())
            .expect_err("missing selector");
        assert_eq!(err_missing.code, "intel.missing_selector");

        // --base without --affected.
        let err_base = build_context(
            &home,
            &host,
            &ws,
            &ContextRequest {
                query: Some("alpha".into()),
                base_ref: Some("HEAD".into()),
                ..Default::default()
            },
        )
        .expect_err("base requires affected");
        assert_eq!(err_base.code, "intel.base_requires_affected");

        // --hops > 2.
        let err_hops = build_context(
            &home,
            &host,
            &ws,
            &ContextRequest {
                query: Some("alpha".into()),
                hops: 3,
                ..Default::default()
            },
        )
        .expect_err("bad hops");
        assert_eq!(err_hops.code, "intel.bad_hops");

        // --file escape.
        let err_escape = build_context(
            &home,
            &host,
            &ws,
            &ContextRequest {
                file: Some("../outside.rs".into()),
                ..Default::default()
            },
        )
        .expect_err("escape path");
        assert_eq!(err_escape.code, "intel.bad_path");

        // Valid query with budget clamping (0 -> MIN_CONTEXT_BUDGET_BYTES = 1024).
        let report = build_context(
            &home,
            &host,
            &ws,
            &ContextRequest {
                query: Some("alpha".into()),
                hops: 1,
                budget_bytes: 0,
                ..Default::default()
            },
        )
        .expect("build context");
        assert_eq!(report.budget_bytes, MIN_CONTEXT_BUDGET_BYTES);
        assert_eq!(
            report.used_bytes,
            report.items.iter().map(|i| i.content_bytes).sum::<usize>()
        );
        assert_eq!(report.items.len(), 2);
        assert_eq!(report.items[0].qualified_name, "alpha");
        assert_eq!(report.items[0].role, ContextRole::Primary);
        assert_eq!(report.items[0].representation, ContextRepresentation::Full);
        assert_eq!(report.items[1].qualified_name, "beta");
        assert_eq!(report.items[1].role, ContextRole::Dependency);
        assert_eq!(
            report.items[1].representation,
            ContextRepresentation::Signature
        );

        #[cfg(unix)]
        {
            let outside = scratch.join("secret.rs");
            std::fs::write(&outside, "pub fn secret() {}\n").expect("write secret");
            std::os::unix::fs::symlink(&outside, ws.join("src/link.rs")).expect("symlink");
            let err_sym = build_context(
                &home,
                &host,
                &ws,
                &ContextRequest {
                    file: Some("src/link.rs".into()),
                    ..Default::default()
                },
            )
            .expect_err("refuse symlink");
            assert_eq!(err_sym.code, "intel.bad_path");
        }
    }

    #[test]
    fn test_affected_cone_and_exact_ranking() {
        let mut files = BTreeMap::new();
        let src = r#"
pub fn helper_sub() -> i32 { 1 }
pub fn helper() -> i32 { 2 }
pub fn mod_fn() -> i32 { helper() }
"#;
        files.insert(
            "a/src/lib.rs".into(),
            parse_rust_bytes("a/src/lib.rs", src.as_bytes(), 1024 * 1024),
        );
        let payload = BaseIndexPayload {
            packages: vec![make_pkg("a", "a", "a/src/lib.rs", vec![], vec![])],
            external_deps: Vec::new(),
            files,
            ..BaseIndexPayload::default()
        };

        // Exact match ranks ahead of substring match.
        let req_q = ContextRequest {
            query: Some("helper".into()),
            hops: 0,
            budget_bytes: DEFAULT_CONTEXT_BUDGET_BYTES,
            ..Default::default()
        };
        let (proj_q, cands_q) = select_cone(
            &payload,
            &BTreeSet::new(),
            None,
            &req_q,
            Some("helper"),
            None,
        );
        let names_q: Vec<&str> = cands_q
            .iter()
            .filter(|c| c.role == ContextRole::Primary)
            .map(|c| proj_q[c.sym_idx].qualified_name.as_str())
            .collect();
        assert_eq!(names_q, vec!["helper", "helper_sub"]);

        // Affected mode selects modified/added symbols and skips removed ones.
        let impact = ImpactReport {
            workspace_root: "/ws".into(),
            base_commit: Some("0000".into()),
            base_source: BaseSource::Head,
            widened: WideningScope::None,
            fallback_reasons: Vec::new(),
            changed_files: Vec::new(),
            changed_symbols: vec![
                ChangedSymbol {
                    package: "a".into(),
                    qualified_name: "mod_fn".into(),
                    kind: SymbolKind::Fn,
                    change: "modified".into(),
                    file: "a/src/lib.rs".into(),
                },
                ChangedSymbol {
                    package: "a".into(),
                    qualified_name: "gone_fn".into(),
                    kind: SymbolKind::Fn,
                    change: "removed".into(),
                    file: "a/src/lib.rs".into(),
                },
            ],
            affected_packages: Vec::new(),
            affected_targets: Vec::new(),
            disabled_targets: Vec::new(),
            affected_check_packages: Vec::new(),
            affected_check_targets: Vec::new(),
        };
        let req_aff = ContextRequest {
            affected: true,
            hops: 1,
            budget_bytes: DEFAULT_CONTEXT_BUDGET_BYTES,
            ..Default::default()
        };
        let (proj_a, cands_a) = select_cone(
            &payload,
            &BTreeSet::new(),
            Some(&impact),
            &req_aff,
            None,
            None,
        );
        let summary: Vec<(&str, ContextRole)> = cands_a
            .iter()
            .map(|c| (proj_a[c.sym_idx].qualified_name.as_str(), c.role))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("mod_fn", ContextRole::Primary),
                ("helper", ContextRole::Dependency),
            ]
        );
    }

    #[test]
    fn test_budget_overflow_truncates_first_and_omits_excess() {
        let scratch = xqua_test_support::scratch("intel-ctx-budget");
        let home_dir = scratch.join("home");
        let ws = scratch.join("ws");
        std::fs::create_dir_all(ws.join("src")).expect("mkdir");
        std::fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write manifest");

        // Build a primary fn > 1024 bytes plus a second fn so packing hits both trim & omission.
        let mut src = String::from("pub fn huge() -> i32 {\n");
        for i in 0..80 {
            src.push_str(&format!("    let v_{i} = {i};\n"));
        }
        src.push_str("    0\n}\npub fn second() -> i32 { 1 }\n");
        std::fs::write(ws.join("src/lib.rs"), &src).expect("write lib.rs");

        let fs = RealFs;
        let clock = RealClock;
        let fp = NoFailpoints;
        let host = Host::new(&fs, &clock, &fp);
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().as_ref());
        let home = Home::resolve(&env, &host).expect("resolve home");
        home.ensure(&host).expect("ensure home");

        let report = build_context(
            &home,
            &host,
            &ws,
            &ContextRequest {
                file: Some("src/lib.rs".into()),
                hops: 0,
                budget_bytes: MIN_CONTEXT_BUDGET_BYTES,
                ..Default::default()
            },
        )
        .expect("build context");

        assert_eq!(report.budget_bytes, MIN_CONTEXT_BUDGET_BYTES);
        assert!(report.used_bytes <= MIN_CONTEXT_BUDGET_BYTES);
        assert_eq!(
            report.used_bytes,
            report.items.iter().map(|i| i.content_bytes).sum::<usize>()
        );
        assert!(report.truncated);
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.omitted_items, 1);
    }
}
