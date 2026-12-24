//! Workspace manifest loading, module-tree walking, reverse-dependency closure,
//! symbol projection, and conservative widening impact engine (R3..R7, R13).

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Component, Path, PathBuf},
};

use xqua_eco_js::{JsWorkspace, TsConfig, is_js_test_file};
use xqua_eco_rust::{
    build_manifest::{self, BuildDepKind, BuildScript},
    manifest::{self, Workspace},
};
use xqua_git::{DiffEntry, DiffStatus};
use xqua_os::{Host, Result};

use crate::{
    go_index::{
        self, GoImportTarget, deepest_go_package, embedding_package_names, is_go_config_path,
        is_go_native_companion, is_go_path, is_testdata_path, resolve_stored_go_import,
        test_embedding_package_names,
    },
    model::{
        AffectedCheckTarget, AffectedTarget, AffectedTargetKind, BaseIndexPayload, BaseSource,
        ChangedFile, ChangedSymbol, CheckTargetKind, CrossLangEdge, FileIndex, FileSymbol,
        ImpactReport, IndexedExternalDep, IndexedJsPackage, IndexedPackage, IndexedPyPackage,
        IndexedTarget, IndexedTsProject, IntelGraphNode, Language, MAX_MOD_DEPTH, ModDecl,
        ParseStatus, SymbolEntry, SymbolQuery, SymbolsReport, TargetKind, WideningScope,
        diff_status_str, join_rel_posix, normalize_fs_path, parent_rel_posix, to_workspace_rel,
    },
    parse_js::is_js_ts_path,
    py_index::{self, deepest_py_package, is_py_path, resolve_stored_py_import},
};

/// Construct a [`BaseIndexPayload`] by loading manifests and discovering targets
/// exclusively through `fs_host` (either `GitTreeFs` for a commit or live `Host`).
pub fn build_payload_from_fs(
    fs_host: &Host<'_>,
    ws_root: &Path,
    files: BTreeMap<String, FileIndex>,
) -> Result<BaseIndexPayload> {
    let ws_root_norm = normalize_fs_path(ws_root);
    let root_manifest = ws_root_norm.join("Cargo.toml");
    let (packages, external_deps) = if fs_host.fs.metadata(&root_manifest).is_ok() {
        let workspace = manifest::load_workspace(fs_host, &root_manifest)?;
        build_packages_and_externals(fs_host, &workspace, &files)?
    } else {
        (Vec::new(), Vec::new())
    };
    let mut payload = BaseIndexPayload {
        packages,
        external_deps,
        files,
        ..BaseIndexPayload::default()
    };
    attach_js_index(fs_host, &ws_root_norm, &mut payload);
    attach_py_index(fs_host, &ws_root_norm, &mut payload);
    attach_go_index(fs_host, &ws_root_norm, &mut payload);
    Ok(payload)
}

/// Re-walk module trees for existing packages against an updated effective `files` map
/// (used when only existing `.rs` files changed and no `Cargo.toml` or file set changed).
pub fn refresh_target_ownership(
    packages: &mut [IndexedPackage],
    files: &BTreeMap<String, FileIndex>,
) {
    for pkg in packages.iter_mut() {
        for target in &mut pkg.targets {
            let walk = walk_target_modules(&target.root_path, files);
            target.owned_files = walk.owned_files;
            target.file_mod_paths = walk.file_mod_paths;
            target.conservative_wide = walk.conservative_wide;
            target.wide_reasons = walk.wide_reasons;
        }
    }
}

fn dir_key(ws_root: &Path, dir: &Path) -> String {
    if let Some(rel) = to_workspace_rel(ws_root, dir) {
        return rel;
    }
    let ws_norm = normalize_fs_path(ws_root);
    let dir_norm = normalize_fs_path(dir);
    let ws_comps: Vec<Component<'_>> = ws_norm.components().collect();
    let dir_comps: Vec<Component<'_>> = dir_norm.components().collect();
    let common = ws_comps
        .iter()
        .zip(dir_comps.iter())
        .take_while(|(a, b)| a == b)
        .count();
    if common > 0 {
        let mut parts: Vec<String> = vec!["..".to_string(); ws_comps.len() - common];
        for comp in &dir_comps[common..] {
            parts.push(comp.as_os_str().to_string_lossy().into_owned());
        }
        if !parts.is_empty() {
            return parts.join("/");
        }
    }
    dir_norm.to_string_lossy().replace('\\', "/")
}

fn build_packages_and_externals(
    fs_host: &Host<'_>,
    workspace: &Workspace,
    files: &BTreeMap<String, FileIndex>,
) -> Result<(Vec<IndexedPackage>, Vec<IndexedExternalDep>)> {
    let ws_root = normalize_fs_path(&workspace.root);
    let member_by_dir: BTreeMap<PathBuf, String> = workspace
        .members
        .iter()
        .map(|m| (normalize_fs_path(&m.dir), m.name.clone()))
        .collect();

    let mut packages = Vec::new();
    let mut ext_queue: VecDeque<PathBuf> = VecDeque::new();
    let mut seen_ext: BTreeSet<PathBuf> = BTreeSet::new();

    for member in &workspace.members {
        let bm =
            build_manifest::parse_build_manifest(fs_host, &member.manifest_path, Some(workspace))?;
        let pkg_dir = dir_key(&ws_root, &bm.dir);
        let manifest_path = dir_key(&ws_root, &bm.manifest_path);

        let mut normal_deps = BTreeSet::new();
        let mut dev_deps = BTreeSet::new();
        let mut build_deps = BTreeSet::new();
        let mut normal_dep_dirs = BTreeSet::new();
        let mut dev_dep_dirs = BTreeSet::new();
        let mut build_dep_dirs = BTreeSet::new();

        for dep in &bm.deps {
            let Some(raw_path) = &dep.path else {
                continue;
            };
            let dep_dir = normalize_fs_path(raw_path);
            let target_dir_key = dir_key(&ws_root, &dep_dir);
            if let Some(member_name) = member_by_dir.get(&dep_dir) {
                match dep.kind {
                    BuildDepKind::Normal => {
                        normal_deps.insert(member_name.clone());
                        normal_dep_dirs.insert(target_dir_key);
                    }
                    BuildDepKind::Dev => {
                        dev_deps.insert(member_name.clone());
                        dev_dep_dirs.insert(target_dir_key);
                    }
                    BuildDepKind::Build => {
                        build_deps.insert(member_name.clone());
                        build_dep_dirs.insert(target_dir_key);
                    }
                }
            } else {
                match dep.kind {
                    BuildDepKind::Normal => {
                        normal_dep_dirs.insert(target_dir_key);
                    }
                    BuildDepKind::Dev => {
                        dev_dep_dirs.insert(target_dir_key);
                    }
                    BuildDepKind::Build => {
                        build_dep_dirs.insert(target_dir_key);
                    }
                }
                if seen_ext.insert(dep_dir.clone()) {
                    ext_queue.push_back(dep_dir);
                }
            }
        }

        let proc_macro = bm.lib.as_ref().is_some_and(|l| l.proc_macro);
        let build_script = match &bm.build {
            BuildScript::None => None,
            BuildScript::Path(rel) => join_rel_posix(&pkg_dir, &rel.to_string_lossy()),
        };

        let mut targets = Vec::new();
        if let Some(lib) = &bm.lib
            && let Some(root_path) = join_rel_posix(&pkg_dir, &lib.path.to_string_lossy())
        {
            let rust_linkable = lib.proc_macro
                || lib
                    .crate_types
                    .iter()
                    .any(|ty| matches!(ty.as_str(), "lib" | "rlib"));
            let walk = walk_target_modules(&root_path, files);
            targets.push(IndexedTarget {
                kind: TargetKind::Lib,
                name: lib.name.clone(),
                root_path,
                test: lib.test,
                doctest: lib.doctest,
                rust_linkable,
                owned_files: walk.owned_files,
                file_mod_paths: walk.file_mod_paths,
                conservative_wide: walk.conservative_wide,
                wide_reasons: walk.wide_reasons,
            });
        }
        for bin in &bm.bins {
            if let Some(root_path) = join_rel_posix(&pkg_dir, &bin.path.to_string_lossy()) {
                let walk = walk_target_modules(&root_path, files);
                targets.push(IndexedTarget {
                    kind: TargetKind::Bin,
                    name: bin.name.clone(),
                    root_path,
                    test: bin.test,
                    doctest: false,
                    rust_linkable: false,
                    owned_files: walk.owned_files,
                    file_mod_paths: walk.file_mod_paths,
                    conservative_wide: walk.conservative_wide,
                    wide_reasons: walk.wide_reasons,
                });
            }
        }
        for test in &bm.tests {
            if let Some(root_path) = join_rel_posix(&pkg_dir, &test.path.to_string_lossy()) {
                let walk = walk_target_modules(&root_path, files);
                targets.push(IndexedTarget {
                    kind: TargetKind::Test,
                    name: test.name.clone(),
                    root_path,
                    test: test.test,
                    doctest: false,
                    rust_linkable: false,
                    owned_files: walk.owned_files,
                    file_mod_paths: walk.file_mod_paths,
                    conservative_wide: walk.conservative_wide,
                    wide_reasons: walk.wide_reasons,
                });
            }
        }
        if let Some(bs_path) = &build_script {
            let walk = walk_target_modules(bs_path, files);
            targets.push(IndexedTarget {
                kind: TargetKind::BuildScript,
                name: "build_script_build".to_string(),
                root_path: bs_path.clone(),
                test: false,
                doctest: false,
                rust_linkable: false,
                owned_files: walk.owned_files,
                file_mod_paths: walk.file_mod_paths,
                conservative_wide: walk.conservative_wide,
                wide_reasons: walk.wide_reasons,
            });
        }

        packages.push(IndexedPackage {
            name: bm.name,
            version: bm.version.to_string(),
            dir: pkg_dir,
            manifest_path,
            proc_macro,
            build_script,
            targets,
            normal_deps: normal_deps.into_iter().collect(),
            dev_deps: dev_deps.into_iter().collect(),
            build_deps: build_deps.into_iter().collect(),
            normal_dep_dirs: normal_dep_dirs.into_iter().collect(),
            dev_dep_dirs: dev_dep_dirs.into_iter().collect(),
            build_dep_dirs: build_dep_dirs.into_iter().collect(),
        });
    }

    // R7: walk non-member reachable path dependencies as intermediate graph nodes.
    let mut external_deps = Vec::new();
    while let Some(ext_dir) = ext_queue.pop_front() {
        let ext_manifest = ext_dir.join("Cargo.toml");
        if fs_host.fs.metadata(&ext_manifest).is_err() {
            continue;
        }
        let parsed = parse_external_manifest(fs_host, &ext_dir, &ext_manifest, workspace);
        let Ok((name, deps)) = parsed else {
            continue;
        };
        let mut normal_dep_dirs = BTreeSet::new();
        let mut dev_dep_dirs = BTreeSet::new();
        let mut build_dep_dirs = BTreeSet::new();
        for (dep_kind, dep_path) in deps {
            let norm = normalize_fs_path(&dep_path);
            let key = dir_key(&ws_root, &norm);
            match dep_kind {
                manifest::DepKind::Normal => {
                    normal_dep_dirs.insert(key);
                }
                manifest::DepKind::Dev => {
                    dev_dep_dirs.insert(key);
                }
                manifest::DepKind::Build => {
                    build_dep_dirs.insert(key);
                }
            }
            if !member_by_dir.contains_key(&norm) && seen_ext.insert(norm.clone()) {
                ext_queue.push_back(norm);
            }
        }
        external_deps.push(IndexedExternalDep {
            name,
            dir: dir_key(&ws_root, &ext_dir),
            manifest_path: dir_key(&ws_root, &ext_manifest),
            normal_dep_dirs: normal_dep_dirs.into_iter().collect(),
            dev_dep_dirs: dev_dep_dirs.into_iter().collect(),
            build_dep_dirs: build_dep_dirs.into_iter().collect(),
        });
    }

    packages.sort_by(|a, b| a.name.cmp(&b.name));
    external_deps.sort_by(|a, b| a.dir.cmp(&b.dir));
    Ok((packages, external_deps))
}

fn parse_external_manifest(
    fs_host: &Host<'_>,
    ext_dir: &Path,
    ext_manifest: &Path,
    caller_ws: &Workspace,
) -> Result<(String, Vec<(manifest::DepKind, PathBuf)>)> {
    let (root_dir, root_manifest) = manifest::discover_root(fs_host, Some(ext_dir))?;
    let (pkg_table, inherited_deps) = if normalize_fs_path(&root_dir) == normalize_fs_path(ext_dir)
        || normalize_fs_path(&root_manifest) == normalize_fs_path(ext_manifest)
    {
        (caller_ws.workspace_package.clone(), BTreeMap::new())
    } else {
        let root = manifest::parse_manifest(fs_host, &root_manifest, None, None, None)?;
        (root.workspace_package, root.workspace_dependencies)
    };
    let m = manifest::parse_manifest(
        fs_host,
        ext_manifest,
        Some(&pkg_table),
        Some(&root_dir),
        Some(&inherited_deps),
    )?;
    let name = m.package_name.unwrap_or_else(|| {
        ext_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    });
    let deps = m
        .dependencies
        .into_iter()
        .filter_map(|d| d.path.map(|p| (d.kind, p)))
        .collect();
    Ok((name, deps))
}

struct ModuleWalk {
    owned_files: Vec<String>,
    file_mod_paths: BTreeMap<String, Vec<String>>,
    conservative_wide: bool,
    wide_reasons: Vec<String>,
}

fn walk_target_modules(root_path: &str, files: &BTreeMap<String, FileIndex>) -> ModuleWalk {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut file_mod_paths: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut wide_reasons: BTreeSet<String> = BTreeSet::new();

    #[allow(clippy::too_many_arguments)]
    fn visit(
        path: String,
        mod_prefix: Vec<String>,
        depth: usize,
        is_crate_root: bool,
        via_path_attr: bool,
        files: &BTreeMap<String, FileIndex>,
        visited: &mut BTreeSet<String>,
        file_mod_paths: &mut BTreeMap<String, Vec<String>>,
        wide_reasons: &mut BTreeSet<String>,
    ) {
        if !visited.insert(path.clone()) {
            return;
        }
        file_mod_paths.insert(path.clone(), mod_prefix.clone());

        let Some(file_idx) = files.get(&path) else {
            return;
        };
        if file_idx.has_dynamic_include {
            wide_reasons.insert("dynamic_include_or_path_attr".to_string());
        }
        if file_idx.parse_status != ParseStatus::Ok {
            return;
        }

        for decl in &file_idx.mod_decls {
            if depth + 1 > MAX_MOD_DEPTH {
                wide_reasons.insert("dynamic_include_or_path_attr".to_string());
                continue;
            }
            match resolve_mod_decl(&path, is_crate_root, via_path_attr, decl, files) {
                Some(child_path) => {
                    let mut child_prefix = mod_prefix.clone();
                    for step in &decl.inline_steps {
                        child_prefix.push(step.name.clone());
                    }
                    child_prefix.push(decl.name.clone());
                    visit(
                        child_path,
                        child_prefix,
                        depth + 1,
                        false,
                        decl.explicit_path.is_some(),
                        files,
                        visited,
                        file_mod_paths,
                        wide_reasons,
                    );
                }
                None => {
                    wide_reasons.insert("dynamic_include_or_path_attr".to_string());
                }
            }
        }
    }

    visit(
        root_path.to_string(),
        Vec::new(),
        0,
        true,
        false,
        files,
        &mut visited,
        &mut file_mod_paths,
        &mut wide_reasons,
    );

    ModuleWalk {
        owned_files: visited.into_iter().collect(),
        file_mod_paths,
        conservative_wide: !wide_reasons.is_empty(),
        wide_reasons: wide_reasons.into_iter().collect(),
    }
}

fn resolve_mod_decl(
    current_file: &str,
    is_crate_root: bool,
    via_path_attr: bool,
    decl: &ModDecl,
    files: &BTreeMap<String, FileIndex>,
) -> Option<String> {
    if decl.non_literal_path || decl.inline_steps.iter().any(|s| s.non_literal_path) {
        return None;
    }
    let parent_dir = parent_rel_posix(current_file);
    let is_mod_rs = current_file == "mod.rs" || current_file.ends_with("/mod.rs");
    let base_dir = if is_crate_root || is_mod_rs || via_path_attr {
        parent_dir.to_string()
    } else {
        current_file
            .strip_suffix(".rs")
            .unwrap_or(current_file)
            .to_string()
    };

    // R5: resolve enclosing inline modules including any `#[path = "..."]` on them.
    let mut dir = base_dir.clone();
    for step in &decl.inline_steps {
        if let Some(explicit) = &step.explicit_path {
            dir = join_rel_posix(&dir, explicit)?;
        } else {
            dir = join_rel_posix(&dir, &step.name)?;
        }
    }

    if let Some(explicit) = &decl.explicit_path {
        if let Some(cand) = join_rel_posix(&dir, explicit)
            && files.contains_key(&cand)
        {
            return Some(cand);
        }
        if decl.inline_steps.is_empty()
            && base_dir != parent_dir
            && let Some(cand) = join_rel_posix(parent_dir, explicit)
            && files.contains_key(&cand)
        {
            return Some(cand);
        }
        return None;
    }

    let direct = join_rel_posix(&dir, &format!("{}.rs", decl.name));
    if let Some(cand) = direct
        && files.contains_key(&cand)
    {
        return Some(cand);
    }
    let nested = join_rel_posix(&dir, &format!("{}/mod.rs", decl.name));
    if let Some(cand) = nested
        && files.contains_key(&cand)
    {
        return Some(cand);
    }
    None
}

/// Target ownership reference `(package_name, target_kind, target_name)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct OwnerRef {
    package: String,
    kind: TargetKind,
    name: String,
}

/// Project symbols across packages from the effective workspace payload (R7).
pub fn project_symbols(
    payload: &BaseIndexPayload,
    overlay_replaced: &BTreeSet<String>,
    base_commit: Option<String>,
    query: &SymbolQuery,
) -> SymbolsReport {
    // Map each file -> sorted set of `(package_name, mod_prefix)`.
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

    let query_lower = query.query.as_deref().map(str::to_ascii_lowercase);
    let file_filter = query.file.as_deref().map(|f| {
        let norm = f.replace('\\', "/");
        norm.trim_start_matches("./").to_string()
    });

    let mut matched: BTreeSet<SymbolEntry> = BTreeSet::new();
    for (file_path, file_idx) in &payload.files {
        if file_idx.parse_status != ParseStatus::Ok {
            continue;
        }
        if query.language.is_some_and(|lang| file_idx.language != lang) {
            continue;
        }
        if let Some(ff) = &file_filter
            && file_path != ff
            && !file_path.starts_with(&format!("{ff}/"))
        {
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
                // Unowned file: JS/TS symbols bind to the deepest JS package,
                // otherwise the deepest enclosing Cargo package.
                let pkg_name = match file_idx.language {
                    Language::Python => deepest_py_package(&payload.py_packages, file_path)
                        .map(|pkg| pkg.name.as_str())
                        .unwrap_or(""),
                    Language::Rust => deepest_enclosing_package(&payload.packages, file_path)
                        .map(|pkg| pkg.name.as_str())
                        .unwrap_or(""),
                    Language::Js | Language::Ts => {
                        deepest_js_package(&payload.js_packages, file_path)
                            .map(|pkg| pkg.name.as_str())
                            .unwrap_or("")
                    }
                    Language::Go => deepest_go_package(&payload.go_packages, file_path)
                        .map(|pkg| pkg.name.as_str())
                        .unwrap_or(""),
                };
                vec![(pkg_name, Vec::new())]
            }
        };

        for (pkg_name, mod_prefix) in projections {
            if !query.packages.is_empty() && !query.packages.iter().any(|p| p == pkg_name) {
                continue;
            }
            for sym in &file_idx.symbols {
                if query.public_only && sym.visibility != crate::model::Visibility::Public {
                    continue;
                }
                if !query.kinds.is_empty() && !query.kinds.contains(&sym.kind) {
                    continue;
                }
                let qname = combine_qualified(&mod_prefix, &sym.qualified_name);
                if let Some(needle) = &query_lower {
                    let hit = sym.name.to_ascii_lowercase().contains(needle)
                        || qname.to_ascii_lowercase().contains(needle);
                    if !hit {
                        continue;
                    }
                }
                matched.insert(SymbolEntry {
                    package: pkg_name.to_string(),
                    qualified_name: qname,
                    name: sym.name.clone(),
                    kind: sym.kind,
                    visibility: sym.visibility,
                    file: file_path.clone(),
                    start_line: sym.start_line,
                    end_line: sym.end_line,
                    is_test: sym.is_test,
                    is_test_fn: sym.is_test_fn,
                    source: source.to_string(),
                });
            }
        }
    }

    let total_matched = matched.len();
    let truncated = total_matched > query.limit;
    let symbols: Vec<SymbolEntry> = matched.into_iter().take(query.limit).collect();

    SymbolsReport {
        base_commit,
        overlay_files: overlay_replaced.len(),
        total_matched,
        truncated,
        symbols,
    }
}

/// Count all projected symbols across the workspace (for `xqua intel index`).
pub fn count_projected_symbols(payload: &BaseIndexPayload) -> usize {
    let mut file_pkgs: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for pkg in &payload.packages {
        for target in &pkg.targets {
            for file in &target.owned_files {
                file_pkgs
                    .entry(file.as_str())
                    .or_default()
                    .insert(&pkg.name);
            }
        }
    }
    let mut total = 0usize;
    for (path, file_idx) in &payload.files {
        if file_idx.parse_status != ParseStatus::Ok {
            continue;
        }
        let mult = file_pkgs
            .get(path.as_str())
            .map_or(1, |set| set.len().max(1));
        total += file_idx.symbols.len() * mult;
    }
    total
}

pub(crate) fn combine_qualified(prefix: &[String], local: &str) -> String {
    if prefix.is_empty() {
        local.to_string()
    } else {
        format!("{}::{local}", prefix.join("::"))
    }
}

pub(crate) fn project_doc_candidate(prefix: &[String], raw: &str) -> String {
    if prefix.is_empty() {
        return raw.to_string();
    }
    let Some((file_part, rest)) = raw.split_once(" - ") else {
        return raw.to_string();
    };
    let joined = prefix.join("::");
    if rest.starts_with("(line ") {
        format!("{file_part} - {joined} {rest}")
    } else {
        format!("{file_part} - {joined}::{rest}")
    }
}

/// Reverse-dependency graph covering workspace members AND non-member path deps (R7).
struct RevDepGraph<'a> {
    pkg_by_name: BTreeMap<&'a str, &'a IndexedPackage>,
    member_by_dir: BTreeMap<&'a str, &'a str>,
    /// `target_dir -> set of dependent_dir` along Normal and Build edges.
    rev_normal_build: BTreeMap<&'a str, BTreeSet<&'a str>>,
    /// `target_dir -> set of dependent_dir` along Dev edges (one hop only).
    rev_dev: BTreeMap<&'a str, BTreeSet<&'a str>>,
}

impl<'a> RevDepGraph<'a> {
    fn build(payload: &'a BaseIndexPayload) -> Self {
        let mut pkg_by_name = BTreeMap::new();
        let mut member_by_dir = BTreeMap::new();
        let mut rev_normal_build: BTreeMap<&'a str, BTreeSet<&'a str>> = BTreeMap::new();
        let mut rev_dev: BTreeMap<&'a str, BTreeSet<&'a str>> = BTreeMap::new();

        for pkg in &payload.packages {
            pkg_by_name.insert(pkg.name.as_str(), pkg);
            member_by_dir.insert(pkg.dir.as_str(), pkg.name.as_str());
            for dep in &pkg.normal_dep_dirs {
                rev_normal_build
                    .entry(dep.as_str())
                    .or_default()
                    .insert(pkg.dir.as_str());
            }
            for dep in &pkg.build_dep_dirs {
                rev_normal_build
                    .entry(dep.as_str())
                    .or_default()
                    .insert(pkg.dir.as_str());
            }
            for dep in &pkg.dev_dep_dirs {
                rev_dev
                    .entry(dep.as_str())
                    .or_default()
                    .insert(pkg.dir.as_str());
            }
        }

        // R7: include non-member external path deps as intermediate graph nodes.
        for ext in &payload.external_deps {
            for dep in &ext.normal_dep_dirs {
                rev_normal_build
                    .entry(dep.as_str())
                    .or_default()
                    .insert(ext.dir.as_str());
            }
            for dep in &ext.build_dep_dirs {
                rev_normal_build
                    .entry(dep.as_str())
                    .or_default()
                    .insert(ext.dir.as_str());
            }
            for dep in &ext.dev_dep_dirs {
                rev_dev
                    .entry(dep.as_str())
                    .or_default()
                    .insert(ext.dir.as_str());
            }
        }

        Self {
            pkg_by_name,
            member_by_dir,
            rev_normal_build,
            rev_dev,
        }
    }

    /// Transitive closure along `rev_normal U rev_build` starting at `start_dir`,
    /// plus ONE hop along `rev_dev` (never transitive past a `Dev` edge).
    fn propagate_dir(&self, start_dir: &'a str, out_targets: &mut BTreeSet<AffectedTarget>) {
        let mut trans_dirs: BTreeSet<&'a str> = BTreeSet::new();
        let mut queue: VecDeque<&'a str> = VecDeque::new();
        trans_dirs.insert(start_dir);
        queue.push_back(start_dir);

        while let Some(cur) = queue.pop_front() {
            if let Some(parents) = self.rev_normal_build.get(cur) {
                for &parent in parents {
                    if trans_dirs.insert(parent) {
                        queue.push_back(parent);
                    }
                }
            }
        }

        let mut affected_members: BTreeSet<&'a str> = BTreeSet::new();
        for &dir in &trans_dirs {
            if let Some(&member_name) = self.member_by_dir.get(dir) {
                affected_members.insert(member_name);
            }
            if let Some(dev_parents) = self.rev_dev.get(dir) {
                for &dev_dir in dev_parents {
                    if let Some(&dev_member) = self.member_by_dir.get(dev_dir) {
                        affected_members.insert(dev_member);
                    }
                }
            }
        }

        for member_name in affected_members {
            if let Some(pkg) = self.pkg_by_name.get(member_name) {
                add_all_pkg_test_targets(pkg, out_targets);
            }
        }
    }

    fn propagate_pkg_name(&self, pkg_name: &str, out_targets: &mut BTreeSet<AffectedTarget>) {
        if let Some(pkg) = self.pkg_by_name.get(pkg_name) {
            self.propagate_dir(pkg.dir.as_str(), out_targets);
        }
    }

    fn add_all_workspace_targets(&self, out_targets: &mut BTreeSet<AffectedTarget>) {
        for pkg in self.pkg_by_name.values() {
            add_all_pkg_test_targets(pkg, out_targets);
        }
    }

    /// Transitive closure along `rev_normal U rev_build` starting at `start_dir`
    /// (adding all check targets), plus ONE hop along `rev_dev` (adding only test
    /// check targets for pure `dev`-dependent packages not in `trans_dirs`).
    fn propagate_check_dir(
        &self,
        start_dir: &'a str,
        out_targets: &mut BTreeSet<AffectedCheckTarget>,
    ) {
        let mut trans_dirs: BTreeSet<&'a str> = BTreeSet::new();
        let mut queue: VecDeque<&'a str> = VecDeque::new();
        trans_dirs.insert(start_dir);
        queue.push_back(start_dir);

        while let Some(cur) = queue.pop_front() {
            if let Some(parents) = self.rev_normal_build.get(cur) {
                for &parent in parents {
                    if trans_dirs.insert(parent) {
                        queue.push_back(parent);
                    }
                }
            }
        }

        let mut normal_members: BTreeSet<&'a str> = BTreeSet::new();
        let mut dev_only_members: BTreeSet<&'a str> = BTreeSet::new();
        for &dir in &trans_dirs {
            if let Some(&member_name) = self.member_by_dir.get(dir) {
                normal_members.insert(member_name);
            }
            if let Some(dev_parents) = self.rev_dev.get(dir) {
                for &dev_dir in dev_parents {
                    if !trans_dirs.contains(dev_dir)
                        && let Some(&dev_member) = self.member_by_dir.get(dev_dir)
                    {
                        dev_only_members.insert(dev_member);
                    }
                }
            }
        }

        for member_name in &normal_members {
            if let Some(pkg) = self.pkg_by_name.get(member_name) {
                add_all_pkg_check_targets(pkg, out_targets);
            }
        }
        for member_name in &dev_only_members {
            if !normal_members.contains(member_name)
                && let Some(pkg) = self.pkg_by_name.get(member_name)
            {
                add_pkg_test_check_targets(pkg, out_targets);
            }
        }
    }

    fn propagate_check_pkg_name(
        &self,
        pkg_name: &str,
        out_targets: &mut BTreeSet<AffectedCheckTarget>,
    ) {
        if let Some(pkg) = self.pkg_by_name.get(pkg_name) {
            self.propagate_check_dir(pkg.dir.as_str(), out_targets);
        }
    }

    fn add_all_workspace_check_targets(&self, out_targets: &mut BTreeSet<AffectedCheckTarget>) {
        for pkg in self.pkg_by_name.values() {
            add_all_pkg_check_targets(pkg, out_targets);
        }
    }
}

/// Add every test target of `pkg` (`LibTest`, `Doctest`, `BinTest`, `Test`), also
/// those with `test = false`; [`evaluate_impact`] reports them separately.
pub fn add_all_pkg_test_targets(pkg: &IndexedPackage, out: &mut BTreeSet<AffectedTarget>) {
    for target in &pkg.targets {
        match target.kind {
            TargetKind::Lib => {
                out.insert(AffectedTarget {
                    package: pkg.name.clone(),
                    kind: AffectedTargetKind::Lib,
                    name: target.name.clone(),
                });
                if target.doctest && target.rust_linkable {
                    out.insert(AffectedTarget {
                        package: pkg.name.clone(),
                        kind: AffectedTargetKind::Doctest,
                        name: target.name.clone(),
                    });
                }
            }
            TargetKind::Bin => {
                out.insert(AffectedTarget {
                    package: pkg.name.clone(),
                    kind: AffectedTargetKind::Bin,
                    name: target.name.clone(),
                });
            }
            TargetKind::Test => {
                out.insert(AffectedTarget {
                    package: pkg.name.clone(),
                    kind: AffectedTargetKind::Test,
                    name: target.name.clone(),
                });
            }
            TargetKind::BuildScript => {}
        }
    }
}

fn add_bin_and_integration_tests(
    pkg: &IndexedPackage,
    bin_name: &str,
    out: &mut BTreeSet<AffectedTarget>,
) {
    for target in &pkg.targets {
        match target.kind {
            TargetKind::Bin if target.name == bin_name => {
                out.insert(AffectedTarget {
                    package: pkg.name.clone(),
                    kind: AffectedTargetKind::Bin,
                    name: target.name.clone(),
                });
            }
            TargetKind::Test => {
                out.insert(AffectedTarget {
                    package: pkg.name.clone(),
                    kind: AffectedTargetKind::Test,
                    name: target.name.clone(),
                });
            }
            _ => {}
        }
    }
}

/// Add every Cargo check/clippy target of `pkg` (`Lib`, `LibTest`, `Bin`, `BinTest`, `Test`).
pub fn add_all_pkg_check_targets(pkg: &IndexedPackage, out: &mut BTreeSet<AffectedCheckTarget>) {
    for target in &pkg.targets {
        match target.kind {
            TargetKind::Lib => {
                out.insert(AffectedCheckTarget {
                    package: pkg.name.clone(),
                    kind: CheckTargetKind::Lib,
                    name: target.name.clone(),
                });
                if target.test {
                    out.insert(AffectedCheckTarget {
                        package: pkg.name.clone(),
                        kind: CheckTargetKind::LibTest,
                        name: target.name.clone(),
                    });
                }
            }
            TargetKind::Bin => {
                out.insert(AffectedCheckTarget {
                    package: pkg.name.clone(),
                    kind: CheckTargetKind::Bin,
                    name: target.name.clone(),
                });
                if target.test {
                    out.insert(AffectedCheckTarget {
                        package: pkg.name.clone(),
                        kind: CheckTargetKind::BinTest,
                        name: target.name.clone(),
                    });
                }
            }
            TargetKind::Test => {
                out.insert(AffectedCheckTarget {
                    package: pkg.name.clone(),
                    kind: CheckTargetKind::Test,
                    name: target.name.clone(),
                });
            }
            TargetKind::BuildScript => {}
        }
    }
}

/// Add only test check targets (`LibTest`, `BinTest`, `Test`) for pure 1-hop `dev_deps`.
pub fn add_pkg_test_check_targets(pkg: &IndexedPackage, out: &mut BTreeSet<AffectedCheckTarget>) {
    for target in &pkg.targets {
        match target.kind {
            TargetKind::Lib if target.test => {
                out.insert(AffectedCheckTarget {
                    package: pkg.name.clone(),
                    kind: CheckTargetKind::LibTest,
                    name: target.name.clone(),
                });
            }
            TargetKind::Bin if target.test => {
                out.insert(AffectedCheckTarget {
                    package: pkg.name.clone(),
                    kind: CheckTargetKind::BinTest,
                    name: target.name.clone(),
                });
            }
            TargetKind::Test => {
                out.insert(AffectedCheckTarget {
                    package: pkg.name.clone(),
                    kind: CheckTargetKind::Test,
                    name: target.name.clone(),
                });
            }
            _ => {}
        }
    }
}

fn add_bin_and_integration_check_targets(
    pkg: &IndexedPackage,
    bin_name: &str,
    out: &mut BTreeSet<AffectedCheckTarget>,
) {
    for target in &pkg.targets {
        match target.kind {
            TargetKind::Bin if target.name == bin_name => {
                out.insert(AffectedCheckTarget {
                    package: pkg.name.clone(),
                    kind: CheckTargetKind::Bin,
                    name: target.name.clone(),
                });
                if target.test {
                    out.insert(AffectedCheckTarget {
                        package: pkg.name.clone(),
                        kind: CheckTargetKind::BinTest,
                        name: target.name.clone(),
                    });
                }
            }
            TargetKind::Test => {
                out.insert(AffectedCheckTarget {
                    package: pkg.name.clone(),
                    kind: CheckTargetKind::Test,
                    name: target.name.clone(),
                });
            }
            _ => {}
        }
    }
}

fn add_single_check_target_test(
    pkg: &IndexedPackage,
    kind: TargetKind,
    name: &str,
    out: &mut BTreeSet<AffectedCheckTarget>,
) {
    for target in &pkg.targets {
        if target.kind != kind || target.name != name {
            continue;
        }
        match kind {
            TargetKind::Lib if target.test => {
                out.insert(AffectedCheckTarget {
                    package: pkg.name.clone(),
                    kind: CheckTargetKind::LibTest,
                    name: target.name.clone(),
                });
            }
            TargetKind::Bin if target.test => {
                out.insert(AffectedCheckTarget {
                    package: pkg.name.clone(),
                    kind: CheckTargetKind::BinTest,
                    name: target.name.clone(),
                });
            }
            TargetKind::Test => {
                out.insert(AffectedCheckTarget {
                    package: pkg.name.clone(),
                    kind: CheckTargetKind::Test,
                    name: target.name.clone(),
                });
            }
            _ => {}
        }
    }
}

fn add_single_target_test(
    pkg: &IndexedPackage,
    kind: TargetKind,
    name: &str,
    out: &mut BTreeSet<AffectedTarget>,
) {
    for target in &pkg.targets {
        if target.kind != kind || target.name != name {
            continue;
        }
        match kind {
            TargetKind::Lib => {
                out.insert(AffectedTarget {
                    package: pkg.name.clone(),
                    kind: AffectedTargetKind::Lib,
                    name: target.name.clone(),
                });
            }
            TargetKind::Bin => {
                out.insert(AffectedTarget {
                    package: pkg.name.clone(),
                    kind: AffectedTargetKind::Bin,
                    name: target.name.clone(),
                });
            }
            TargetKind::Test => {
                out.insert(AffectedTarget {
                    package: pkg.name.clone(),
                    kind: AffectedTargetKind::Test,
                    name: target.name.clone(),
                });
            }
            TargetKind::BuildScript => {}
        }
    }
}

/// Whether `affected` is a target with `test = false`.
fn has_disabled_tests(payload: &BaseIndexPayload, affected: &AffectedTarget) -> bool {
    let kind = match affected.kind {
        AffectedTargetKind::Lib => TargetKind::Lib,
        AffectedTargetKind::Bin => TargetKind::Bin,
        AffectedTargetKind::Test => TargetKind::Test,
        AffectedTargetKind::Doctest => return false,
    };
    payload
        .packages
        .iter()
        .filter(|pkg| pkg.name == affected.package)
        .flat_map(|pkg| &pkg.targets)
        .any(|target| target.kind == kind && target.name == affected.name && !target.test)
}

fn build_owner_map(payload: &BaseIndexPayload) -> BTreeMap<String, BTreeSet<OwnerRef>> {
    let mut map: BTreeMap<String, BTreeSet<OwnerRef>> = BTreeMap::new();
    for pkg in &payload.packages {
        for target in &pkg.targets {
            let owner = OwnerRef {
                package: pkg.name.clone(),
                kind: target.kind,
                name: target.name.clone(),
            };
            for file in &target.owned_files {
                map.entry(file.clone()).or_default().insert(owner.clone());
            }
        }
    }
    map
}

fn build_static_include_map(payload: &BaseIndexPayload) -> BTreeMap<String, BTreeSet<OwnerRef>> {
    let mut map: BTreeMap<String, BTreeSet<OwnerRef>> = BTreeMap::new();
    for pkg in &payload.packages {
        for target in &pkg.targets {
            let owner = OwnerRef {
                package: pkg.name.clone(),
                kind: target.kind,
                name: target.name.clone(),
            };
            for file in &target.owned_files {
                if let Some(fidx) = payload.files.get(file) {
                    for inc in &fidx.static_includes {
                        map.entry(inc.clone()).or_default().insert(owner.clone());
                    }
                }
            }
        }
    }
    map
}

pub(crate) fn deepest_js_package<'a>(
    packages: &'a [IndexedJsPackage],
    path: &str,
) -> Option<&'a IndexedJsPackage> {
    packages
        .iter()
        .filter(|pkg| path_inside_dir(path, &pkg.dir))
        .max_by_key(|pkg| pkg.dir.len())
}

pub(crate) fn deepest_enclosing_package<'a>(
    packages: &'a [IndexedPackage],
    rel_path: &str,
) -> Option<&'a IndexedPackage> {
    packages
        .iter()
        .filter(|pkg| path_inside_dir(rel_path, &pkg.dir))
        .max_by_key(|pkg| if pkg.dir == "." { 0 } else { pkg.dir.len() + 1 })
}

fn deepest_enclosing_external<'a>(
    externals: &'a [IndexedExternalDep],
    rel_path: &str,
) -> Option<&'a IndexedExternalDep> {
    externals
        .iter()
        .filter(|ext| path_inside_dir(rel_path, &ext.dir))
        .max_by_key(|ext| ext.dir.len())
}

pub(crate) fn path_inside_dir(path: &str, dir: &str) -> bool {
    if dir == "." || dir.is_empty() {
        return !path.starts_with('/') && !path.starts_with("../");
    }
    path == dir || path.starts_with(&format!("{dir}/"))
}

pub(crate) fn is_workspace_config_file(path: &str) -> bool {
    matches!(
        path,
        "xqua.toml"
            | ".cargo/config"
            | ".cargo/config.toml"
            | "rust-toolchain"
            | "rust-toolchain.toml"
            | "clippy.toml"
            | ".clippy.toml"
    )
}

fn is_workspace_or_ancestor_config_file(path: &str) -> bool {
    let mut trimmed = path;
    while let Some(rest) = trimmed.strip_prefix("../") {
        trimmed = rest;
    }
    is_workspace_config_file(trimmed)
}

/// R6: ONLY `.github/**` is exempt from Row 15 when unreferenced and no target has dynamic includes.
fn is_row15_safe_exempt(path: &str) -> bool {
    path.starts_with(".github/")
}

fn non_test_mod_decls(file: &FileIndex) -> Vec<&ModDecl> {
    file.mod_decls.iter().filter(|d| !d.in_cfg_test).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JsPropagate {
    /// Production edit: reverse packages, tsconfig projects, and task edges.
    Full,
    /// `.test.ts` / `.spec.ts` body edit: owning package only.
    TestLocal,
}

struct JsImpactIndex {
    importers: BTreeMap<String, BTreeSet<String>>,
    unresolved_files: BTreeSet<String>,
}

impl JsImpactIndex {
    fn build(payload: &BaseIndexPayload) -> Self {
        let mut importers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut unresolved_files = BTreeSet::new();
        for (path, file) in &payload.files {
            if file.language == Language::Rust
                || file.language == Language::Python
                || file.language == Language::Go
                || file.parse_status != ParseStatus::Ok
            {
                continue;
            }
            for spec in &file.js_imports {
                match resolve_js_specifier(payload, path, spec) {
                    Some(resolved) => {
                        importers.entry(resolved).or_default().insert(path.clone());
                    }
                    None => {
                        unresolved_files.insert(path.clone());
                    }
                }
            }
        }
        Self {
            importers,
            unresolved_files,
        }
    }
}

/// Resolve one ES/CJS import specifier against workspace files, package names,
/// TypeScript `paths`, and NodeNext extension mapping.
pub fn resolve_js_specifier(
    payload: &BaseIndexPayload,
    from_file: &str,
    spec: &str,
) -> Option<String> {
    let spec = spec.trim();
    if spec.is_empty() || spec == "<dynamic>" {
        return None;
    }
    if spec.starts_with('.') {
        let parent = parent_rel_posix(from_file);
        let joined = join_rel_posix(parent, spec)?;
        return first_existing(payload, &extension_candidates(&joined));
    }
    let mut alias_hits = Vec::new();
    for proj in projects_owning_file(payload, from_file) {
        alias_hits.extend(paths_candidates(proj, spec));
    }
    if let Some(hit) = first_existing(payload, &alias_hits) {
        return Some(hit);
    }
    if let Some((pkg, sub)) = match_workspace_package(&payload.js_packages, spec) {
        let base = if sub.is_empty() {
            if pkg.dir.is_empty() || pkg.dir == "." {
                "index".to_string()
            } else {
                format!("{}/index", pkg.dir)
            }
        } else if pkg.dir.is_empty() || pkg.dir == "." {
            sub.clone()
        } else {
            format!("{}/{}", pkg.dir, sub)
        };
        if let Some(hit) = first_existing(payload, &extension_candidates(&base)) {
            return Some(hit);
        }
        if sub.is_empty() {
            let src_index = if pkg.dir.is_empty() || pkg.dir == "." {
                "src/index".to_string()
            } else {
                format!("{}/src/index", pkg.dir)
            };
            if let Some(hit) = first_existing(payload, &extension_candidates(&src_index)) {
                return Some(hit);
            }
        }
    }
    None
}

fn projects_owning_file<'a>(
    payload: &'a BaseIndexPayload,
    file: &str,
) -> Vec<&'a IndexedTsProject> {
    let mut projects: Vec<&IndexedTsProject> = payload
        .ts_projects
        .iter()
        .filter(|proj| {
            proj.owned_files.iter().any(|owned| owned == file) || path_inside_dir(file, &proj.dir)
        })
        .collect();
    projects.sort_by(|a, b| b.dir.len().cmp(&a.dir.len()).then(a.path.cmp(&b.path)));
    projects
}

fn paths_candidates(proj: &IndexedTsProject, spec: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (alias, targets) in &proj.paths {
        let Some(rest) = alias_capture(alias, spec) else {
            continue;
        };
        for target in targets {
            let replaced = if target.contains('*') {
                target.replace('*', &rest)
            } else if rest.is_empty() {
                target.clone()
            } else {
                continue;
            };
            let base = proj.base_url.as_deref().unwrap_or(".");
            let Some(base_abs) = join_rel_posix(&proj.dir, base) else {
                continue;
            };
            let Some(joined) = join_rel_posix(&base_abs, &replaced) else {
                continue;
            };
            out.extend(extension_candidates(&joined));
        }
    }
    out
}

fn alias_capture(alias: &str, spec: &str) -> Option<String> {
    if let Some((pre, suf)) = alias.split_once('*') {
        if spec.starts_with(pre) && spec.ends_with(suf) && spec.len() >= pre.len() + suf.len() {
            let mid = &spec[pre.len()..spec.len() - suf.len()];
            return Some(mid.to_string());
        }
        return None;
    }
    if alias == spec {
        Some(String::new())
    } else {
        None
    }
}

fn match_workspace_package<'a>(
    packages: &'a [IndexedJsPackage],
    spec: &str,
) -> Option<(&'a IndexedJsPackage, String)> {
    let mut best: Option<(&IndexedJsPackage, String)> = None;
    for pkg in packages {
        if pkg.name.is_empty() {
            continue;
        }
        let sub = if spec == pkg.name {
            String::new()
        } else if let Some(rest) = spec.strip_prefix(&format!("{}/", pkg.name)) {
            rest.to_string()
        } else {
            continue;
        };
        let better = best
            .as_ref()
            .is_none_or(|(cur, _)| pkg.name.len() > cur.name.len());
        if better {
            best = Some((pkg, sub));
        }
    }
    best
}

fn extension_candidates(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(mapped) = nodenext_mapped(raw) {
        out.extend(mapped);
    } else {
        out.push(raw.to_string());
        for ext in [
            ".ts", ".tsx", ".mts", ".cts", ".d.ts", ".js", ".jsx", ".mjs", ".cjs",
        ] {
            out.push(format!("{raw}{ext}"));
        }
        for ext in [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"] {
            out.push(format!("{raw}/index{ext}"));
        }
    }
    let mut seen = BTreeSet::new();
    out.retain(|item| seen.insert(item.clone()));
    out
}

fn nodenext_mapped(raw: &str) -> Option<Vec<String>> {
    const MAPS: &[(&str, &[&str])] = &[
        (".js", &[".ts", ".tsx", ".d.ts"]),
        (".jsx", &[".tsx", ".d.ts"]),
        (".mjs", &[".mts", ".d.mts"]),
        (".cjs", &[".cts", ".d.cts"]),
    ];
    for (from, tos) in MAPS {
        let Some(stem) = raw.strip_suffix(from) else {
            continue;
        };
        if stem.ends_with(".d") {
            return None;
        }
        let mut out = Vec::new();
        for ext in *tos {
            out.push(format!("{stem}{ext}"));
        }
        out.push(raw.to_string());
        return Some(out);
    }
    None
}

fn first_existing(payload: &BaseIndexPayload, candidates: &[String]) -> Option<String> {
    candidates
        .iter()
        .find(|path| payload.files.contains_key(path.as_str()))
        .cloned()
}

fn attach_py_index(fs_host: &Host<'_>, ws_root: &Path, payload: &mut BaseIndexPayload) {
    let py_files: BTreeSet<String> = payload
        .files
        .keys()
        .filter(|path| is_py_path(path))
        .cloned()
        .collect();
    let manifest = ws_root.join("pyproject.toml");
    if fs_host.fs.metadata(&manifest).is_err() && py_files.is_empty() {
        return;
    }
    let packages = match crate::index::discover_py_packages(fs_host, ws_root, &py_files) {
        Ok(packages) => packages,
        Err(err) => {
            payload
                .py_config_errors
                .push(format!("{}: {}", err.code, err.message));
            py_index::infer_py_packages(&py_files)
        }
    };
    payload.py_packages = assign_py_ownership(packages, &py_files);
    payload.py_packages.sort_by(|a, b| {
        a.dir
            .cmp(&b.dir)
            .then(a.name.cmp(&b.name))
            .then(a.import_name.cmp(&b.import_name))
    });
    payload
        .py_packages
        .dedup_by(|a, b| a.dir == b.dir && a.name == b.name);
}

fn assign_py_ownership(
    mut packages: Vec<IndexedPyPackage>,
    py_files: &BTreeSet<String>,
) -> Vec<IndexedPyPackage> {
    let mut owned = vec![BTreeSet::new(); packages.len()];
    for path in py_files {
        let mut hits: Vec<usize> = packages
            .iter()
            .enumerate()
            .filter(|(_, pkg)| py_path_inside(path, &pkg.dir))
            .map(|(idx, _)| idx)
            .collect();
        if hits.is_empty() {
            continue;
        }
        hits.sort_by(|&a, &b| packages[b].dir.len().cmp(&packages[a].dir.len()));
        let deepest = packages[hits[0]].dir.len();
        hits.retain(|&idx| packages[idx].dir.len() == deepest);
        for idx in hits {
            owned[idx].insert(path.clone());
        }
    }
    for (pkg, files) in packages.iter_mut().zip(owned) {
        pkg.owned_files = files.into_iter().collect();
        pkg.test_files = pkg
            .owned_files
            .iter()
            .filter(|path| xqua_eco_python::is_py_test_file(Path::new(path)))
            .cloned()
            .collect();
    }
    packages
}

fn attach_go_index(fs_host: &Host<'_>, ws_root: &Path, payload: &mut BaseIndexPayload) {
    let go_files: BTreeSet<String> = payload
        .files
        .keys()
        .filter(|path| is_go_path(path))
        .cloned()
        .collect();
    let has_mod = fs_host.fs.metadata(&ws_root.join("go.mod")).is_ok();
    let has_work = fs_host.fs.metadata(&ws_root.join("go.work")).is_ok();
    if !has_mod && !has_work && go_files.is_empty() {
        return;
    }
    let layout = crate::index::discover_go_layout(fs_host, ws_root, &go_files);
    payload.go_config_errors.extend(layout.errors);
    payload.go_modules = layout.modules;
    payload.go_work_replaces = layout.work_replaces;
    payload.go_packages = go_index::assign_go_packages(
        &payload.go_modules,
        &payload.go_work_replaces,
        &payload.files,
    );
}

fn py_path_inside(path: &str, dir: &str) -> bool {
    dir.is_empty() || dir == "." || path == dir || path.starts_with(&format!("{dir}/"))
}

fn attach_js_index(fs_host: &Host<'_>, ws_root: &Path, payload: &mut BaseIndexPayload) {
    let pkg_json = ws_root.join("package.json");
    if fs_host.fs.metadata(&pkg_json).is_ok() {
        match JsWorkspace::load(fs_host, ws_root) {
            Ok(js_ws) => {
                for member in js_ws.members.values() {
                    payload.js_packages.push(IndexedJsPackage {
                        name: member.name.clone(),
                        dir: member.dir.clone(),
                        manifest_path: member.manifest_path.clone(),
                        local_deps: member.local_deps.clone(),
                        local_dev_deps: member.local_dev_deps.clone(),
                        tsconfigs: member.tsconfigs.clone(),
                    });
                }
            }
            Err(err) => {
                payload
                    .js_config_errors
                    .push(format!("{}: {}", err.code, err.message));
            }
        }
    }
    payload.js_packages.sort();
    payload.js_packages.dedup();

    let mut ts_paths: BTreeSet<String> = BTreeSet::new();
    for pkg in &payload.js_packages {
        for path in &pkg.tsconfigs {
            ts_paths.insert(path.clone());
        }
    }
    let (tasks, projects) = read_xqua_tasks_and_projects(fs_host, ws_root);
    for project in projects {
        ts_paths.insert(project);
    }
    if ts_paths.is_empty() && fs_host.fs.metadata(&ws_root.join("tsconfig.json")).is_ok() {
        ts_paths.insert("tsconfig.json".to_string());
    }

    for rel in ts_paths {
        payload
            .ts_projects
            .push(load_ts_project(fs_host, ws_root, payload, &rel));
    }
    if payload.js_packages.is_empty() && !payload.ts_projects.is_empty() {
        let mut dirs: BTreeSet<String> = BTreeSet::new();
        for proj in &payload.ts_projects {
            dirs.insert(proj.dir.clone());
        }
        for dir in dirs {
            let name = if dir == "." {
                "js".to_string()
            } else {
                dir.rsplit('/').next().unwrap_or("js").to_string()
            };
            let manifest_path = if dir == "." {
                "package.json".to_string()
            } else {
                format!("{dir}/package.json")
            };
            payload.js_packages.push(IndexedJsPackage {
                name,
                dir,
                manifest_path,
                local_deps: Vec::new(),
                local_dev_deps: Vec::new(),
                tsconfigs: Vec::new(),
            });
        }
        for proj in &mut payload.ts_projects {
            if proj.package.is_empty()
                && let Some(pkg) = deepest_js_package(&payload.js_packages, &proj.path)
            {
                proj.package = pkg.name.clone();
            }
        }
        payload.js_packages.sort();
    }
    for pkg in &mut payload.js_packages {
        if pkg.tsconfigs.is_empty() {
            pkg.tsconfigs = payload
                .ts_projects
                .iter()
                .filter(|proj| proj.package == pkg.name || path_inside_dir(&proj.path, &pkg.dir))
                .map(|proj| proj.path.clone())
                .collect();
        }
    }
    payload.cross_lang_edges = tasks
        .into_iter()
        .map(|task| cross_lang_edge(payload, task))
        .collect();
    payload.cross_lang_edges.sort();
    payload.ts_projects.sort_by(|a, b| a.path.cmp(&b.path));
    refresh_js_project_status(payload);
}

fn load_ts_project(
    fs_host: &Host<'_>,
    ws_root: &Path,
    payload: &BaseIndexPayload,
    rel: &str,
) -> IndexedTsProject {
    let dir = {
        let parent = parent_rel_posix(rel);
        if parent.is_empty() {
            ".".to_string()
        } else {
            parent.to_string()
        }
    };
    let package = deepest_js_package(&payload.js_packages, rel)
        .map(|pkg| pkg.name.clone())
        .unwrap_or_default();
    let abs = {
        let mut path = ws_root.to_path_buf();
        for seg in rel.split('/').filter(|s| !s.is_empty() && *s != ".") {
            path.push(seg);
        }
        path
    };
    let parsed = fs_host
        .fs
        .read(&abs)
        .ok()
        .and_then(|bytes| TsConfig::parse(&bytes, rel).ok());
    let Some(cfg) = parsed else {
        let (owned_files, test_files) = files_under_dir(&payload.files, &dir, &[], &[], &[]);
        return IndexedTsProject {
            path: rel.to_string(),
            dir,
            package,
            extends: Vec::new(),
            references: Vec::new(),
            base_url: None,
            paths: BTreeMap::new(),
            owned_files,
            test_files,
            conservative_wide: true,
            wide_reasons: vec!["tsconfig_invalid".to_string()],
        };
    };
    let references = cfg
        .references
        .iter()
        .filter_map(|raw| resolve_ts_reference(&dir, raw))
        .collect();
    let (owned_files, test_files) =
        files_under_dir(&payload.files, &dir, &cfg.files, &cfg.include, &cfg.exclude);
    IndexedTsProject {
        path: rel.to_string(),
        dir,
        package,
        extends: cfg.extends,
        references,
        base_url: cfg.base_url,
        paths: cfg.paths,
        owned_files,
        test_files,
        conservative_wide: false,
        wide_reasons: Vec::new(),
    }
}

fn resolve_ts_reference(dir: &str, raw: &str) -> Option<String> {
    let joined = join_rel_posix(dir, raw)?;
    if joined.ends_with(".json") {
        Some(joined)
    } else if joined.is_empty() {
        Some("tsconfig.json".to_string())
    } else {
        Some(format!("{joined}/tsconfig.json"))
    }
}

fn files_under_dir(
    files: &BTreeMap<String, FileIndex>,
    dir: &str,
    explicit_files: &[String],
    include: &[String],
    exclude: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut owned = Vec::new();
    for path in files.keys() {
        if !is_js_ts_path(path) || !path_inside_dir(path, dir) {
            continue;
        }
        let rel_to_proj = if dir == "." || dir.is_empty() {
            path.to_string()
        } else {
            path.strip_prefix(&format!("{dir}/"))
                .unwrap_or(path)
                .to_string()
        };
        if exclude.iter().any(|pat| glob_path_match(pat, &rel_to_proj)) {
            continue;
        }
        let included = if !explicit_files.is_empty() {
            explicit_files
                .iter()
                .any(|file| join_rel_posix(dir, file).is_some_and(|joined| joined == *path))
        } else if !include.is_empty() {
            include.iter().any(|pat| glob_path_match(pat, &rel_to_proj))
        } else {
            true
        };
        if included {
            owned.push(path.clone());
        }
    }
    owned.sort();
    let test_files = owned
        .iter()
        .filter(|path| is_js_test_file(path))
        .cloned()
        .collect();
    (owned, test_files)
}

fn glob_path_match(pattern: &str, path: &str) -> bool {
    let pat = pattern.trim().trim_start_matches("./");
    if pat.contains('*') || pat.contains('?') {
        xqua_eco_js::manifest::glob_match(pat, path)
    } else {
        path == pat
    }
}

struct RawTask {
    name: String,
    inputs: Vec<String>,
    outputs: Vec<String>,
}

fn read_xqua_tasks_and_projects(fs_host: &Host<'_>, ws_root: &Path) -> (Vec<RawTask>, Vec<String>) {
    let Ok(bytes) = fs_host.fs.read(&ws_root.join("xqua.toml")) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return (Vec::new(), Vec::new());
    };
    parse_xqua_tasks_and_projects(text)
}

fn parse_xqua_tasks_and_projects(text: &str) -> (Vec<RawTask>, Vec<String>) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Js,
        Task,
    }
    let mut section = Section::None;
    let mut tasks = Vec::new();
    let mut current: Option<RawTask> = None;
    let mut projects = Vec::new();
    let mut pending_key: Option<String> = None;
    let mut pending_buf = String::new();

    let flush_task = |current: &mut Option<RawTask>, tasks: &mut Vec<RawTask>| {
        if let Some(task) = current.take()
            && !task.name.is_empty()
        {
            tasks.push(task);
        }
    };
    let flush_pending = |pending_key: &mut Option<String>,
                         pending_buf: &mut String,
                         section: Section,
                         current: &mut Option<RawTask>,
                         projects: &mut Vec<String>| {
        let Some(key) = pending_key.take() else {
            pending_buf.clear();
            return;
        };
        let values = quoted_strings(pending_buf);
        pending_buf.clear();
        match (section, key.as_str()) {
            (Section::Task, "inputs") => {
                if let Some(task) = current.as_mut() {
                    task.inputs = values;
                }
            }
            (Section::Task, "outputs") => {
                if let Some(task) = current.as_mut() {
                    task.outputs = values;
                }
            }
            (Section::Js, "projects") => {
                projects.extend(values);
            }
            _ => {}
        }
    };

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && pending_key.is_none() {
            flush_task(&mut current, &mut tasks);
            if line == "[[tasks]]" {
                section = Section::Task;
                current = Some(RawTask {
                    name: String::new(),
                    inputs: Vec::new(),
                    outputs: Vec::new(),
                });
            } else if line == "[js]" {
                section = Section::Js;
            } else {
                section = Section::None;
            }
            continue;
        }
        if pending_key.is_some() {
            pending_buf.push('\n');
            pending_buf.push_str(line);
            if line.contains(']') {
                flush_pending(
                    &mut pending_key,
                    &mut pending_buf,
                    section,
                    &mut current,
                    &mut projects,
                );
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if section == Section::Task && key == "name" {
            if let Some(task) = current.as_mut() {
                task.name = value.trim_matches('"').to_string();
            }
            continue;
        }
        if matches!(
            (section, key),
            (Section::Task, "inputs" | "outputs") | (Section::Js, "projects")
        ) {
            if value.contains('[') && !value.contains(']') {
                pending_key = Some(key.to_string());
                pending_buf = value.to_string();
            } else if section == Section::Task && key == "inputs" {
                if let Some(task) = current.as_mut() {
                    task.inputs = quoted_strings(value);
                }
            } else if section == Section::Task && key == "outputs" {
                if let Some(task) = current.as_mut() {
                    task.outputs = quoted_strings(value);
                }
            } else if section == Section::Js && key == "projects" {
                projects.extend(quoted_strings(value));
            }
        }
    }
    flush_pending(
        &mut pending_key,
        &mut pending_buf,
        section,
        &mut current,
        &mut projects,
    );
    flush_task(&mut current, &mut tasks);
    (tasks, projects)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_str = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_str = !in_str;
        } else if bytes[i] == b'#' && !in_str {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn quoted_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        rest = &rest[start + 1..];
        if let Some(end) = rest.find('"') {
            out.push(rest[..end].to_string());
            rest = &rest[end + 1..];
        } else {
            break;
        }
    }
    out
}

fn cross_lang_edge(payload: &BaseIndexPayload, task: RawTask) -> CrossLangEdge {
    let mut targets = BTreeSet::new();
    for output in &task.outputs {
        for pkg in &payload.packages {
            if pattern_hits_package(output, &pkg.dir, &pkg_owned_files(pkg)) {
                targets.insert(pkg.name.clone());
            }
        }
        for pkg in &payload.js_packages {
            let owned = js_pkg_files(payload, pkg);
            if pattern_hits_package(output, &pkg.dir, &owned) {
                targets.insert(pkg.name.clone());
            }
        }
    }
    CrossLangEdge {
        task_name: task.name,
        producer_files: task.inputs,
        consumer_outputs: task.outputs,
        target_packages: targets.into_iter().collect(),
    }
}

fn pkg_owned_files(pkg: &IndexedPackage) -> Vec<String> {
    let mut files = Vec::new();
    for target in &pkg.targets {
        files.extend(target.owned_files.iter().cloned());
    }
    files.sort();
    files.dedup();
    files
}

fn js_pkg_files(payload: &BaseIndexPayload, pkg: &IndexedJsPackage) -> Vec<String> {
    payload
        .files
        .keys()
        .filter(|path| is_js_ts_path(path) && path_inside_dir(path, &pkg.dir))
        .cloned()
        .collect()
}

fn pattern_hits_package(pattern: &str, dir: &str, files: &[String]) -> bool {
    if files.iter().any(|file| path_matches_pattern(pattern, file)) {
        return true;
    }
    let prefix = static_prefix(pattern);
    if prefix.is_empty() {
        return false;
    }
    path_inside_dir(&prefix, dir) || path_inside_dir(dir, &prefix)
}

fn static_prefix(pattern: &str) -> String {
    let mut parts = Vec::new();
    for seg in pattern.trim_start_matches("./").split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg.contains('*') || seg.contains('?') {
            break;
        }
        parts.push(seg);
    }
    parts.join("/")
}

fn path_matches_pattern(pattern: &str, path: &str) -> bool {
    let pat = pattern.trim().trim_start_matches("./");
    if pat.contains('*') || pat.contains('?') {
        xqua_eco_js::manifest::glob_match(pat, path)
    } else {
        path == pat || path.starts_with(&format!("{pat}/")) || pat.starts_with(&format!("{path}/"))
    }
}

/// Recompute TS project conservative flags after an in-memory file overlay.
pub fn refresh_js_project_status(payload: &mut BaseIndexPayload) {
    let index = JsImpactIndex::build(payload);
    for proj in &mut payload.ts_projects {
        let mut reasons = BTreeSet::new();
        for file in &proj.owned_files {
            if let Some(idx) = payload.files.get(file) {
                match idx.parse_status {
                    ParseStatus::Ok => {}
                    ParseStatus::SyntaxError => {
                        reasons.insert("parse_error".to_string());
                    }
                    ParseStatus::NonUtf8 => {
                        reasons.insert("non_utf8".to_string());
                    }
                    ParseStatus::TooLarge => {
                        reasons.insert("file_too_large".to_string());
                    }
                    ParseStatus::Symlink => {
                        reasons.insert("symlink".to_string());
                    }
                }
                if idx.has_dynamic_import {
                    reasons.insert("dynamic_import".to_string());
                }
            }
            if index.unresolved_files.contains(file) {
                reasons.insert("unresolved_import".to_string());
            }
        }
        proj.conservative_wide = !reasons.is_empty();
        proj.wide_reasons = reasons.into_iter().collect();
    }
}

fn bump_widen(
    scope: WideningScope,
    reason: &str,
    widened: &mut WideningScope,
    reasons: &mut BTreeSet<String>,
) {
    if scope > *widened {
        *widened = scope;
    }
    reasons.insert(reason.to_string());
}

struct PyImpactIndex {
    importers: BTreeMap<String, BTreeSet<String>>,
    unresolved_files: BTreeSet<String>,
}

impl PyImpactIndex {
    fn build(payload: &BaseIndexPayload) -> Self {
        let paths: BTreeSet<String> = payload
            .files
            .keys()
            .filter(|path| is_py_path(path))
            .cloned()
            .collect();
        let mut importers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut unresolved_files = BTreeSet::new();
        for (path, file) in &payload.files {
            if file.language != Language::Python || file.parse_status != ParseStatus::Ok {
                continue;
            }
            let mut missed = false;
            for spec in &file.js_imports {
                let hits = resolve_stored_py_import(&payload.py_packages, &paths, path, spec);
                if hits.is_empty() && py_import_is_workspace(&payload.py_packages, spec) {
                    missed = true;
                }
                for hit in hits {
                    if &hit != path {
                        importers.entry(hit).or_default().insert(path.clone());
                    }
                }
            }
            if missed {
                unresolved_files.insert(path.clone());
            }
        }
        Self {
            importers,
            unresolved_files,
        }
    }
}

fn py_import_is_workspace(packages: &[IndexedPyPackage], spec: &str) -> bool {
    let module = if let Some(rest) = spec.strip_prefix("pyname:") {
        rest.split(':').nth(1).unwrap_or("")
    } else if let Some(rest) = spec.strip_prefix("pyrel:") {
        rest.split(':').nth(1).unwrap_or("")
    } else {
        spec
    };
    let top = module.split('.').next().unwrap_or("");
    !top.is_empty()
        && packages.iter().any(|pkg| {
            pkg.import_name == top || pkg.name == top || pkg.name.replace('-', "_") == top
        })
}

fn is_py_config_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    matches!(
        name,
        "pyproject.toml"
            | "uv.lock"
            | "pylock.toml"
            | "setup.cfg"
            | "tox.ini"
            | "pytest.ini"
            | "ruff.toml"
            | ".ruff.toml"
            | "pyrightconfig.json"
            | "mypy.ini"
            | "conftest.py"
    )
}

#[allow(clippy::too_many_arguments)]
fn consider_py_diff(
    current: &BaseIndexPayload,
    diff_base: Option<&BaseIndexPayload>,
    entry: &DiffEntry,
    is_files_mode: bool,
    current_index: &PyImpactIndex,
    base_index: Option<&PyImpactIndex>,
    rev: &RevDepGraph<'_>,
    widened: &mut WideningScope,
    reasons: &mut BTreeSet<String>,
    affected_targets: &mut BTreeSet<AffectedTarget>,
    affected_check_targets: &mut BTreeSet<AffectedCheckTarget>,
    changed_symbols: &mut BTreeSet<ChangedSymbol>,
    py_test_pkgs: &mut BTreeSet<String>,
    py_check_pkgs: &mut BTreeSet<String>,
) -> JsDiffEffect {
    let path = entry.path.as_str();
    let source = is_py_path(path);
    let config = is_py_config_path(path);
    if !source && !config {
        return JsDiffEffect {
            handled: false,
            cfg_test_only: false,
        };
    }
    let has_py = !current.py_packages.is_empty()
        || diff_base.is_some_and(|base| !base.py_packages.is_empty())
        || source
        || config;
    if !has_py {
        return JsDiffEffect {
            handled: false,
            cfg_test_only: false,
        };
    }
    if source && !is_files_mode {
        let cur_f = current.files.get(path);
        let base_f = diff_base.and_then(|base| base.files.get(path));
        let pkg_name = deepest_py_package(&current.py_packages, path)
            .or_else(|| diff_base.and_then(|base| deepest_py_package(&base.py_packages, path)))
            .map(|pkg| pkg.name.as_str())
            .unwrap_or("");
        diff_file_symbols(pkg_name, path, base_f, &[], cur_f, &[], changed_symbols);
    }
    let cur_f = current.files.get(path);
    let base_f = diff_base.and_then(|base| base.files.get(path));
    let comment_only = source
        && !is_files_mode
        && entry.status == DiffStatus::Modified
        && matches!(
            (base_f, cur_f),
            (Some(base), Some(cur))
                if base.parse_status == ParseStatus::Ok
                    && cur.parse_status == ParseStatus::Ok
                    && base.non_test_hash.is_some()
                    && base.non_test_hash == cur.non_test_hash
        );
    if comment_only {
        return JsDiffEffect {
            handled: true,
            cfg_test_only: true,
        };
    }

    let root_config = config && parent_rel_posix(path).is_empty() && !path.ends_with("conftest.py");
    let dynamic = cur_f.is_some_and(|file| file.has_dynamic_import)
        || base_f.is_some_and(|file| file.has_dynamic_import);
    if root_config || dynamic {
        let reason = if dynamic {
            "dynamic_import"
        } else {
            "py_config"
        };
        bump_widen(WideningScope::Workspace, reason, widened, reasons);
        rev.add_all_workspace_targets(affected_targets);
        rev.add_all_workspace_check_targets(affected_check_targets);
        for pkg in &current.py_packages {
            py_test_pkgs.insert(pkg.name.clone());
            py_check_pkgs.insert(pkg.name.clone());
        }
        return JsDiffEffect {
            handled: true,
            cfg_test_only: false,
        };
    }
    if config || current_index.unresolved_files.contains(path) {
        bump_widen(WideningScope::Package, "py_config", widened, reasons);
    }
    let mode = if source && xqua_eco_python::is_py_test_file(Path::new(path)) && !config {
        JsPropagate::TestLocal
    } else {
        JsPropagate::Full
    };
    let mut seeds = Vec::new();
    if let Some(pkg) = deepest_py_package(&current.py_packages, path)
        .or_else(|| diff_base.and_then(|base| deepest_py_package(&base.py_packages, path)))
    {
        seeds.push(IntelGraphNode::PyPkg(pkg.name.clone()));
    }
    if mode == JsPropagate::Full {
        for importer in current_index
            .importers
            .get(path)
            .into_iter()
            .flatten()
            .chain(
                base_index
                    .and_then(|idx| idx.importers.get(path))
                    .into_iter()
                    .flatten(),
            )
        {
            if let Some(pkg) = deepest_py_package(&current.py_packages, importer) {
                seeds.push(IntelGraphNode::PyPkg(pkg.name.clone()));
            }
        }
        for edge in &current.cross_lang_edges {
            if edge
                .producer_files
                .iter()
                .any(|pat| path_matches_pattern(pat, path))
                || edge
                    .consumer_outputs
                    .iter()
                    .any(|pat| path_matches_pattern(pat, path))
            {
                seeds.push(IntelGraphNode::Task(edge.task_name.clone()));
            }
        }
    }
    seeds.sort();
    seeds.dedup();
    propagate_nodes(
        current,
        rev,
        seeds,
        mode,
        affected_targets,
        affected_check_targets,
        py_test_pkgs,
        py_check_pkgs,
    );
    JsDiffEffect {
        handled: true,
        cfg_test_only: mode == JsPropagate::TestLocal,
    }
}

struct GoImpactIndex {
    importers: BTreeMap<String, BTreeSet<String>>,
    unresolved_files: BTreeSet<String>,
}

impl GoImpactIndex {
    fn build(payload: &BaseIndexPayload) -> Self {
        let mut importers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut unresolved_files = BTreeSet::new();
        for (path, file) in &payload.files {
            if file.language != Language::Go || file.parse_status != ParseStatus::Ok {
                continue;
            }
            let own =
                deepest_go_package(&payload.go_packages, path).map(|pkg| pkg.import_path.clone());
            let mut missed = false;
            for spec in &file.js_imports {
                match resolve_stored_go_import(
                    &payload.go_modules,
                    &payload.go_work_replaces,
                    &payload.go_packages,
                    spec,
                ) {
                    GoImportTarget::Resolved(import_path) => {
                        if own.as_deref() != Some(import_path.as_str()) {
                            importers
                                .entry(import_path)
                                .or_default()
                                .insert(path.clone());
                        }
                    }
                    GoImportTarget::Missing => missed = true,
                    GoImportTarget::External => {}
                }
            }
            if missed {
                unresolved_files.insert(path.clone());
            }
        }
        Self {
            importers,
            unresolved_files,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn consider_go_diff(
    current: &BaseIndexPayload,
    diff_base: Option<&BaseIndexPayload>,
    entry: &DiffEntry,
    is_files_mode: bool,
    current_index: &GoImpactIndex,
    base_index: Option<&GoImpactIndex>,
    rev: &RevDepGraph<'_>,
    widened: &mut WideningScope,
    reasons: &mut BTreeSet<String>,
    affected_targets: &mut BTreeSet<AffectedTarget>,
    affected_check_targets: &mut BTreeSet<AffectedCheckTarget>,
    changed_symbols: &mut BTreeSet<ChangedSymbol>,
    go_test_pkgs: &mut BTreeSet<String>,
    go_check_pkgs: &mut BTreeSet<String>,
) -> JsDiffEffect {
    let path = entry.path.as_str();
    if path == "xqua.lock" {
        return JsDiffEffect {
            handled: false,
            cfg_test_only: false,
        };
    }
    let source = is_go_path(path);
    let config = is_go_config_path(path);
    let has_go = !current.go_packages.is_empty()
        || !current.go_modules.is_empty()
        || diff_base
            .is_some_and(|base| !base.go_packages.is_empty() || !base.go_modules.is_empty());
    let native = is_go_native_companion(path) && has_go;
    let testdata = is_testdata_path(path) && has_go;
    let prod_embed = embedding_package_names(&current.go_packages, path);
    let base_embed = diff_base
        .map(|base| embedding_package_names(&base.go_packages, path))
        .unwrap_or_default();
    let test_embed = test_embedding_package_names(&current.go_packages, path);
    let base_test_embed = diff_base
        .map(|base| test_embedding_package_names(&base.go_packages, path))
        .unwrap_or_default();
    if !source
        && !config
        && !native
        && !testdata
        && prod_embed.is_empty()
        && base_embed.is_empty()
        && test_embed.is_empty()
        && base_test_embed.is_empty()
    {
        return JsDiffEffect {
            handled: false,
            cfg_test_only: false,
        };
    }
    if source && !is_files_mode {
        let cur_f = current.files.get(path);
        let base_f = diff_base.and_then(|base| base.files.get(path));
        let pkg_name = deepest_go_package(&current.go_packages, path)
            .or_else(|| diff_base.and_then(|base| deepest_go_package(&base.go_packages, path)))
            .map(|pkg| pkg.name.as_str())
            .unwrap_or("");
        diff_file_symbols(pkg_name, path, base_f, &[], cur_f, &[], changed_symbols);
    }
    let cur_f = current.files.get(path);
    let base_f = diff_base.and_then(|base| base.files.get(path));
    let comment_only = source
        && !is_files_mode
        && entry.status == DiffStatus::Modified
        && matches!(
            (base_f, cur_f),
            (Some(base), Some(cur))
                if base.parse_status == ParseStatus::Ok
                    && cur.parse_status == ParseStatus::Ok
                    && base.non_test_hash.is_some()
                    && base.non_test_hash == cur.non_test_hash
        );
    if comment_only {
        return JsDiffEffect {
            handled: true,
            cfg_test_only: true,
        };
    }
    if config || native {
        bump_widen(WideningScope::Workspace, "go_config", widened, reasons);
        rev.add_all_workspace_targets(affected_targets);
        rev.add_all_workspace_check_targets(affected_check_targets);
        for pkg in &current.go_packages {
            go_test_pkgs.insert(pkg.name.clone());
            go_check_pkgs.insert(pkg.name.clone());
        }
        return JsDiffEffect {
            handled: true,
            cfg_test_only: false,
        };
    }

    let mut seeds = Vec::new();
    let mut mode = JsPropagate::Full;
    if source && xqua_eco_go::is_go_test_file(Path::new(path)) {
        mode = JsPropagate::TestLocal;
    }
    if (testdata || !test_embed.is_empty() || !base_test_embed.is_empty())
        && prod_embed.is_empty()
        && base_embed.is_empty()
        && !source
    {
        bump_widen(WideningScope::Package, "go_testdata", widened, reasons);
        mode = JsPropagate::TestLocal;
    }
    if source
        && (current_index.unresolved_files.contains(path)
            || base_index.is_some_and(|idx| idx.unresolved_files.contains(path)))
    {
        bump_widen(
            WideningScope::Package,
            "unresolved_import",
            widened,
            reasons,
        );
    }
    if let Some(pkg) = deepest_go_package(&current.go_packages, path)
        .or_else(|| diff_base.and_then(|base| deepest_go_package(&base.go_packages, path)))
    {
        seeds.push(IntelGraphNode::GoPkg(pkg.name.clone()));
    }
    for name in test_embed.iter().chain(base_test_embed.iter()) {
        seeds.push(IntelGraphNode::GoPkg(name.clone()));
    }
    let prod_embed_empty = prod_embed.is_empty();
    let base_embed_empty = base_embed.is_empty();
    if mode == JsPropagate::Full {
        let mut embed_names = prod_embed;
        embed_names.extend(base_embed);
        embed_names.sort();
        embed_names.dedup();
        for name in &embed_names {
            seeds.push(IntelGraphNode::GoPkg(name.clone()));
            push_go_importers(current, current_index, base_index, name, &mut seeds);
        }
        if source
            && let Some(pkg) = deepest_go_package(&current.go_packages, path)
                .or_else(|| diff_base.and_then(|base| deepest_go_package(&base.go_packages, path)))
        {
            push_go_importers(current, current_index, base_index, &pkg.name, &mut seeds);
        }
        for edge in &current.cross_lang_edges {
            if edge
                .producer_files
                .iter()
                .any(|pat| path_matches_pattern(pat, path))
                || edge
                    .consumer_outputs
                    .iter()
                    .any(|pat| path_matches_pattern(pat, path))
            {
                seeds.push(IntelGraphNode::Task(edge.task_name.clone()));
            }
        }
    } else if testdata
        && seeds.is_empty()
        && let Some(pkg) = nearest_go_package(&current.go_packages, path)
            .or_else(|| diff_base.and_then(|base| nearest_go_package(&base.go_packages, path)))
    {
        seeds.push(IntelGraphNode::GoPkg(pkg.name.clone()));
    }
    if seeds.is_empty() && !source && prod_embed_empty && base_embed_empty {
        return JsDiffEffect {
            handled: false,
            cfg_test_only: false,
        };
    }
    seeds.sort();
    seeds.dedup();
    propagate_nodes(
        current,
        rev,
        seeds,
        mode,
        affected_targets,
        affected_check_targets,
        go_test_pkgs,
        go_check_pkgs,
    );
    JsDiffEffect {
        handled: true,
        cfg_test_only: mode == JsPropagate::TestLocal,
    }
}

fn push_go_importers(
    current: &BaseIndexPayload,
    current_index: &GoImpactIndex,
    base_index: Option<&GoImpactIndex>,
    import_path: &str,
    seeds: &mut Vec<IntelGraphNode>,
) {
    for importer in current_index
        .importers
        .get(import_path)
        .into_iter()
        .flatten()
        .chain(
            base_index
                .and_then(|idx| idx.importers.get(import_path))
                .into_iter()
                .flatten(),
        )
    {
        if let Some(pkg) = deepest_go_package(&current.go_packages, importer) {
            seeds.push(IntelGraphNode::GoPkg(pkg.name.clone()));
        }
    }
}

fn nearest_go_package<'a>(
    packages: &'a [crate::model::IndexedGoPackage],
    path: &str,
) -> Option<&'a crate::model::IndexedGoPackage> {
    let mut dir = crate::go_index::package_dir(path);
    loop {
        if let Some(pkg) = packages.iter().find(|pkg| pkg.dir == dir) {
            return Some(pkg);
        }
        if dir == "." {
            return None;
        }
        let parent = parent_rel_posix(&dir);
        dir = if parent.is_empty() {
            ".".to_string()
        } else {
            parent.to_string()
        };
    }
}

struct JsDiffEffect {
    handled: bool,
    cfg_test_only: bool,
}

#[allow(clippy::too_many_arguments)]
fn consider_js_diff(
    current: &BaseIndexPayload,
    diff_base: Option<&BaseIndexPayload>,
    entry: &DiffEntry,
    is_files_mode: bool,
    current_index: &JsImpactIndex,
    base_index: Option<&JsImpactIndex>,
    rev: &RevDepGraph<'_>,
    widened: &mut WideningScope,
    reasons: &mut BTreeSet<String>,
    affected_targets: &mut BTreeSet<AffectedTarget>,
    affected_check_targets: &mut BTreeSet<AffectedCheckTarget>,
    changed_symbols: &mut BTreeSet<ChangedSymbol>,
    js_test_pkgs: &mut BTreeSet<String>,
    js_check_pkgs: &mut BTreeSet<String>,
) -> JsDiffEffect {
    let path = entry.path.as_str();
    let manifest = is_js_manifest_path(path);
    let source = is_js_ts_path(path);
    if !manifest && !source {
        return JsDiffEffect {
            handled: false,
            cfg_test_only: false,
        };
    }
    let has_js = !current.js_packages.is_empty()
        || !current.ts_projects.is_empty()
        || !current.cross_lang_edges.is_empty()
        || diff_base.is_some_and(|base| {
            !base.js_packages.is_empty()
                || !base.ts_projects.is_empty()
                || !base.cross_lang_edges.is_empty()
        });
    if !has_js {
        return JsDiffEffect {
            handled: false,
            cfg_test_only: false,
        };
    }

    if source && !is_files_mode {
        let cur_f = current.files.get(path);
        let base_f = diff_base.and_then(|base| base.files.get(path));
        let pkg_name = deepest_js_package(&current.js_packages, path)
            .or_else(|| diff_base.and_then(|base| deepest_js_package(&base.js_packages, path)))
            .map(|pkg| pkg.name.as_str())
            .unwrap_or("");
        diff_file_symbols(pkg_name, path, base_f, &[], cur_f, &[], changed_symbols);
    }

    let cur_f = current.files.get(path);
    let base_f = diff_base.and_then(|base| base.files.get(path));

    let comment_or_test_only = source
        && !is_files_mode
        && entry.status == DiffStatus::Modified
        && matches!(
            (base_f, cur_f),
            (Some(base), Some(cur))
                if base.parse_status == ParseStatus::Ok
                    && cur.parse_status == ParseStatus::Ok
                    && base.non_test_hash.is_some()
                    && base.non_test_hash == cur.non_test_hash
        );
    if comment_or_test_only {
        return JsDiffEffect {
            handled: true,
            cfg_test_only: true,
        };
    }

    if manifest {
        let reason = if path.ends_with("package-lock.json") {
            "lockfile_changed"
        } else if path.ends_with("tsconfig.json") || is_tsconfig_name(path) {
            "tsconfig_changed"
        } else {
            "js_manifest"
        };
        bump_widen(WideningScope::Package, reason, widened, reasons);
        propagate_from_path(
            current,
            diff_base,
            current_index,
            base_index,
            rev,
            path,
            JsPropagate::Full,
            affected_targets,
            affected_check_targets,
            js_test_pkgs,
            js_check_pkgs,
        );
        return JsDiffEffect {
            handled: true,
            cfg_test_only: false,
        };
    }

    let bad_reason = js_bad_status_reason(cur_f, base_f)
        .or_else(|| {
            if cur_f.is_some_and(|f| f.has_dynamic_import)
                || base_f.is_some_and(|f| f.has_dynamic_import)
            {
                Some("dynamic_import")
            } else {
                None
            }
        })
        .or_else(|| {
            if current_index.unresolved_files.contains(path)
                || base_index.is_some_and(|idx| idx.unresolved_files.contains(path))
            {
                Some("unresolved_import")
            } else {
                None
            }
        });
    if let Some(reason) = bad_reason {
        bump_widen(WideningScope::Package, reason, widened, reasons);
        propagate_from_path(
            current,
            diff_base,
            current_index,
            base_index,
            rev,
            path,
            JsPropagate::Full,
            affected_targets,
            affected_check_targets,
            js_test_pkgs,
            js_check_pkgs,
        );
        return JsDiffEffect {
            handled: true,
            cfg_test_only: false,
        };
    }

    if is_js_test_file(path) {
        propagate_from_path(
            current,
            diff_base,
            current_index,
            base_index,
            rev,
            path,
            JsPropagate::TestLocal,
            affected_targets,
            affected_check_targets,
            js_test_pkgs,
            js_check_pkgs,
        );
        return JsDiffEffect {
            handled: true,
            cfg_test_only: true,
        };
    }

    let project_wide = projects_owning_file(current, path)
        .into_iter()
        .any(|proj| proj.conservative_wide)
        || diff_base.is_some_and(|base| {
            projects_owning_file(base, path)
                .into_iter()
                .any(|proj| proj.conservative_wide)
        });
    if project_wide {
        bump_widen(
            WideningScope::Package,
            "unresolved_import",
            widened,
            reasons,
        );
    }
    propagate_from_path(
        current,
        diff_base,
        current_index,
        base_index,
        rev,
        path,
        JsPropagate::Full,
        affected_targets,
        affected_check_targets,
        js_test_pkgs,
        js_check_pkgs,
    );
    JsDiffEffect {
        handled: true,
        cfg_test_only: false,
    }
}

fn js_bad_status_reason(cur: Option<&FileIndex>, base: Option<&FileIndex>) -> Option<&'static str> {
    let status = cur
        .map(|f| f.parse_status)
        .filter(|st| *st != ParseStatus::Ok)
        .or_else(|| {
            base.map(|f| f.parse_status)
                .filter(|st| *st != ParseStatus::Ok)
        });
    match status {
        Some(ParseStatus::SyntaxError) => Some("parse_error"),
        Some(ParseStatus::NonUtf8) => Some("non_utf8"),
        Some(ParseStatus::TooLarge) => Some("file_too_large"),
        Some(ParseStatus::Symlink) => Some("symlink"),
        _ => None,
    }
}

fn is_js_manifest_path(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    base == "package.json" || base == "package-lock.json" || is_tsconfig_name(path)
}

fn is_tsconfig_name(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    base == "tsconfig.json" || (base.starts_with("tsconfig.") && base.ends_with(".json"))
}

#[allow(clippy::too_many_arguments)]
fn propagate_from_path(
    current: &BaseIndexPayload,
    diff_base: Option<&BaseIndexPayload>,
    current_index: &JsImpactIndex,
    base_index: Option<&JsImpactIndex>,
    rev: &RevDepGraph<'_>,
    path: &str,
    mode: JsPropagate,
    affected_targets: &mut BTreeSet<AffectedTarget>,
    affected_check_targets: &mut BTreeSet<AffectedCheckTarget>,
    js_test_pkgs: &mut BTreeSet<String>,
    js_check_pkgs: &mut BTreeSet<String>,
) {
    let seeds = seeds_for_path(current, diff_base, current_index, base_index, path, mode);
    propagate_nodes(
        current,
        rev,
        seeds,
        mode,
        affected_targets,
        affected_check_targets,
        js_test_pkgs,
        js_check_pkgs,
    );
}

fn seeds_for_path(
    current: &BaseIndexPayload,
    diff_base: Option<&BaseIndexPayload>,
    current_index: &JsImpactIndex,
    base_index: Option<&JsImpactIndex>,
    path: &str,
    mode: JsPropagate,
) -> Vec<IntelGraphNode> {
    let mut seeds = Vec::new();
    if is_js_ts_path(path) || is_js_manifest_path(path) {
        if let Some(pkg) = deepest_js_package(&current.js_packages, path) {
            seeds.push(IntelGraphNode::JsPkg(pkg.name.clone()));
        } else if let Some(base) = diff_base
            && let Some(pkg) = deepest_js_package(&base.js_packages, path)
        {
            seeds.push(IntelGraphNode::JsPkg(pkg.name.clone()));
        }
        // G2: the root member `"."` always wins `deepest_js_package`, so a
        // lockfile also seeds every member whose directory lies under it.
        if path.rsplit('/').next() == Some("package-lock.json") {
            let lock_dir = parent_rel_posix(path);
            for pkg in current
                .js_packages
                .iter()
                .chain(diff_base.iter().flat_map(|base| base.js_packages.iter()))
            {
                if path_inside_dir(&pkg.dir, lock_dir) {
                    seeds.push(IntelGraphNode::JsPkg(pkg.name.clone()));
                }
            }
        }
        for proj in current
            .ts_projects
            .iter()
            .chain(diff_base.iter().flat_map(|base| base.ts_projects.iter()))
        {
            if proj.owned_files.iter().any(|owned| owned == path) || proj.path == path {
                seeds.push(IntelGraphNode::TsProject(proj.path.clone()));
            }
        }
    }
    if mode == JsPropagate::Full {
        for edge in current.cross_lang_edges.iter().chain(
            diff_base
                .iter()
                .flat_map(|base| base.cross_lang_edges.iter()),
        ) {
            if edge
                .producer_files
                .iter()
                .any(|pat| path_matches_pattern(pat, path))
                || edge
                    .consumer_outputs
                    .iter()
                    .any(|pat| path_matches_pattern(pat, path))
            {
                seeds.push(IntelGraphNode::Task(edge.task_name.clone()));
            }
        }
        for importer in current_index
            .importers
            .get(path)
            .into_iter()
            .flatten()
            .chain(
                base_index
                    .and_then(|idx| idx.importers.get(path))
                    .into_iter()
                    .flatten(),
            )
        {
            if let Some(pkg) = deepest_js_package(&current.js_packages, importer) {
                seeds.push(IntelGraphNode::JsPkg(pkg.name.clone()));
            }
            for proj in &current.ts_projects {
                if proj.owned_files.iter().any(|owned| owned == importer) {
                    seeds.push(IntelGraphNode::TsProject(proj.path.clone()));
                }
            }
            for edge in &current.cross_lang_edges {
                if edge
                    .producer_files
                    .iter()
                    .any(|pat| path_matches_pattern(pat, importer))
                {
                    seeds.push(IntelGraphNode::Task(edge.task_name.clone()));
                }
            }
        }
    }
    seeds.sort();
    seeds.dedup();
    seeds
}

#[allow(clippy::too_many_arguments)]
fn propagate_nodes(
    current: &BaseIndexPayload,
    rev: &RevDepGraph<'_>,
    seeds: Vec<IntelGraphNode>,
    mode: JsPropagate,
    affected_targets: &mut BTreeSet<AffectedTarget>,
    affected_check_targets: &mut BTreeSet<AffectedCheckTarget>,
    js_test_pkgs: &mut BTreeSet<String>,
    js_check_pkgs: &mut BTreeSet<String>,
) {
    let mut visited: BTreeSet<IntelGraphNode> = BTreeSet::new();
    let mut queue = VecDeque::new();
    for seed in seeds {
        if visited.insert(seed.clone()) {
            queue.push_back(seed);
        }
    }
    while let Some(node) = queue.pop_front() {
        record_node(
            current,
            rev,
            &node,
            mode,
            affected_targets,
            affected_check_targets,
            js_test_pkgs,
            js_check_pkgs,
        );
        if mode != JsPropagate::Full {
            continue;
        }
        for next in expand_node(current, &node) {
            if visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_node(
    current: &BaseIndexPayload,
    rev: &RevDepGraph<'_>,
    node: &IntelGraphNode,
    mode: JsPropagate,
    affected_targets: &mut BTreeSet<AffectedTarget>,
    affected_check_targets: &mut BTreeSet<AffectedCheckTarget>,
    js_test_pkgs: &mut BTreeSet<String>,
    js_check_pkgs: &mut BTreeSet<String>,
) {
    match node {
        IntelGraphNode::JsPkg(name) => {
            js_test_pkgs.insert(name.clone());
            js_check_pkgs.insert(name.clone());
        }
        IntelGraphNode::TsProject(path) => {
            if let Some(proj) = current.ts_projects.iter().find(|proj| proj.path == *path)
                && !proj.package.is_empty()
            {
                js_check_pkgs.insert(proj.package.clone());
                if mode == JsPropagate::Full {
                    js_test_pkgs.insert(proj.package.clone());
                }
            }
        }
        IntelGraphNode::RustPkg(name) => {
            rev.propagate_pkg_name(name, affected_targets);
            rev.propagate_check_pkg_name(name, affected_check_targets);
        }
        IntelGraphNode::PyPkg(name) => {
            js_test_pkgs.insert(name.clone());
            js_check_pkgs.insert(name.clone());
        }
        IntelGraphNode::GoPkg(name) => {
            js_test_pkgs.insert(name.clone());
            js_check_pkgs.insert(name.clone());
        }
        IntelGraphNode::Task(_) => {}
    }
}

fn expand_node(current: &BaseIndexPayload, node: &IntelGraphNode) -> Vec<IntelGraphNode> {
    let mut out = Vec::new();
    match node {
        IntelGraphNode::JsPkg(name) => {
            for pkg in &current.js_packages {
                if pkg.local_deps.iter().any(|dep| dep == name)
                    || pkg.local_dev_deps.iter().any(|dep| dep == name)
                {
                    out.push(IntelGraphNode::JsPkg(pkg.name.clone()));
                }
            }
            for proj in &current.ts_projects {
                if proj.package == *name {
                    out.push(IntelGraphNode::TsProject(proj.path.clone()));
                }
            }
        }
        IntelGraphNode::TsProject(path) => {
            for proj in &current.ts_projects {
                if proj.references.iter().any(|refer| refer == path) {
                    out.push(IntelGraphNode::TsProject(proj.path.clone()));
                }
            }
            if let Some(proj) = current.ts_projects.iter().find(|proj| proj.path == *path)
                && !proj.package.is_empty()
            {
                out.push(IntelGraphNode::JsPkg(proj.package.clone()));
            }
        }
        IntelGraphNode::RustPkg(_) => {}
        IntelGraphNode::PyPkg(name) => {
            for pkg in &current.py_packages {
                if pkg.local_deps.contains(name) {
                    out.push(IntelGraphNode::PyPkg(pkg.name.clone()));
                }
            }
            for pkg in &current.js_packages {
                if pkg.local_deps.contains(name) || pkg.local_dev_deps.contains(name) {
                    out.push(IntelGraphNode::JsPkg(pkg.name.clone()));
                }
            }
        }
        IntelGraphNode::GoPkg(name) => {
            for pkg in &current.go_packages {
                if pkg.local_deps.contains(name) {
                    out.push(IntelGraphNode::GoPkg(pkg.name.clone()));
                }
            }
            for pkg in &current.js_packages {
                if pkg.local_deps.contains(name) || pkg.local_dev_deps.contains(name) {
                    out.push(IntelGraphNode::JsPkg(pkg.name.clone()));
                }
            }
            for pkg in &current.py_packages {
                if pkg.local_deps.contains(name) {
                    out.push(IntelGraphNode::PyPkg(pkg.name.clone()));
                }
            }
        }
        IntelGraphNode::Task(name) => {
            if let Some(edge) = current
                .cross_lang_edges
                .iter()
                .find(|edge| edge.task_name == *name)
            {
                for target in &edge.target_packages {
                    if current.packages.iter().any(|pkg| pkg.name == *target) {
                        out.push(IntelGraphNode::RustPkg(target.clone()));
                    }
                    if current.js_packages.iter().any(|pkg| pkg.name == *target) {
                        out.push(IntelGraphNode::JsPkg(target.clone()));
                    }
                    if current.py_packages.iter().any(|pkg| pkg.name == *target) {
                        out.push(IntelGraphNode::PyPkg(target.clone()));
                    }
                    for pkg in &current.go_packages {
                        if pkg.name == *target
                            || pkg.import_path == *target
                            || pkg.module_path == *target
                        {
                            out.push(IntelGraphNode::GoPkg(pkg.name.clone()));
                        }
                    }
                }
                for other in &current.cross_lang_edges {
                    if other.task_name != edge.task_name && outputs_feed_task(edge, other) {
                        out.push(IntelGraphNode::Task(other.task_name.clone()));
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn outputs_feed_task(edge: &CrossLangEdge, other: &CrossLangEdge) -> bool {
    edge.consumer_outputs.iter().any(|output| {
        other.producer_files.iter().any(|input| {
            path_matches_pattern(input, output)
                || path_matches_pattern(output, input)
                || prefixes_overlap(output, input)
        })
    })
}

fn prefixes_overlap(a: &str, b: &str) -> bool {
    let pa = static_prefix(a);
    let pb = static_prefix(b);
    if pa.is_empty() || pb.is_empty() {
        return false;
    }
    pa == pb || path_inside_dir(&pa, &pb) || path_inside_dir(&pb, &pa)
}

/// Evaluate exact impact and conservative widening over `diff_entries`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_impact(
    workspace_root: String,
    base_commit: Option<String>,
    base_source: BaseSource,
    current: &BaseIndexPayload,
    diff_base: Option<&BaseIndexPayload>,
    diff_entries: &[DiffEntry],
    worktree_symlinks: &BTreeSet<String>,
    is_files_mode: bool,
    initial_widening: Option<(WideningScope, &'static str)>,
    cargo_lock: Option<&crate::lock_delta::CargoLockDelta>,
) -> ImpactReport {
    let rev_cur = RevDepGraph::build(current);
    let current_js = JsImpactIndex::build(current);
    let base_js = diff_base.map(JsImpactIndex::build);
    let current_py = PyImpactIndex::build(current);
    let base_py = diff_base.map(PyImpactIndex::build);
    let current_go = GoImpactIndex::build(current);
    let base_go = diff_base.map(GoImpactIndex::build);
    let mut widened = WideningScope::None;
    let mut fallback_reasons: BTreeSet<String> = BTreeSet::new();
    let mut affected_targets: BTreeSet<AffectedTarget> = BTreeSet::new();
    let mut affected_check_targets: BTreeSet<AffectedCheckTarget> = BTreeSet::new();
    let mut js_test_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut js_check_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut changed_files: Vec<ChangedFile> = Vec::new();
    let mut changed_symbols: BTreeSet<ChangedSymbol> = BTreeSet::new();

    let widen = |scope: WideningScope,
                 reason: &str,
                 widened: &mut WideningScope,
                 reasons: &mut BTreeSet<String>| {
        if scope > *widened {
            *widened = scope;
        }
        reasons.insert(reason.to_string());
    };

    if let Some((scope, reason)) = initial_widening {
        widen(scope, reason, &mut widened, &mut fallback_reasons);
        if scope == WideningScope::Workspace {
            rev_cur.add_all_workspace_targets(&mut affected_targets);
            rev_cur.add_all_workspace_check_targets(&mut affected_check_targets);
        }
    }

    let owners_cur = build_owner_map(current);
    let owners_base = diff_base.map(build_owner_map).unwrap_or_default();
    let static_inc_cur = build_static_include_map(current);
    let static_inc_base = diff_base.map(build_static_include_map).unwrap_or_default();

    // Precompute file -> (package, mod_prefix) for symbol diffing.
    let mut mod_prefix_cur: BTreeMap<(&str, &str), Vec<String>> = BTreeMap::new();
    for pkg in &current.packages {
        for target in &pkg.targets {
            for (file, prefix) in &target.file_mod_paths {
                mod_prefix_cur
                    .entry((file.as_str(), pkg.name.as_str()))
                    .or_insert_with(|| prefix.clone());
            }
        }
    }
    let mut mod_prefix_base: BTreeMap<(&str, &str), Vec<String>> = BTreeMap::new();
    if let Some(base) = diff_base {
        for pkg in &base.packages {
            for target in &pkg.targets {
                for (file, prefix) in &target.file_mod_paths {
                    mod_prefix_base
                        .entry((file.as_str(), pkg.name.as_str()))
                        .or_insert_with(|| prefix.clone());
                }
            }
        }
    }

    // R6: Row 9 fires on ANY changed file whenever a target has dynamic_include_or_path_attr.
    if !diff_entries.is_empty() {
        let fire_row9 =
            |payload: &BaseIndexPayload,
             widened: &mut WideningScope,
             reasons: &mut BTreeSet<String>,
             affected: &mut BTreeSet<AffectedTarget>,
             affected_check: &mut BTreeSet<AffectedCheckTarget>| {
                for pkg in &payload.packages {
                    for target in &pkg.targets {
                        if target.conservative_wide {
                            widen(
                                WideningScope::Package,
                                "dynamic_include_or_path_attr",
                                widened,
                                reasons,
                            );
                            if matches!(target.kind, TargetKind::Lib | TargetKind::BuildScript)
                                || pkg.proc_macro
                            {
                                rev_cur.propagate_pkg_name(&pkg.name, affected);
                                rev_cur.propagate_check_pkg_name(&pkg.name, affected_check);
                            } else if let Some(cur_pkg) = rev_cur.pkg_by_name.get(pkg.name.as_str())
                            {
                                match target.kind {
                                    TargetKind::Bin => {
                                        add_bin_and_integration_tests(
                                            cur_pkg,
                                            &target.name,
                                            affected,
                                        );
                                        add_bin_and_integration_check_targets(
                                            cur_pkg,
                                            &target.name,
                                            affected_check,
                                        );
                                    }
                                    TargetKind::Test => {
                                        add_single_target_test(
                                            cur_pkg,
                                            TargetKind::Test,
                                            &target.name,
                                            affected,
                                        );
                                        add_single_check_target_test(
                                            cur_pkg,
                                            TargetKind::Test,
                                            &target.name,
                                            affected_check,
                                        );
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            };
        fire_row9(
            current,
            &mut widened,
            &mut fallback_reasons,
            &mut affected_targets,
            &mut affected_check_targets,
        );
        if let Some(base) = diff_base {
            fire_row9(
                base,
                &mut widened,
                &mut fallback_reasons,
                &mut affected_targets,
                &mut affected_check_targets,
            );
        }
    }

    for entry in diff_entries {
        let p = entry.path.as_str();
        let st = entry.status;
        let mut cfg_test_only = false;

        let js_effect = consider_js_diff(
            current,
            diff_base,
            entry,
            is_files_mode,
            &current_js,
            base_js.as_ref(),
            &rev_cur,
            &mut widened,
            &mut fallback_reasons,
            &mut affected_targets,
            &mut affected_check_targets,
            &mut changed_symbols,
            &mut js_test_pkgs,
            &mut js_check_pkgs,
        );
        if js_effect.handled {
            changed_files.push(ChangedFile {
                path: p.to_string(),
                status: diff_status_str(st).to_string(),
                cfg_test_only: js_effect.cfg_test_only,
            });
            continue;
        }

        let py_effect = consider_py_diff(
            current,
            diff_base,
            entry,
            is_files_mode,
            &current_py,
            base_py.as_ref(),
            &rev_cur,
            &mut widened,
            &mut fallback_reasons,
            &mut affected_targets,
            &mut affected_check_targets,
            &mut changed_symbols,
            &mut js_test_pkgs,
            &mut js_check_pkgs,
        );
        if py_effect.handled {
            changed_files.push(ChangedFile {
                path: p.to_string(),
                status: diff_status_str(st).to_string(),
                cfg_test_only: py_effect.cfg_test_only,
            });
            continue;
        }

        let go_effect = consider_go_diff(
            current,
            diff_base,
            entry,
            is_files_mode,
            &current_go,
            base_go.as_ref(),
            &rev_cur,
            &mut widened,
            &mut fallback_reasons,
            &mut affected_targets,
            &mut affected_check_targets,
            &mut changed_symbols,
            &mut js_test_pkgs,
            &mut js_check_pkgs,
        );
        if go_effect.handled {
            changed_files.push(ChangedFile {
                path: p.to_string(),
                status: diff_status_str(st).to_string(),
                cfg_test_only: go_effect.cfg_test_only,
            });
            continue;
        }

        // Symbol diff for .rs files (skipped in --files mode per R13).
        if !is_files_mode && p.ends_with(".rs") {
            let cur_f = current.files.get(p);
            let base_f = diff_base.and_then(|b| b.files.get(p));
            let mut sym_pkgs: BTreeSet<&str> = BTreeSet::new();
            if let Some(o) = owners_cur.get(p) {
                for owner in o {
                    sym_pkgs.insert(owner.package.as_str());
                }
            }
            if let Some(o) = owners_base.get(p) {
                for owner in o {
                    sym_pkgs.insert(owner.package.as_str());
                }
            }
            if sym_pkgs.is_empty()
                && let Some(pkg) = deepest_enclosing_package(&current.packages, p)
                    .or_else(|| diff_base.and_then(|b| deepest_enclosing_package(&b.packages, p)))
            {
                sym_pkgs.insert(pkg.name.as_str());
            }
            if sym_pkgs.is_empty() {
                sym_pkgs.insert("");
            }
            for pkg_name in sym_pkgs {
                let prefix_c = mod_prefix_cur
                    .get(&(p, pkg_name))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let prefix_b = mod_prefix_base
                    .get(&(p, pkg_name))
                    .map(Vec::as_slice)
                    .unwrap_or(prefix_c);
                diff_file_symbols(
                    pkg_name,
                    p,
                    base_f,
                    prefix_b,
                    cur_f,
                    prefix_c,
                    &mut changed_symbols,
                );
            }
        }

        // Row 1: Root Cargo.toml.
        if p == "Cargo.toml" {
            widen(
                WideningScope::Workspace,
                "workspace_manifest",
                &mut widened,
                &mut fallback_reasons,
            );
            rev_cur.add_all_workspace_targets(&mut affected_targets);
            rev_cur.add_all_workspace_check_targets(&mut affected_check_targets);
            changed_files.push(ChangedFile {
                path: p.to_string(),
                status: diff_status_str(st).to_string(),
                cfg_test_only: false,
            });
            continue;
        }

        // Row 2: Lockfiles. Root Cargo.lock narrows check targets on a parsed delta.
        if p == "Cargo.lock" || p == "xqua.lock" {
            widen(
                WideningScope::Workspace,
                "lockfile_changed",
                &mut widened,
                &mut fallback_reasons,
            );
            rev_cur.add_all_workspace_targets(&mut affected_targets);
            if p == "Cargo.lock" {
                match cargo_lock {
                    Some(crate::lock_delta::CargoLockDelta::Narrow { seeds }) => {
                        for name in seeds {
                            rev_cur.propagate_check_pkg_name(name, &mut affected_check_targets);
                        }
                        let mut include_owners: BTreeSet<&str> = BTreeSet::new();
                        for map in [&static_inc_cur, &static_inc_base] {
                            if let Some(owners) = map.get("Cargo.lock") {
                                for owner in owners {
                                    include_owners.insert(owner.package.as_str());
                                }
                            }
                        }
                        for name in include_owners {
                            rev_cur.propagate_check_pkg_name(name, &mut affected_check_targets);
                        }
                        fallback_reasons.insert("lockfile_delta_check".to_string());
                    }
                    Some(crate::lock_delta::CargoLockDelta::Unknown(why)) => {
                        rev_cur.add_all_workspace_check_targets(&mut affected_check_targets);
                        fallback_reasons.insert((*why).to_string());
                    }
                    None => {
                        rev_cur.add_all_workspace_check_targets(&mut affected_check_targets);
                    }
                }
            } else {
                rev_cur.add_all_workspace_check_targets(&mut affected_check_targets);
            }
            changed_files.push(ChangedFile {
                path: p.to_string(),
                status: diff_status_str(st).to_string(),
                cfg_test_only: false,
            });
            continue;
        }

        // Row 3: Workspace and ancestor config files.
        if is_workspace_or_ancestor_config_file(p) {
            widen(
                WideningScope::Workspace,
                "workspace_config",
                &mut widened,
                &mut fallback_reasons,
            );
            rev_cur.add_all_workspace_targets(&mut affected_targets);
            rev_cur.add_all_workspace_check_targets(&mut affected_check_targets);
            if p == "xqua.toml" || p.ends_with("/xqua.toml") {
                for pkg in &current.js_packages {
                    js_test_pkgs.insert(pkg.name.clone());
                    js_check_pkgs.insert(pkg.name.clone());
                }
                for pkg in &current.py_packages {
                    js_test_pkgs.insert(pkg.name.clone());
                    js_check_pkgs.insert(pkg.name.clone());
                }
                for pkg in &current.go_packages {
                    js_test_pkgs.insert(pkg.name.clone());
                    js_check_pkgs.insert(pkg.name.clone());
                }
                let task_seeds: Vec<IntelGraphNode> = current
                    .cross_lang_edges
                    .iter()
                    .map(|edge| IntelGraphNode::Task(edge.task_name.clone()))
                    .collect();
                propagate_nodes(
                    current,
                    &rev_cur,
                    task_seeds,
                    JsPropagate::Full,
                    &mut affected_targets,
                    &mut affected_check_targets,
                    &mut js_test_pkgs,
                    &mut js_check_pkgs,
                );
            }
            changed_files.push(ChangedFile {
                path: p.to_string(),
                status: diff_status_str(st).to_string(),
                cfg_test_only: false,
            });
            continue;
        }

        // Row 4 (R4) & Row 5: Any nested/member Cargo.toml widens to Workspace.
        if p.ends_with("/Cargo.toml") {
            let reason = match st {
                DiffStatus::Deleted => "manifest_deleted",
                DiffStatus::Added | DiffStatus::Untracked => "manifest_added",
                DiffStatus::Modified | DiffStatus::TypeChanged => "member_manifest",
            };
            widen(
                WideningScope::Workspace,
                reason,
                &mut widened,
                &mut fallback_reasons,
            );
            rev_cur.add_all_workspace_targets(&mut affected_targets);
            rev_cur.add_all_workspace_check_targets(&mut affected_check_targets);
            changed_files.push(ChangedFile {
                path: p.to_string(),
                status: diff_status_str(st).to_string(),
                cfg_test_only: false,
            });
            continue;
        }

        // Row 8 (R13): Static include*! references (no fallback_reason emitted when static).
        let mut inc_owners: BTreeSet<OwnerRef> = BTreeSet::new();
        if let Some(o) = static_inc_cur.get(p) {
            inc_owners.extend(o.iter().cloned());
        }
        if let Some(o) = static_inc_base.get(p) {
            inc_owners.extend(o.iter().cloned());
        }
        let matched_static_include = !inc_owners.is_empty();
        for owner in &inc_owners {
            if let Some(pkg) = rev_cur.pkg_by_name.get(owner.package.as_str()) {
                if pkg.proc_macro || matches!(owner.kind, TargetKind::Lib | TargetKind::BuildScript)
                {
                    rev_cur.propagate_pkg_name(&pkg.name, &mut affected_targets);
                    rev_cur.propagate_check_pkg_name(&pkg.name, &mut affected_check_targets);
                } else {
                    match owner.kind {
                        TargetKind::Bin => {
                            add_bin_and_integration_tests(pkg, &owner.name, &mut affected_targets);
                            add_bin_and_integration_check_targets(
                                pkg,
                                &owner.name,
                                &mut affected_check_targets,
                            );
                        }
                        TargetKind::Test => {
                            add_single_target_test(
                                pkg,
                                TargetKind::Test,
                                &owner.name,
                                &mut affected_targets,
                            );
                            add_single_check_target_test(
                                pkg,
                                TargetKind::Test,
                                &owner.name,
                                &mut affected_check_targets,
                            );
                        }
                        _ => {}
                    }
                }
            }
        }

        let enclosing_pkg = deepest_enclosing_package(&current.packages, p)
            .or_else(|| diff_base.and_then(|b| deepest_enclosing_package(&b.packages, p)));
        let enclosing_ext = deepest_enclosing_external(&current.external_deps, p)
            .or_else(|| diff_base.and_then(|b| deepest_enclosing_external(&b.external_deps, p)));

        // Row 14 (R7): Non-member reachable path dependency.
        if let Some(ext) = enclosing_ext {
            widen(
                WideningScope::Package,
                "external_path_dep",
                &mut widened,
                &mut fallback_reasons,
            );
            rev_cur.propagate_dir(ext.dir.as_str(), &mut affected_targets);
            rev_cur.propagate_check_dir(ext.dir.as_str(), &mut affected_check_targets);
        }

        // Row 10 & R7: Check symlink, parse_error, non_utf8, too_large on current and base.
        let cur_f = current.files.get(p);
        let base_f = diff_base.and_then(|b| b.files.get(p));
        let is_symlink = worktree_symlinks.contains(p)
            || st == DiffStatus::TypeChanged
            || cur_f.is_some_and(|f| f.parse_status == ParseStatus::Symlink)
            || base_f.is_some_and(|f| f.parse_status == ParseStatus::Symlink);

        let special_status_reason = if is_symlink {
            Some("symlink")
        } else if cur_f.is_some_and(|f| f.parse_status == ParseStatus::SyntaxError)
            || base_f.is_some_and(|f| f.parse_status == ParseStatus::SyntaxError)
        {
            Some("parse_error")
        } else if cur_f.is_some_and(|f| f.parse_status == ParseStatus::NonUtf8)
            || base_f.is_some_and(|f| f.parse_status == ParseStatus::NonUtf8)
        {
            Some("non_utf8")
        } else if cur_f.is_some_and(|f| f.parse_status == ParseStatus::TooLarge)
            || base_f.is_some_and(|f| f.parse_status == ParseStatus::TooLarge)
        {
            Some("file_too_large")
        } else {
            None
        };

        if let Some(reason) = special_status_reason {
            if let Some(pkg) = enclosing_pkg {
                widen(
                    WideningScope::Package,
                    reason,
                    &mut widened,
                    &mut fallback_reasons,
                );
                rev_cur.propagate_pkg_name(&pkg.name, &mut affected_targets);
                rev_cur.propagate_check_pkg_name(&pkg.name, &mut affected_check_targets);
            } else {
                widen(
                    WideningScope::Workspace,
                    reason,
                    &mut widened,
                    &mut fallback_reasons,
                );
                rev_cur.add_all_workspace_targets(&mut affected_targets);
                rev_cur.add_all_workspace_check_targets(&mut affected_check_targets);
            }
            changed_files.push(ChangedFile {
                path: p.to_string(),
                status: diff_status_str(st).to_string(),
                cfg_test_only: false,
            });
            continue;
        }

        // Gather target owners from current and diff_base.
        let cur_owners: BTreeSet<OwnerRef> = owners_cur.get(p).cloned().unwrap_or_default();
        let base_owners: BTreeSet<OwnerRef> = if is_files_mode {
            BTreeSet::new()
        } else {
            owners_base.get(p).cloned().unwrap_or_default()
        };

        if st == DiffStatus::Deleted {
            // Row 11: Deleted file evaluated against diff_base ownership.
            if !base_owners.is_empty() {
                let all_standalone_tests = base_owners.iter().all(|owner| {
                    owner.kind == TargetKind::Test
                        && diff_base.is_some_and(|b| {
                            b.packages.iter().any(|pkg| {
                                pkg.name == owner.package
                                    && pkg.targets.iter().any(|t| {
                                        t.kind == TargetKind::Test
                                            && t.name == owner.name
                                            && t.root_path == p
                                    })
                            })
                        })
                });
                if !all_standalone_tests {
                    for owner in &base_owners {
                        let Some(pkg) = rev_cur.pkg_by_name.get(owner.package.as_str()) else {
                            continue;
                        };
                        if pkg.proc_macro
                            || matches!(owner.kind, TargetKind::Lib | TargetKind::BuildScript)
                        {
                            widen(
                                WideningScope::Package,
                                "file_deleted",
                                &mut widened,
                                &mut fallback_reasons,
                            );
                            rev_cur.propagate_pkg_name(&pkg.name, &mut affected_targets);
                            rev_cur
                                .propagate_check_pkg_name(&pkg.name, &mut affected_check_targets);
                        } else {
                            match owner.kind {
                                TargetKind::Bin => {
                                    add_bin_and_integration_tests(
                                        pkg,
                                        &owner.name,
                                        &mut affected_targets,
                                    );
                                    add_bin_and_integration_check_targets(
                                        pkg,
                                        &owner.name,
                                        &mut affected_check_targets,
                                    );
                                }
                                TargetKind::Test => {
                                    add_single_target_test(
                                        pkg,
                                        TargetKind::Test,
                                        &owner.name,
                                        &mut affected_targets,
                                    );
                                    add_single_check_target_test(
                                        pkg,
                                        TargetKind::Test,
                                        &owner.name,
                                        &mut affected_check_targets,
                                    );
                                }
                                _ => {}
                            }
                        }
                    }
                }
            } else if enclosing_ext.is_none() {
                if let Some(pkg) = enclosing_pkg {
                    if !inc_owners.iter().any(|o| o.package == pkg.name) {
                        widen(
                            WideningScope::Package,
                            "file_deleted",
                            &mut widened,
                            &mut fallback_reasons,
                        );
                        rev_cur.propagate_pkg_name(&pkg.name, &mut affected_targets);
                        rev_cur.propagate_check_pkg_name(&pkg.name, &mut affected_check_targets);
                    }
                } else if !matched_static_include && !is_row15_safe_exempt(p) {
                    widen(
                        WideningScope::Workspace,
                        "unmapped_root_file",
                        &mut widened,
                        &mut fallback_reasons,
                    );
                    rev_cur.add_all_workspace_targets(&mut affected_targets);
                    rev_cur.add_all_workspace_check_targets(&mut affected_check_targets);
                }
            }
            if p.ends_with(".rs") {
                propagate_from_path(
                    current,
                    diff_base,
                    &current_js,
                    base_js.as_ref(),
                    &rev_cur,
                    p,
                    JsPropagate::Full,
                    &mut affected_targets,
                    &mut affected_check_targets,
                    &mut js_test_pkgs,
                    &mut js_check_pkgs,
                );
            }
            changed_files.push(ChangedFile {
                path: p.to_string(),
                status: diff_status_str(st).to_string(),
                cfg_test_only: false,
            });
            continue;
        }

        // Added / Modified / Untracked path.
        let mut all_owners = cur_owners;
        all_owners.extend(base_owners);

        if !all_owners.is_empty() {
            // Check exact #[cfg(test)]-only edit (R7: across ALL owners).
            let any_proc_macro_or_build = all_owners.iter().any(|owner| {
                owner.kind == TargetKind::BuildScript
                    || rev_cur
                        .pkg_by_name
                        .get(owner.package.as_str())
                        .is_some_and(|pkg| pkg.proc_macro)
            });

            let is_cfg_test_only = !is_files_mode
                && st == DiffStatus::Modified
                && !any_proc_macro_or_build
                && match (base_f, cur_f) {
                    (Some(bf), Some(cf)) => {
                        bf.parse_status == ParseStatus::Ok
                            && cf.parse_status == ParseStatus::Ok
                            && bf.non_test_hash.is_some()
                            && bf.non_test_hash == cf.non_test_hash
                            && non_test_mod_decls(bf) == non_test_mod_decls(cf)
                    }
                    _ => false,
                };

            if is_cfg_test_only {
                cfg_test_only = true;
                // R7: union across ALL owning targets in O.
                for owner in &all_owners {
                    if let Some(pkg) = rev_cur.pkg_by_name.get(owner.package.as_str()) {
                        add_single_target_test(pkg, owner.kind, &owner.name, &mut affected_targets);
                        add_single_check_target_test(
                            pkg,
                            owner.kind,
                            &owner.name,
                            &mut affected_check_targets,
                        );
                    }
                }
            } else {
                for owner in &all_owners {
                    let Some(pkg) = rev_cur.pkg_by_name.get(owner.package.as_str()) else {
                        continue;
                    };
                    if pkg.proc_macro {
                        widen(
                            WideningScope::Package,
                            "proc_macro_crate",
                            &mut widened,
                            &mut fallback_reasons,
                        );
                        rev_cur.propagate_pkg_name(&pkg.name, &mut affected_targets);
                        rev_cur.propagate_check_pkg_name(&pkg.name, &mut affected_check_targets);
                    } else if owner.kind == TargetKind::BuildScript {
                        widen(
                            WideningScope::Package,
                            "build_script",
                            &mut widened,
                            &mut fallback_reasons,
                        );
                        rev_cur.propagate_pkg_name(&pkg.name, &mut affected_targets);
                        rev_cur.propagate_check_pkg_name(&pkg.name, &mut affected_check_targets);
                    } else {
                        match owner.kind {
                            TargetKind::Lib => {
                                rev_cur.propagate_pkg_name(&pkg.name, &mut affected_targets);
                                rev_cur.propagate_check_pkg_name(
                                    &pkg.name,
                                    &mut affected_check_targets,
                                );
                            }
                            TargetKind::Bin => {
                                add_bin_and_integration_tests(
                                    pkg,
                                    &owner.name,
                                    &mut affected_targets,
                                );
                                add_bin_and_integration_check_targets(
                                    pkg,
                                    &owner.name,
                                    &mut affected_check_targets,
                                );
                            }
                            TargetKind::Test => {
                                add_single_target_test(
                                    pkg,
                                    TargetKind::Test,
                                    &owner.name,
                                    &mut affected_targets,
                                );
                                add_single_check_target_test(
                                    pkg,
                                    TargetKind::Test,
                                    &owner.name,
                                    &mut affected_check_targets,
                                );
                            }
                            TargetKind::BuildScript => unreachable!(),
                        }
                    }
                }
            }
        } else if enclosing_ext.is_none() {
            // R5 / Row 12 / Row 13 / Row 15: unowned file inside package or outside.
            if let Some(pkg) = enclosing_pkg {
                if !inc_owners.iter().any(|o| o.package == pkg.name) {
                    widen(
                        WideningScope::Package,
                        "unmapped_package_file",
                        &mut widened,
                        &mut fallback_reasons,
                    );
                    rev_cur.propagate_pkg_name(&pkg.name, &mut affected_targets);
                    rev_cur.propagate_check_pkg_name(&pkg.name, &mut affected_check_targets);
                }
            } else if !matched_static_include && !is_row15_safe_exempt(p) {
                widen(
                    WideningScope::Workspace,
                    "unmapped_root_file",
                    &mut widened,
                    &mut fallback_reasons,
                );
                rev_cur.add_all_workspace_targets(&mut affected_targets);
                rev_cur.add_all_workspace_check_targets(&mut affected_check_targets);
            }
        }

        if !cfg_test_only && p.ends_with(".rs") {
            propagate_from_path(
                current,
                diff_base,
                &current_js,
                base_js.as_ref(),
                &rev_cur,
                p,
                JsPropagate::Full,
                &mut affected_targets,
                &mut affected_check_targets,
                &mut js_test_pkgs,
                &mut js_check_pkgs,
            );
        }

        changed_files.push(ChangedFile {
            path: p.to_string(),
            status: diff_status_str(st).to_string(),
            cfg_test_only,
        });
    }

    // A target with `test = false` is affected like any other, but it runs only
    // when a command names it.
    let (disabled_targets, affected_targets): (Vec<_>, Vec<_>) = affected_targets
        .into_iter()
        .partition(|affected| has_disabled_tests(current, affected));
    let mut affected_packages: BTreeSet<String> = affected_targets
        .iter()
        .chain(
            disabled_targets
                .iter()
                .filter(|t| t.kind == AffectedTargetKind::Test),
        )
        .map(|t| t.package.clone())
        .collect();
    if widened == WideningScope::Workspace {
        for pkg in &current.py_packages {
            js_test_pkgs.insert(pkg.name.clone());
            js_check_pkgs.insert(pkg.name.clone());
        }
        for pkg in &current.go_packages {
            js_test_pkgs.insert(pkg.name.clone());
            js_check_pkgs.insert(pkg.name.clone());
        }
    }
    affected_packages.extend(js_test_pkgs);
    let mut affected_check_packages: BTreeSet<String> = affected_check_targets
        .iter()
        .map(|t| t.package.clone())
        .collect();
    affected_check_packages.extend(js_check_pkgs);

    // R13 invariant check: widened != None <-> !fallback_reasons.is_empty().
    debug_assert_eq!(widened != WideningScope::None, !fallback_reasons.is_empty());

    ImpactReport {
        workspace_root,
        base_commit,
        base_source,
        widened,
        fallback_reasons: fallback_reasons.into_iter().collect(),
        changed_files,
        changed_symbols: changed_symbols.into_iter().collect(),
        affected_packages: affected_packages.into_iter().collect(),
        affected_targets,
        disabled_targets,
        affected_check_packages: affected_check_packages.into_iter().collect(),
        affected_check_targets: affected_check_targets.into_iter().collect(),
    }
}

fn map_file_syms<'a>(
    f: Option<&'a FileIndex>,
    prefix: &[String],
) -> BTreeMap<(String, crate::model::SymbolKind), &'a FileSymbol> {
    let mut m = BTreeMap::new();
    if let Some(f) = f
        && f.parse_status == ParseStatus::Ok
    {
        for s in &f.symbols {
            let q = combine_qualified(prefix, &s.qualified_name);
            m.insert((q, s.kind), s);
        }
    }
    m
}

fn diff_file_symbols(
    package: &str,
    file: &str,
    base_f: Option<&FileIndex>,
    base_prefix: &[String],
    cur_f: Option<&FileIndex>,
    cur_prefix: &[String],
    out: &mut BTreeSet<ChangedSymbol>,
) {
    let base_map = map_file_syms(base_f, base_prefix);
    let cur_map = map_file_syms(cur_f, cur_prefix);

    for ((qname, kind), cur_sym) in &cur_map {
        match base_map.get(&(qname.clone(), *kind)) {
            None => {
                out.insert(ChangedSymbol {
                    package: package.to_string(),
                    qualified_name: qname.clone(),
                    kind: *kind,
                    change: "added".to_string(),
                    file: file.to_string(),
                });
            }
            Some(base_sym) => {
                if base_sym.token_hash != cur_sym.token_hash
                    || base_sym.visibility != cur_sym.visibility
                {
                    out.insert(ChangedSymbol {
                        package: package.to_string(),
                        qualified_name: qname.clone(),
                        kind: *kind,
                        change: "modified".to_string(),
                        file: file.to_string(),
                    });
                }
            }
        }
    }
    for (qname, kind) in base_map.keys() {
        if !cur_map.contains_key(&(qname.clone(), *kind)) {
            out.insert(ChangedSymbol {
                package: package.to_string(),
                qualified_name: qname.clone(),
                kind: *kind,
                change: "removed".to_string(),
                file: file.to_string(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse::parse_rust_bytes, py_index::parse_py_file_bytes};

    #[test]
    fn python_import_affects_importer_package() {
        let lib = parse_py_file_bytes("pkg_a/a.py", b"def hello():\n    return 1\n", 1024 * 1024);
        let before = parse_py_file_bytes(
            "pkg_b/b.py",
            b"from pkg_a.a import hello\n\ndef use():\n    return hello()\n",
            1024 * 1024,
        );
        let after_lib =
            parse_py_file_bytes("pkg_a/a.py", b"def hello():\n    return 2\n", 1024 * 1024);
        let pkg = |name: &str, dir: &str, file: &str| IndexedPyPackage {
            name: name.to_string(),
            import_name: name.to_string(),
            dir: dir.to_string(),
            manifest_path: format!("{dir}/pyproject.toml"),
            src_root: String::new(),
            local_deps: if name == "pkg_b" {
                vec!["pkg_a".to_string()]
            } else {
                Vec::new()
            },
            owned_files: vec![format!("{dir}/{file}")],
            test_files: Vec::new(),
            conservative_wide: false,
            wide_reasons: Vec::new(),
        };
        let mut base_files = BTreeMap::new();
        base_files.insert("pkg_a/a.py".to_string(), lib.file.clone());
        base_files.insert("pkg_b/b.py".to_string(), before.file);
        let mut current_files = base_files.clone();
        current_files.insert("pkg_a/a.py".to_string(), after_lib.file);
        let packages = vec![pkg("pkg_a", "pkg_a", "a.py"), pkg("pkg_b", "pkg_b", "b.py")];
        let base = BaseIndexPayload {
            files: base_files,
            py_packages: packages.clone(),
            ..BaseIndexPayload::default()
        };
        let current = BaseIndexPayload {
            files: current_files,
            py_packages: packages,
            ..BaseIndexPayload::default()
        };
        let report = evaluate_impact(
            "/ws".to_string(),
            None,
            BaseSource::Head,
            &current,
            Some(&base),
            &[DiffEntry {
                path: "pkg_a/a.py".to_string(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert!(report.affected_packages.iter().any(|name| name == "pkg_a"));
        assert!(report.affected_packages.iter().any(|name| name == "pkg_b"));
    }

    #[test]
    fn go_embed_reaches_importers_and_test_stays_local() {
        use xqua_eco_go::parse_go_mod;

        use crate::go_index::{build_go_workspace_index, index_module, parse_go_file_bytes};

        let module = index_module(
            ".",
            "go.mod",
            &parse_go_mod(b"module example.com/app\ngo 1.22.0\n").unwrap(),
        );
        let mut sources = BTreeMap::new();
        sources.insert(
            "a/a.go".to_string(),
            b"package a\n\n//go:embed data.txt\nvar Data string\n".to_vec(),
        );
        sources.insert(
            "a/a_test.go".to_string(),
            b"package a\n\nfunc TestA(t *testing.T) {}\n".to_vec(),
        );
        sources.insert(
            "b/b.go".to_string(),
            b"package b\n\nimport \"example.com/app/a\"\n\nfunc Use() {}\n".to_vec(),
        );
        let index = build_go_workspace_index(vec![module], Vec::new(), &sources, 1024 * 1024);
        let mut base_files = BTreeMap::new();
        for (path, indexed) in &index.files {
            base_files.insert(path.clone(), indexed.file.clone());
        }
        let mut current_files = base_files.clone();
        current_files.insert(
            "a/a_test.go".to_string(),
            parse_go_file_bytes(
                "a/a_test.go",
                b"package a\n\nfunc TestA(t *testing.T) { t.Log(1) }\n",
                1024 * 1024,
            )
            .file,
        );
        let payload = |files| BaseIndexPayload {
            files,
            go_modules: index.modules.clone(),
            go_work_replaces: index.work_replaces.clone(),
            go_packages: index.packages.clone(),
            ..BaseIndexPayload::default()
        };
        let base = payload(base_files);
        let current = payload(current_files);
        let test_report = evaluate_impact(
            "/ws".to_string(),
            None,
            BaseSource::Head,
            &current,
            Some(&base),
            &[DiffEntry {
                path: "a/a_test.go".to_string(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert!(
            test_report
                .affected_packages
                .contains(&"example.com/app/a".to_string())
        );
        assert!(
            !test_report
                .affected_packages
                .contains(&"example.com/app/b".to_string())
        );
        let embed_report = evaluate_impact(
            "/ws".to_string(),
            None,
            BaseSource::Head,
            &base,
            Some(&base),
            &[DiffEntry {
                path: "a/data.txt".to_string(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert!(
            embed_report
                .affected_packages
                .contains(&"example.com/app/a".to_string())
        );
        assert!(
            embed_report
                .affected_packages
                .contains(&"example.com/app/b".to_string())
        );
    }

    fn make_pkg(
        name: &str,
        dir: &str,
        proc_macro: bool,
        targets: Vec<IndexedTarget>,
        normal_deps: Vec<&str>,
        dev_deps: Vec<&str>,
    ) -> IndexedPackage {
        let normal_dep_dirs = normal_deps.iter().map(|d| d.to_string()).collect();
        let dev_dep_dirs = dev_deps.iter().map(|d| d.to_string()).collect();
        IndexedPackage {
            name: name.to_string(),
            version: "0.1.0".to_string(),
            dir: dir.to_string(),
            manifest_path: format!("{dir}/Cargo.toml"),
            proc_macro,
            build_script: targets
                .iter()
                .find(|t| t.kind == TargetKind::BuildScript)
                .map(|t| t.root_path.clone()),
            targets,
            normal_deps: normal_deps.into_iter().map(str::to_string).collect(),
            dev_deps: dev_deps.into_iter().map(str::to_string).collect(),
            build_deps: Vec::new(),
            normal_dep_dirs,
            dev_dep_dirs,
            build_dep_dirs: Vec::new(),
        }
    }

    fn make_target(
        kind: TargetKind,
        name: &str,
        root_path: &str,
        test: bool,
        owned: Vec<&str>,
    ) -> IndexedTarget {
        let mut file_mod_paths = BTreeMap::new();
        for f in &owned {
            file_mod_paths.insert((*f).to_string(), Vec::new());
        }
        IndexedTarget {
            kind,
            name: name.to_string(),
            root_path: root_path.to_string(),
            test,
            doctest: false,
            rust_linkable: kind == TargetKind::Lib,
            owned_files: owned.into_iter().map(str::to_string).collect(),
            file_mod_paths,
            conservative_wide: false,
            wide_reasons: Vec::new(),
        }
    }

    fn target_set(list: &[AffectedCheckTarget]) -> BTreeSet<(&str, CheckTargetKind, &str)> {
        list.iter()
            .map(|t| (t.package.as_str(), t.kind, t.name.as_str()))
            .collect()
    }

    #[test]
    fn test_check_closure_test_false_and_dev_vs_normal_deps() {
        let mut files = BTreeMap::new();
        let lib_a = "pub fn a() -> i32 { 1 }\n";
        let lib_b = "pub fn b() -> i32 { a::a() }\n";
        let lib_c = "pub fn c() -> i32 { 2 }\n#[cfg(test)]\nmod tests { #[test] fn t() { let _ = a::a(); } }\n";
        files.insert(
            "a/src/lib.rs".into(),
            parse_rust_bytes("a/src/lib.rs", lib_a.as_bytes(), 1024 * 1024),
        );
        files.insert(
            "b/src/lib.rs".into(),
            parse_rust_bytes("b/src/lib.rs", lib_b.as_bytes(), 1024 * 1024),
        );
        files.insert(
            "c/src/lib.rs".into(),
            parse_rust_bytes("c/src/lib.rs", lib_c.as_bytes(), 1024 * 1024),
        );

        let pkg_a = make_pkg(
            "a",
            "a",
            false,
            vec![
                make_target(
                    TargetKind::Lib,
                    "a",
                    "a/src/lib.rs",
                    false,
                    vec!["a/src/lib.rs"],
                ),
                make_target(
                    TargetKind::Bin,
                    "a-cli",
                    "a/src/main.rs",
                    false,
                    vec!["a/src/main.rs"],
                ),
            ],
            vec![],
            vec![],
        );
        let pkg_b = make_pkg(
            "b",
            "b",
            false,
            vec![make_target(
                TargetKind::Lib,
                "b",
                "b/src/lib.rs",
                false,
                vec!["b/src/lib.rs"],
            )],
            vec!["a"],
            vec![],
        );
        let pkg_c = make_pkg(
            "c",
            "c",
            false,
            vec![
                make_target(
                    TargetKind::Lib,
                    "c",
                    "c/src/lib.rs",
                    true,
                    vec!["c/src/lib.rs"],
                ),
                make_target(
                    TargetKind::Test,
                    "c_it",
                    "c/tests/it.rs",
                    true,
                    vec!["c/tests/it.rs"],
                ),
            ],
            vec![],
            vec!["a"],
        );

        let payload = BaseIndexPayload {
            packages: vec![pkg_a, pkg_b, pkg_c],
            external_deps: Vec::new(),
            files,
            ..BaseIndexPayload::default()
        };
        let mut base_payload = payload.clone();
        base_payload.files.insert(
            "a/src/lib.rs".into(),
            parse_rust_bytes("a/src/lib.rs", b"pub fn a() -> i32 { 0 }\n", 1024 * 1024),
        );

        let report = evaluate_impact(
            "/ws".into(),
            Some("0000".into()),
            BaseSource::Head,
            &payload,
            Some(&base_payload),
            &[DiffEntry {
                path: "a/src/lib.rs".into(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );

        // Existing `affected_targets` skips `test = false` lib/bin of `a` and `b`.
        assert!(
            !report
                .affected_targets
                .iter()
                .any(|t| t.package == "a" || t.package == "b")
        );
        // `affected_check_targets` covers `a` Lib+Bin, `b` Lib (normal dep), and ONLY test targets of `c` (pure dev dep).
        let got = target_set(&report.affected_check_targets);
        let expected: BTreeSet<(&str, CheckTargetKind, &str)> = [
            ("a", CheckTargetKind::Lib, "a"),
            ("a", CheckTargetKind::Bin, "a-cli"),
            ("b", CheckTargetKind::Lib, "b"),
            ("c", CheckTargetKind::LibTest, "c"),
            ("c", CheckTargetKind::Test, "c_it"),
        ]
        .into_iter()
        .collect();
        assert_eq!(got, expected);
        assert_eq!(report.affected_check_packages, vec!["a", "b", "c"]);
    }

    #[test]
    fn test_check_closure_cfg_test_only_bin_only_and_integration_test() {
        let mut files = BTreeMap::new();
        let lib_base = "pub fn a() -> i32 { 1 }\n#[cfg(test)]\nmod tests { #[test] fn t() { assert_eq!(1, 1); } }\n";
        let lib_cur = "pub fn a() -> i32 { 1 }\n#[cfg(test)]\nmod tests { #[test] fn t() { assert_eq!(2, 2); } }\n";
        let bin_src = "pub fn main() {}\n";
        let it_src = "#[test]\nfn it() {}\n";
        files.insert(
            "a/src/lib.rs".into(),
            parse_rust_bytes("a/src/lib.rs", lib_cur.as_bytes(), 1024 * 1024),
        );
        files.insert(
            "a/src/bin/cli.rs".into(),
            parse_rust_bytes("a/src/bin/cli.rs", bin_src.as_bytes(), 1024 * 1024),
        );
        files.insert(
            "a/tests/it.rs".into(),
            parse_rust_bytes("a/tests/it.rs", it_src.as_bytes(), 1024 * 1024),
        );

        let pkg_a = make_pkg(
            "a",
            "a",
            false,
            vec![
                make_target(
                    TargetKind::Lib,
                    "a",
                    "a/src/lib.rs",
                    true,
                    vec!["a/src/lib.rs"],
                ),
                make_target(
                    TargetKind::Bin,
                    "cli",
                    "a/src/bin/cli.rs",
                    false,
                    vec!["a/src/bin/cli.rs"],
                ),
                make_target(
                    TargetKind::Test,
                    "it",
                    "a/tests/it.rs",
                    true,
                    vec!["a/tests/it.rs"],
                ),
            ],
            vec![],
            vec![],
        );
        let pkg_b = make_pkg(
            "b",
            "b",
            false,
            vec![make_target(
                TargetKind::Lib,
                "b",
                "b/src/lib.rs",
                true,
                vec!["b/src/lib.rs"],
            )],
            vec!["a"],
            vec![],
        );

        let cur = BaseIndexPayload {
            packages: vec![pkg_a, pkg_b],
            external_deps: Vec::new(),
            files,
            ..BaseIndexPayload::default()
        };
        let mut base = cur.clone();
        base.files.insert(
            "a/src/lib.rs".into(),
            parse_rust_bytes("a/src/lib.rs", lib_base.as_bytes(), 1024 * 1024),
        );

        // 1. #[cfg(test)]-only edit in `a/src/lib.rs`: ONLY `(a, LibTest, a)`.
        let r_cfg = evaluate_impact(
            "/ws".into(),
            None,
            BaseSource::Head,
            &cur,
            Some(&base),
            &[DiffEntry {
                path: "a/src/lib.rs".into(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert_eq!(
            target_set(&r_cfg.affected_check_targets),
            [("a", CheckTargetKind::LibTest, "a")].into_iter().collect()
        );

        // 2. Non-test edit in `a/src/bin/cli.rs` (test = false): `(a, Bin, cli)` and `(a, Test, it)`.
        let mut base_bin = cur.clone();
        base_bin.files.insert(
            "a/src/bin/cli.rs".into(),
            parse_rust_bytes(
                "a/src/bin/cli.rs",
                b"pub fn main() { let _ = 1; }\n",
                1024 * 1024,
            ),
        );
        let r_bin = evaluate_impact(
            "/ws".into(),
            None,
            BaseSource::Head,
            &cur,
            Some(&base_bin),
            &[DiffEntry {
                path: "a/src/bin/cli.rs".into(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert_eq!(
            target_set(&r_bin.affected_check_targets),
            [
                ("a", CheckTargetKind::Bin, "cli"),
                ("a", CheckTargetKind::Test, "it")
            ]
            .into_iter()
            .collect()
        );

        // 3. Edit in standalone integration test `a/tests/it.rs`: ONLY `(a, Test, it)`.
        let mut base_it = cur.clone();
        base_it.files.insert(
            "a/tests/it.rs".into(),
            parse_rust_bytes(
                "a/tests/it.rs",
                b"#[test]\nfn it() { let _ = 1; }\n",
                1024 * 1024,
            ),
        );
        let r_it = evaluate_impact(
            "/ws".into(),
            None,
            BaseSource::Head,
            &cur,
            Some(&base_it),
            &[DiffEntry {
                path: "a/tests/it.rs".into(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert_eq!(
            target_set(&r_it.affected_check_targets),
            [("a", CheckTargetKind::Test, "it")].into_iter().collect()
        );
    }

    #[test]
    fn test_check_closure_build_script_and_proc_macro() {
        let mut files = BTreeMap::new();
        files.insert(
            "pm/src/lib.rs".into(),
            parse_rust_bytes("pm/src/lib.rs", b"pub fn m() {}\n", 1024 * 1024),
        );
        files.insert(
            "bs/build.rs".into(),
            parse_rust_bytes("bs/build.rs", b"fn main() {}\n", 1024 * 1024),
        );
        files.insert(
            "bs/src/lib.rs".into(),
            parse_rust_bytes("bs/src/lib.rs", b"pub fn b() {}\n", 1024 * 1024),
        );

        let pkg_pm = make_pkg(
            "pm",
            "pm",
            true,
            vec![make_target(
                TargetKind::Lib,
                "pm",
                "pm/src/lib.rs",
                true,
                vec!["pm/src/lib.rs"],
            )],
            vec![],
            vec![],
        );
        let pkg_bs = make_pkg(
            "bs",
            "bs",
            false,
            vec![
                make_target(
                    TargetKind::Lib,
                    "bs",
                    "bs/src/lib.rs",
                    true,
                    vec!["bs/src/lib.rs"],
                ),
                make_target(
                    TargetKind::BuildScript,
                    "build_script_build",
                    "bs/build.rs",
                    false,
                    vec!["bs/build.rs"],
                ),
            ],
            vec!["pm"],
            vec![],
        );
        let cur = BaseIndexPayload {
            packages: vec![pkg_pm, pkg_bs],
            external_deps: Vec::new(),
            files,
            ..BaseIndexPayload::default()
        };
        let mut base = cur.clone();
        base.files.insert(
            "pm/src/lib.rs".into(),
            parse_rust_bytes("pm/src/lib.rs", b"pub fn m() { let _ = 1; }\n", 1024 * 1024),
        );

        let r_pm = evaluate_impact(
            "/ws".into(),
            None,
            BaseSource::Head,
            &cur,
            Some(&base),
            &[DiffEntry {
                path: "pm/src/lib.rs".into(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert_eq!(r_pm.affected_check_packages, vec!["bs", "pm"]);
        assert!(
            r_pm.affected_check_targets
                .iter()
                .any(|t| t.package == "bs" && t.kind == CheckTargetKind::Lib)
        );

        let mut base_bs = cur.clone();
        base_bs.files.insert(
            "bs/build.rs".into(),
            parse_rust_bytes("bs/build.rs", b"fn main() { let _ = 1; }\n", 1024 * 1024),
        );
        let r_bs = evaluate_impact(
            "/ws".into(),
            None,
            BaseSource::Head,
            &cur,
            Some(&base_bs),
            &[DiffEntry {
                path: "bs/build.rs".into(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert_eq!(r_bs.affected_check_packages, vec!["bs"]);
        assert!(
            r_bs.affected_check_targets
                .iter()
                .any(|t| t.package == "bs" && t.kind == CheckTargetKind::Lib)
        );
    }

    fn js_pkg(name: &str, dir: &str, deps: &[&str]) -> IndexedJsPackage {
        IndexedJsPackage {
            name: name.to_string(),
            dir: dir.to_string(),
            manifest_path: if dir == "." {
                "package.json".to_string()
            } else {
                format!("{dir}/package.json")
            },
            local_deps: deps.iter().map(|d| (*d).to_string()).collect(),
            local_dev_deps: Vec::new(),
            tsconfigs: vec![if dir == "." {
                "tsconfig.json".to_string()
            } else {
                format!("{dir}/tsconfig.json")
            }],
        }
    }

    fn js_project(
        path: &str,
        dir: &str,
        package: &str,
        owned: &[&str],
        tests: &[&str],
    ) -> IndexedTsProject {
        IndexedTsProject {
            path: path.to_string(),
            dir: dir.to_string(),
            package: package.to_string(),
            extends: Vec::new(),
            references: Vec::new(),
            base_url: None,
            paths: BTreeMap::new(),
            owned_files: owned.iter().map(|p| (*p).to_string()).collect(),
            test_files: tests.iter().map(|p| (*p).to_string()).collect(),
            conservative_wide: false,
            wide_reasons: Vec::new(),
        }
    }

    #[test]
    fn test_js_imports_nodenext_syntax_error_and_cyclic_tasks() {
        use crate::parse_js::parse_js_file_bytes;

        let mut files = BTreeMap::new();
        files.insert(
            "util/src/index.ts".into(),
            parse_js_file_bytes(
                "util/src/index.ts",
                b"export const value = 1;\n",
                1024 * 1024,
            ),
        );
        files.insert(
            "app/src/helper.ts".into(),
            parse_js_file_bytes(
                "app/src/helper.ts",
                b"export const local = 2;\n",
                1024 * 1024,
            ),
        );
        files.insert(
            "app/src/main.ts".into(),
            parse_js_file_bytes(
                "app/src/main.ts",
                b"import { value } from \"@acme/util\";\nimport { local } from \"./helper.js\";\nexport const main = local + value;\n",
                1024 * 1024,
            ),
        );
        files.insert(
            "app/src/alias.ts".into(),
            parse_js_file_bytes(
                "app/src/alias.ts",
                b"import { widget } from \"@intacht/flow/widget\";\nexport const used = widget;\n",
                1024 * 1024,
            ),
        );
        files.insert(
            "app/types/widget.ts".into(),
            parse_js_file_bytes(
                "app/types/widget.ts",
                b"export const widget = \"w\";\n",
                1024 * 1024,
            ),
        );
        files.insert(
            "app/src/helper.test.ts".into(),
            parse_js_file_bytes(
                "app/src/helper.test.ts",
                b"import { local } from \"./helper.js\";\ntest(\"adds\", () => { if (local !== 2) throw new Error(\"x\"); });\n",
                1024 * 1024,
            ),
        );
        files.insert(
            "app/src/bad.ts".into(),
            parse_js_file_bytes("app/src/bad.ts", b"export function broken( {", 1024 * 1024),
        );
        files.insert(
            "other/src/index.ts".into(),
            parse_js_file_bytes(
                "other/src/index.ts",
                b"export const other = 3;\n",
                1024 * 1024,
            ),
        );
        files.insert(
            "web/src/index.ts".into(),
            parse_js_file_bytes(
                "web/src/index.ts",
                b"import { main } from \"@acme/app\";\nexport const page = main;\n",
                1024 * 1024,
            ),
        );
        files.insert(
            "crates/core/src/lib.rs".into(),
            parse_rust_bytes(
                "crates/core/src/lib.rs",
                b"pub fn core() -> i32 { 1 }\n",
                1024 * 1024,
            ),
        );

        let mut alias_proj = js_project(
            "app/tsconfig.json",
            "app",
            "@acme/app",
            &[
                "app/src/main.ts",
                "app/src/helper.ts",
                "app/src/alias.ts",
                "app/src/helper.test.ts",
                "app/src/bad.ts",
                "app/types/widget.ts",
            ],
            &["app/src/helper.test.ts"],
        );
        alias_proj
            .paths
            .insert("@intacht/flow/*".into(), vec!["./types/*".into()]);

        let payload = BaseIndexPayload {
            packages: vec![make_pkg(
                "core",
                "crates/core",
                false,
                vec![make_target(
                    TargetKind::Lib,
                    "core",
                    "crates/core/src/lib.rs",
                    true,
                    vec!["crates/core/src/lib.rs"],
                )],
                vec![],
                vec![],
            )],
            external_deps: Vec::new(),
            files: files.clone(),
            js_packages: vec![
                js_pkg("@acme/util", "util", &[]),
                js_pkg("@acme/app", "app", &["@acme/util"]),
                js_pkg("@acme/web", "web", &["@acme/app"]),
                js_pkg("@acme/other", "other", &[]),
            ],
            ts_projects: vec![alias_proj],
            cross_lang_edges: vec![
                CrossLangEdge {
                    task_name: "gen-ts".into(),
                    producer_files: vec!["crates/core/src/lib.rs".into()],
                    consumer_outputs: vec!["app/src/generated.ts".into()],
                    target_packages: vec!["@acme/app".into()],
                },
                CrossLangEdge {
                    task_name: "gen-rs".into(),
                    producer_files: vec!["app/src/generated.ts".into()],
                    consumer_outputs: vec!["crates/core/src/lib.rs".into()],
                    target_packages: vec!["core".into()],
                },
            ],
            ..BaseIndexPayload::default()
        };

        assert_eq!(
            resolve_js_specifier(&payload, "app/src/main.ts", "./helper.js").as_deref(),
            Some("app/src/helper.ts")
        );
        assert_eq!(
            resolve_js_specifier(&payload, "app/src/main.ts", "@acme/util").as_deref(),
            Some("util/src/index.ts")
        );
        assert_eq!(
            resolve_js_specifier(&payload, "app/src/alias.ts", "@intacht/flow/widget").as_deref(),
            Some("app/types/widget.ts")
        );

        let mut helper_base = payload.clone();
        helper_base.files.insert(
            "app/src/helper.ts".into(),
            parse_js_file_bytes(
                "app/src/helper.ts",
                b"export const local = 1;\n",
                1024 * 1024,
            ),
        );
        let helper_edit = evaluate_impact(
            "/ws".into(),
            Some("base".into()),
            BaseSource::Head,
            &payload,
            Some(&helper_base),
            &[DiffEntry {
                path: "app/src/helper.ts".into(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert!(
            helper_edit
                .affected_packages
                .iter()
                .any(|p| p == "@acme/app")
        );
        assert!(
            helper_edit
                .affected_packages
                .iter()
                .any(|p| p == "@acme/web")
        );
        assert!(
            !helper_edit
                .affected_packages
                .iter()
                .any(|p| p == "@acme/other")
        );
        assert_eq!(helper_edit.widened, WideningScope::None);

        let mut comment_cur = payload.clone();
        let mut commented = payload.files["app/src/helper.test.ts"].clone();
        commented.content_hash = "comment-only".into();
        comment_cur
            .files
            .insert("app/src/helper.test.ts".into(), commented);
        let comment_edit = evaluate_impact(
            "/ws".into(),
            Some("base".into()),
            BaseSource::Head,
            &comment_cur,
            Some(&payload),
            &[DiffEntry {
                path: "app/src/helper.test.ts".into(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert!(comment_edit.affected_packages.is_empty());
        assert!(comment_edit.affected_check_packages.is_empty());
        assert!(comment_edit.changed_files[0].cfg_test_only);

        let mut test_cur = payload.clone();
        test_cur.files.insert(
            "app/src/helper.test.ts".into(),
            parse_js_file_bytes(
                "app/src/helper.test.ts",
                b"import { local } from \"./helper.js\";\ntest(\"adds\", () => { if (local !== 9) throw new Error(\"x\"); });\n",
                1024 * 1024,
            ),
        );
        let test_edit = evaluate_impact(
            "/ws".into(),
            Some("base".into()),
            BaseSource::Head,
            &test_cur,
            Some(&payload),
            &[DiffEntry {
                path: "app/src/helper.test.ts".into(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert_eq!(test_edit.affected_packages, vec!["@acme/app".to_string()]);
        assert!(
            test_edit
                .affected_check_packages
                .iter()
                .any(|p| p == "@acme/app")
        );
        assert!(!test_edit.affected_packages.iter().any(|p| p == "@acme/web"));
        assert!(
            !test_edit
                .affected_check_packages
                .iter()
                .any(|p| p == "@acme/web")
        );

        let syntax = evaluate_impact(
            "/ws".into(),
            Some("base".into()),
            BaseSource::Head,
            &payload,
            Some(&payload),
            &[DiffEntry {
                path: "app/src/bad.ts".into(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert_eq!(syntax.widened, WideningScope::Package);
        assert!(syntax.fallback_reasons.iter().any(|r| r == "parse_error"));
        assert!(syntax.affected_packages.iter().any(|p| p == "@acme/app"));
        assert!(syntax.affected_packages.iter().any(|p| p == "@acme/web"));
        assert!(!syntax.affected_packages.iter().any(|p| p == "@acme/other"));

        let mut core_base = payload.clone();
        core_base.files.insert(
            "crates/core/src/lib.rs".into(),
            parse_rust_bytes(
                "crates/core/src/lib.rs",
                b"pub fn core() -> i32 { 2 }\n",
                1024 * 1024,
            ),
        );
        let cyclic = evaluate_impact(
            "/ws".into(),
            Some("base".into()),
            BaseSource::Head,
            &payload,
            Some(&core_base),
            &[DiffEntry {
                path: "crates/core/src/lib.rs".into(),
                status: DiffStatus::Modified,
            }],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert!(cyclic.affected_packages.iter().any(|p| p == "core"));
        assert!(cyclic.affected_packages.iter().any(|p| p == "@acme/app"));

        let symbols = project_symbols(
            &payload,
            &BTreeSet::new(),
            None,
            &SymbolQuery {
                query: Some("local".into()),
                limit: 10,
                ..SymbolQuery::default()
            },
        );
        assert!(
            symbols
                .symbols
                .iter()
                .any(|sym| sym.package == "@acme/app" && sym.file == "app/src/helper.ts")
        );

        let (tasks, projects) = parse_xqua_tasks_and_projects(
            "[js]\nprojects = [\"examples/starter/tsconfig.json\"]\n\n[[tasks]]\nname = \"gen-ts\"\ninputs = [\"crates/core/src/lib.rs\"]\noutputs = [\"app/src/generated.ts\"]\n\n[[tasks]]\nname = \"gen-rs\"\ninputs = [\n  \"app/src/main.ts\",\n]\noutputs = [\"crates/core/src/generated.rs\"]\n",
        );
        assert_eq!(projects, vec!["examples/starter/tsconfig.json".to_string()]);
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].name, "gen-ts");
        assert_eq!(tasks[1].inputs, vec!["app/src/main.ts".to_string()]);
    }

    fn names(list: &[String]) -> BTreeSet<&str> {
        list.iter().map(String::as_str).collect()
    }

    fn lock_diff(path: &str) -> DiffEntry {
        DiffEntry {
            path: path.to_string(),
            status: DiffStatus::Modified,
        }
    }

    fn two_rust_pkgs() -> (IndexedPackage, IndexedPackage) {
        let a = make_pkg(
            "a",
            "a",
            false,
            vec![make_target(
                TargetKind::Lib,
                "a",
                "a/src/lib.rs",
                true,
                vec!["a/src/lib.rs"],
            )],
            vec![],
            vec![],
        );
        let b = make_pkg(
            "b",
            "b",
            false,
            vec![make_target(
                TargetKind::Lib,
                "b",
                "b/src/lib.rs",
                true,
                vec!["b/src/lib.rs"],
            )],
            vec!["a"],
            vec![],
        );
        (a, b)
    }

    #[test]
    fn impact_cargo_lock_delta_narrows_check_targets_only() {
        let (a, b) = two_rust_pkgs();
        let c = make_pkg(
            "c",
            "c",
            false,
            vec![make_target(
                TargetKind::Lib,
                "c",
                "c/src/lib.rs",
                true,
                vec!["c/src/lib.rs"],
            )],
            vec![],
            vec![],
        );
        let current = BaseIndexPayload {
            packages: vec![a, b, c],
            ..BaseIndexPayload::default()
        };
        let delta = crate::lock_delta::CargoLockDelta::Narrow {
            seeds: BTreeSet::from(["a".to_string()]),
        };
        let report = evaluate_impact(
            "/ws".into(),
            Some("base".into()),
            BaseSource::Head,
            &current,
            Some(&current),
            &[lock_diff("Cargo.lock")],
            &BTreeSet::new(),
            false,
            None,
            Some(&delta),
        );
        assert_eq!(report.widened, WideningScope::Workspace);
        assert_eq!(
            names(&report.fallback_reasons),
            BTreeSet::from(["lockfile_changed", "lockfile_delta_check"])
        );
        assert_eq!(
            names(&report.affected_packages),
            BTreeSet::from(["a", "b", "c"])
        );
        assert_eq!(
            names(&report.affected_check_packages),
            BTreeSet::from(["a", "b"])
        );
    }

    #[test]
    fn impact_cargo_lock_keeps_all_test_targets_workspace() {
        let (a, b) = two_rust_pkgs();
        let current = BaseIndexPayload {
            packages: vec![a, b],
            ..BaseIndexPayload::default()
        };
        let delta = crate::lock_delta::CargoLockDelta::Narrow {
            seeds: BTreeSet::from(["a".to_string()]),
        };
        let report = evaluate_impact(
            "/ws".into(),
            Some("base".into()),
            BaseSource::Head,
            &current,
            Some(&current),
            &[lock_diff("Cargo.lock")],
            &BTreeSet::new(),
            false,
            None,
            Some(&delta),
        );
        let tests: BTreeSet<&str> = report
            .affected_targets
            .iter()
            .map(|target| target.package.as_str())
            .collect();
        assert_eq!(tests, BTreeSet::from(["a", "b"]));
        assert!(report.affected_targets.len() >= 2);
    }

    #[test]
    fn impact_cargo_lock_static_include_owner_checked() {
        let (a, mut b) = two_rust_pkgs();
        b.normal_deps.clear();
        b.normal_dep_dirs.clear();
        let owner = make_pkg(
            "owner",
            "owner",
            false,
            vec![make_target(
                TargetKind::Lib,
                "owner",
                "owner/src/lib.rs",
                true,
                vec!["owner/src/lib.rs"],
            )],
            vec![],
            vec![],
        );
        let file = parse_rust_bytes(
            "owner/src/lib.rs",
            b"const LOCK: &str = include_str!(\"../../Cargo.lock\");\npub fn v() -> i32 { 1 }\n",
            1024 * 1024,
        );
        assert!(
            file.static_includes.iter().any(|inc| inc == "Cargo.lock"),
            "{:?}",
            file.static_includes
        );
        let mut files = BTreeMap::new();
        files.insert("owner/src/lib.rs".to_string(), file);
        let current = BaseIndexPayload {
            packages: vec![a, b, owner],
            files,
            ..BaseIndexPayload::default()
        };
        let delta = crate::lock_delta::CargoLockDelta::Narrow {
            seeds: BTreeSet::from(["a".to_string()]),
        };
        let report = evaluate_impact(
            "/ws".into(),
            Some("base".into()),
            BaseSource::Head,
            &current,
            Some(&current),
            &[lock_diff("Cargo.lock")],
            &BTreeSet::new(),
            false,
            None,
            Some(&delta),
        );
        assert!(names(&report.affected_check_packages).contains("owner"));
        assert!(names(&report.affected_check_packages).contains("a"));
        assert!(!names(&report.affected_check_packages).contains("b"));
        assert!(names(&report.fallback_reasons).contains("lockfile_delta_check"));
    }

    #[test]
    fn impact_cargo_lock_unknown_and_none_are_legacy_plus_reason() {
        let (a, b) = two_rust_pkgs();
        let current = BaseIndexPayload {
            packages: vec![a, b],
            ..BaseIndexPayload::default()
        };
        let unknown = crate::lock_delta::CargoLockDelta::Unknown("lockfile_structure");
        let wide = evaluate_impact(
            "/ws".into(),
            Some("base".into()),
            BaseSource::Head,
            &current,
            Some(&current),
            &[lock_diff("Cargo.lock")],
            &BTreeSet::new(),
            false,
            None,
            Some(&unknown),
        );
        assert_eq!(
            names(&wide.affected_check_packages),
            BTreeSet::from(["a", "b"])
        );
        assert_eq!(
            names(&wide.fallback_reasons),
            BTreeSet::from(["lockfile_changed", "lockfile_structure"])
        );
        let legacy = evaluate_impact(
            "/ws".into(),
            Some("base".into()),
            BaseSource::Head,
            &current,
            Some(&current),
            &[lock_diff("Cargo.lock")],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert_eq!(
            names(&legacy.affected_check_packages),
            BTreeSet::from(["a", "b"])
        );
        assert_eq!(
            names(&legacy.fallback_reasons),
            BTreeSet::from(["lockfile_changed"])
        );
        let xqua_lock = evaluate_impact(
            "/ws".into(),
            Some("base".into()),
            BaseSource::Head,
            &current,
            Some(&current),
            &[lock_diff("xqua.lock")],
            &BTreeSet::new(),
            false,
            None,
            Some(&unknown),
        );
        assert_eq!(
            names(&xqua_lock.fallback_reasons),
            BTreeSet::from(["lockfile_changed"])
        );
        assert_eq!(
            names(&xqua_lock.affected_check_packages),
            BTreeSet::from(["a", "b"])
        );
    }

    #[test]
    fn js_root_lockfile_change_selects_every_member_package() {
        let current = BaseIndexPayload {
            js_packages: vec![
                js_pkg("rootjs", ".", &[]),
                js_pkg("ajs", "packages/a", &[]),
                js_pkg("bjs", "packages/b", &[]),
            ],
            ..BaseIndexPayload::default()
        };
        let report = evaluate_impact(
            "/ws".into(),
            Some("base".into()),
            BaseSource::Head,
            &current,
            Some(&current),
            &[lock_diff("package-lock.json")],
            &BTreeSet::new(),
            false,
            None,
            None,
        );
        assert_eq!(report.widened, WideningScope::Package);
        assert!(names(&report.fallback_reasons).contains("lockfile_changed"));
        assert_eq!(
            names(&report.affected_packages),
            BTreeSet::from(["ajs", "bjs", "rootjs"])
        );
    }

    #[test]
    fn impact_widening_rows_regression_matrix() {
        let plain = make_pkg(
            "plain",
            "plain",
            false,
            vec![make_target(
                TargetKind::Lib,
                "plain",
                "plain/src/lib.rs",
                true,
                vec!["plain/src/lib.rs"],
            )],
            vec![],
            vec![],
        );
        let pmacro = make_pkg(
            "pmacro",
            "pmacro",
            true,
            vec![make_target(
                TargetKind::Lib,
                "pmacro",
                "pmacro/src/lib.rs",
                true,
                vec!["pmacro/src/lib.rs"],
            )],
            vec![],
            vec![],
        );
        let builder = make_pkg(
            "builder",
            "builder",
            false,
            vec![
                make_target(
                    TargetKind::Lib,
                    "builder",
                    "builder/src/lib.rs",
                    true,
                    vec!["builder/src/lib.rs"],
                ),
                make_target(
                    TargetKind::BuildScript,
                    "build-script-build",
                    "builder/build.rs",
                    false,
                    vec!["builder/build.rs"],
                ),
            ],
            vec![],
            vec![],
        );
        let go = crate::model::IndexedGoPackage {
            name: "example.com/g".into(),
            import_path: "example.com/g".into(),
            module_path: "example.com/g".into(),
            dir: "g".into(),
            manifest_path: "g/go.mod".into(),
            local_deps: Vec::new(),
            owned_files: vec!["g/a.go".into()],
            test_files: Vec::new(),
            embed_patterns: vec!["data.txt".into()],
            test_embed_patterns: Vec::new(),
            conservative_wide: false,
            wide_reasons: Vec::new(),
        };
        let py = IndexedPyPackage {
            name: "pyname".into(),
            import_name: "pyname".into(),
            dir: "py".into(),
            manifest_path: "py/pyproject.toml".into(),
            src_root: String::new(),
            local_deps: Vec::new(),
            owned_files: vec!["py/pyname.py".into()],
            test_files: Vec::new(),
            conservative_wide: false,
            wide_reasons: Vec::new(),
        };
        let current = BaseIndexPayload {
            packages: vec![plain, pmacro, builder],
            js_packages: vec![
                js_pkg("rootjs", ".", &[]),
                js_pkg("ajs", "packages/a", &[]),
                js_pkg("bjs", "packages/b", &[]),
            ],
            py_packages: vec![py],
            go_packages: vec![go],
            ..BaseIndexPayload::default()
        };
        let run = |path: &str, symlinks: &[&str]| {
            let mut links = BTreeSet::new();
            for link in symlinks {
                links.insert((*link).to_string());
            }
            evaluate_impact(
                "/ws".into(),
                Some("base".into()),
                BaseSource::Head,
                &current,
                Some(&current),
                &[lock_diff(path)],
                &links,
                false,
                None,
                None,
            )
        };
        let workspace = BTreeSet::from(["builder", "example.com/g", "plain", "pmacro", "pyname"]);
        let pm = run("pmacro/src/lib.rs", &[]);
        assert_eq!(names(&pm.affected_packages), BTreeSet::from(["pmacro"]));
        assert_eq!(
            names(&pm.affected_check_packages),
            BTreeSet::from(["pmacro"])
        );
        assert!(names(&pm.fallback_reasons).contains("proc_macro_crate"));
        let bs = run("builder/build.rs", &[]);
        assert_eq!(names(&bs.affected_packages), BTreeSet::from(["builder"]));
        assert!(names(&bs.fallback_reasons).contains("build_script"));
        let embed = run("g/data.txt", &[]);
        assert_eq!(
            names(&embed.affected_packages),
            BTreeSet::from(["example.com/g"])
        );
        assert!(embed.fallback_reasons.is_empty());
        let link = run("plain/src/lib.rs", &["plain/src/lib.rs"]);
        assert_eq!(names(&link.affected_packages), BTreeSet::from(["plain"]));
        assert!(names(&link.fallback_reasons).contains("symlink"));
        let xqua = run("xqua.lock", &[]);
        assert_eq!(names(&xqua.affected_packages), workspace.clone());
        assert_eq!(names(&xqua.affected_check_packages), workspace.clone());
        assert_eq!(
            names(&xqua.fallback_reasons),
            BTreeSet::from(["lockfile_changed"])
        );
        let root_manifest = run("Cargo.toml", &[]);
        assert_eq!(names(&root_manifest.affected_packages), workspace.clone());
        assert_eq!(
            names(&root_manifest.fallback_reasons),
            BTreeSet::from(["workspace_manifest"])
        );
        let member_manifest = run("plain/Cargo.toml", &[]);
        assert_eq!(names(&member_manifest.affected_packages), workspace.clone());
        assert_eq!(
            names(&member_manifest.fallback_reasons),
            BTreeSet::from(["member_manifest"])
        );
        let uv = run("uv.lock", &[]);
        assert_eq!(names(&uv.affected_packages), workspace.clone());
        assert_eq!(names(&uv.fallback_reasons), BTreeSet::from(["py_config"]));
        let go_sum = run("go.sum", &[]);
        assert_eq!(names(&go_sum.affected_packages), workspace.clone());
        assert_eq!(
            names(&go_sum.fallback_reasons),
            BTreeSet::from(["go_config"])
        );
        let js_lock = run("package-lock.json", &[]);
        let golden = BTreeSet::from(["rootjs"]);
        let actual = names(&js_lock.affected_packages);
        assert!(actual.is_superset(&golden));
        assert!(actual.contains("ajs") && actual.contains("bjs"));
        assert_eq!(
            names(&js_lock.fallback_reasons),
            BTreeSet::from(["lockfile_changed"])
        );
    }
}
