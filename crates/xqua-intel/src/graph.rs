//! Workspace manifest loading, module-tree walking, reverse-dependency closure,
//! symbol projection, and conservative widening impact engine (R3..R7, R13).

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Component, Path, PathBuf},
};

use xqua_eco_rust::{
    build_manifest::{self, BuildDepKind, BuildScript},
    manifest::{self, Workspace},
};
use xqua_git::{DiffEntry, DiffStatus};
use xqua_os::{Host, Result};

use crate::model::{
    AffectedCheckTarget, AffectedTarget, AffectedTargetKind, BaseIndexPayload, BaseSource,
    ChangedFile, ChangedSymbol, CheckTargetKind, FileIndex, FileSymbol, ImpactReport,
    IndexedExternalDep, IndexedPackage, IndexedTarget, MAX_MOD_DEPTH, ModDecl, ParseStatus,
    SymbolEntry, SymbolQuery, SymbolsReport, TargetKind, WideningScope, diff_status_str,
    join_rel_posix, normalize_fs_path, parent_rel_posix, to_workspace_rel,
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
    let workspace = manifest::load_workspace(fs_host, &root_manifest)?;
    let (packages, external_deps) = build_packages_and_externals(fs_host, &workspace, &files)?;
    Ok(BaseIndexPayload {
        packages,
        external_deps,
        files,
    })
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
                    test: true,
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
                // Unowned file: attribute to deepest enclosing package if any.
                let pkg_name = deepest_enclosing_package(&payload.packages, file_path)
                    .map(|p| p.name.as_str())
                    .unwrap_or("");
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

/// Add every runnable test target of `pkg` (`LibTest`, `Doctest`, `BinTest`, `Test`).
pub fn add_all_pkg_test_targets(pkg: &IndexedPackage, out: &mut BTreeSet<AffectedTarget>) {
    for target in &pkg.targets {
        match target.kind {
            TargetKind::Lib => {
                if target.test {
                    out.insert(AffectedTarget {
                        package: pkg.name.clone(),
                        kind: AffectedTargetKind::Lib,
                        name: target.name.clone(),
                    });
                }
                if target.doctest && target.rust_linkable {
                    out.insert(AffectedTarget {
                        package: pkg.name.clone(),
                        kind: AffectedTargetKind::Doctest,
                        name: target.name.clone(),
                    });
                }
            }
            TargetKind::Bin => {
                if target.test {
                    out.insert(AffectedTarget {
                        package: pkg.name.clone(),
                        kind: AffectedTargetKind::Bin,
                        name: target.name.clone(),
                    });
                }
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
            TargetKind::Bin if target.name == bin_name && target.test => {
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
            TargetKind::Lib if target.test => {
                out.insert(AffectedTarget {
                    package: pkg.name.clone(),
                    kind: AffectedTargetKind::Lib,
                    name: target.name.clone(),
                });
            }
            TargetKind::Bin if target.test => {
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

/// Evaluate exact impact and conservative widening over `diff_entries`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_impact(
    workspace_root: String,
    base_commit: Option<String>,
    base_source: BaseSource,
    current: &BaseIndexPayload,
    diff_base: Option<&BaseIndexPayload>,
    diff_entries: &[DiffEntry],
    worktree_symlinks: &BTreeSet<String>,
    is_files_mode: bool,
    initial_widening: Option<(WideningScope, &'static str)>,
) -> ImpactReport {
    let rev_cur = RevDepGraph::build(current);
    let mut widened = WideningScope::None;
    let mut fallback_reasons: BTreeSet<String> = BTreeSet::new();
    let mut affected_targets: BTreeSet<AffectedTarget> = BTreeSet::new();
    let mut affected_check_targets: BTreeSet<AffectedCheckTarget> = BTreeSet::new();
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

        // Row 2: Lockfiles.
        if p == "Cargo.lock" || p == "xqua.lock" {
            widen(
                WideningScope::Workspace,
                "lockfile_changed",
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

        changed_files.push(ChangedFile {
            path: p.to_string(),
            status: diff_status_str(st).to_string(),
            cfg_test_only,
        });
    }

    let affected_packages: BTreeSet<String> =
        affected_targets.iter().map(|t| t.package.clone()).collect();
    let affected_check_packages: BTreeSet<String> = affected_check_targets
        .iter()
        .map(|t| t.package.clone())
        .collect();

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
        affected_targets: affected_targets.into_iter().collect(),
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
    use crate::parse::parse_rust_bytes;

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
        );
        assert_eq!(r_bs.affected_check_packages, vec!["bs"]);
        assert!(
            r_bs.affected_check_targets
                .iter()
                .any(|t| t.package == "bs" && t.kind == CheckTargetKind::Lib)
        );
    }
}
