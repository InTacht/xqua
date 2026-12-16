//! Python and Go workspace discovery and the public index facade.
//!
//! Parsing, import resolution, search, outline, import graph, and widening sit
//! beside this facade. This module loads `pyproject.toml` and `go.mod` /
//! `go.work` workspaces and exposes entry points the impact join can call
//! without touching Rust or JS payload fields.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use xqua_eco_go::{
    MAX_GO_WORKSPACE_MODULES, load_go_mod, load_go_work, manifest::path_stays_inside,
};
use xqua_eco_python::PyWorkspace;
use xqua_os::{Host, Result};

use crate::model::{join_rel_posix, normalize_fs_path, to_workspace_rel};
pub use crate::{
    go_index::{
        GO_INDEX_SCHEMA, GoImportTarget, GoIndexedFile, GoLayout, GoOutline, GoWorkspaceIndex,
        assign_go_packages, build_go_workspace_index, deepest_go_package, embed_matches,
        embedding_package_names, go_outline, import_graph as go_import_graph, index_module,
        index_work_replaces, is_go_config_path, is_go_native_companion, is_go_path,
        is_testdata_path, packages_affected_by, parse_go_file_bytes, resolve_go_import,
        resolve_stored_go_import, search_go_symbols, symlink_go_file_index,
        test_embedding_package_names, too_large_go_file_index, widen_go_change,
    },
    model::IndexedPyPackage,
    py_index::{
        PY_INDEX_SCHEMA, PyIndexedFile, PyOutline, PyWorkspaceIndex, build_py_workspace_index,
        deepest_py_package, import_graph, infer_py_packages, is_py_path, package_for_path,
        parse_py_file_bytes, py_outline, reindex_py_source, resolve_py_import,
        resolve_stored_py_import, search_py_symbols, symlink_py_file_index,
        too_large_py_file_index, widen_py_change,
    },
};

/// Load workspace Python packages from `pyproject.toml`, or infer them from
/// `.py` / `.pyi` paths when that manifest is absent.
pub fn discover_py_packages(
    host: &Host<'_>,
    ws_root: &Path,
    py_files: &BTreeSet<String>,
) -> Result<Vec<IndexedPyPackage>> {
    let manifest = ws_root.join("pyproject.toml");
    if host.fs.metadata(&manifest).is_err() {
        return Ok(infer_py_packages(py_files));
    }
    let ws = PyWorkspace::load(host, &manifest)?;
    let mut docs = Vec::new();
    docs.push(&ws.root_manifest);
    docs.extend(ws.members.iter());

    let mut known = BTreeSet::new();
    for doc in &docs {
        if let Some(name) = &doc.name {
            known.insert(name.as_str().to_string());
        }
    }

    let mut packages = Vec::new();
    for doc in docs {
        let Some(name) = &doc.name else {
            continue;
        };
        let Some(parent) = doc.path.parent() else {
            continue;
        };
        let Some(dir) = to_workspace_rel(ws_root, parent) else {
            continue;
        };
        let Some(manifest_path) = to_workspace_rel(ws_root, &doc.path) else {
            continue;
        };
        let mut local_deps = Vec::new();
        push_known_deps(&doc.dependencies, &known, &mut local_deps);
        for group in doc.optional_dependencies.values() {
            push_known_deps(group, &known, &mut local_deps);
        }
        for group in doc.dependency_groups.values() {
            push_known_deps(group, &known, &mut local_deps);
        }
        local_deps.sort();
        local_deps.dedup();
        packages.push(IndexedPyPackage {
            name: name.as_str().to_string(),
            import_name: name.as_str().replace('-', "_"),
            dir,
            manifest_path,
            src_root: String::new(),
            local_deps,
            owned_files: Vec::new(),
            test_files: Vec::new(),
            conservative_wide: false,
            wide_reasons: Vec::new(),
        });
    }
    packages.sort_by(|a, b| {
        a.dir
            .cmp(&b.dir)
            .then(a.name.cmp(&b.name))
            .then(a.import_name.cmp(&b.import_name))
    });
    packages.dedup_by(|a, b| a.dir == b.dir && a.name == b.name);
    Ok(packages)
}

/// Discover packages, then parse `sources` into a deterministic Python index.
pub fn index_python_sources(
    host: &Host<'_>,
    ws_root: &Path,
    sources: &BTreeMap<String, Vec<u8>>,
    max_file_bytes: u64,
) -> Result<PyWorkspaceIndex> {
    let py_files = sources
        .keys()
        .filter(|path| is_py_path(path))
        .cloned()
        .collect();
    let packages = discover_py_packages(host, ws_root, &py_files)?;
    Ok(build_py_workspace_index(packages, sources, max_file_bytes))
}

/// Load `go.work` modules, or every non-vendor `go.mod` when no workspace file exists.
pub fn discover_go_layout(
    host: &Host<'_>,
    ws_root: &Path,
    go_files: &BTreeSet<String>,
) -> GoLayout {
    let mut layout = GoLayout::default();
    let work_path = ws_root.join("go.work");
    let has_work = host.fs.metadata(&work_path).is_ok();
    let has_root_mod = host.fs.metadata(&ws_root.join("go.mod")).is_ok();
    if !has_work && !has_root_mod && go_files.is_empty() {
        return layout;
    }
    if has_work {
        match load_go_work(host, &work_path) {
            Ok(work) => {
                layout.work_replaces = index_work_replaces(&work);
                for raw in &work.uses {
                    match use_dir(raw) {
                        Some(dir) => push_module(host, ws_root, &dir, &mut layout),
                        None => layout.errors.push(format!(
                            "go.mod_invalid: go.work use path {raw:?} escapes the workspace"
                        )),
                    }
                }
                return layout;
            }
            Err(err) => layout.errors.push(format!("{}: {}", err.code, err.message)),
        }
    }
    for dir in scan_module_dirs(host, ws_root) {
        push_module(host, ws_root, &dir, &mut layout);
    }
    layout
}

/// Discover Go modules, then parse `sources` into a deterministic Go index.
pub fn index_go_sources(
    host: &Host<'_>,
    ws_root: &Path,
    sources: &BTreeMap<String, Vec<u8>>,
    max_file_bytes: u64,
) -> GoWorkspaceIndex {
    let go_files = sources
        .keys()
        .filter(|path| is_go_path(path))
        .cloned()
        .collect();
    let layout = discover_go_layout(host, ws_root, &go_files);
    build_go_workspace_index(
        layout.modules,
        layout.work_replaces,
        sources,
        max_file_bytes,
    )
}

fn push_module(host: &Host<'_>, ws_root: &Path, dir: &str, layout: &mut GoLayout) {
    if layout.modules.len() >= MAX_GO_WORKSPACE_MODULES {
        layout
            .errors
            .push("go.mod_invalid: workspace module list exceeds the module cap".to_string());
        return;
    }
    let manifest_rel = if dir == "." {
        "go.mod".to_string()
    } else {
        format!("{dir}/go.mod")
    };
    let abs = ws_root.join(&manifest_rel);
    match load_go_mod(host, &abs) {
        Ok(parsed) => layout
            .modules
            .push(index_module(dir, &manifest_rel, &parsed)),
        Err(err) => layout.errors.push(format!("{}: {}", err.code, err.message)),
    }
}

fn use_dir(raw: &str) -> Option<String> {
    if !path_stays_inside(".", raw) {
        return None;
    }
    match join_rel_posix(".", raw) {
        Some(dir) if dir.is_empty() => Some(".".to_string()),
        Some(dir) => Some(dir),
        None => None,
    }
}

fn scan_module_dirs(host: &Host<'_>, ws_root: &Path) -> Vec<String> {
    let mut found = BTreeSet::new();
    let mut stack = vec![ws_root.to_path_buf()];
    let mut seen = BTreeSet::new();
    while let Some(dir) = stack.pop() {
        let key = host.fs.canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !seen.insert(key) {
            continue;
        }
        let Ok(entries) = host.fs.read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            if skipped_dir_name(&entry.name) {
                continue;
            }
            let path = dir.join(&entry.name);
            if is_symlink(host, &path) {
                continue;
            }
            if entry.is_dir {
                stack.push(path);
                continue;
            }
            if entry.name == "go.mod"
                && let Some(rel) = module_dir_rel(ws_root, &dir)
            {
                found.insert(rel);
            }
        }
    }
    found.into_iter().collect()
}

fn module_dir_rel(ws_root: &Path, dir: &Path) -> Option<String> {
    let rel = to_workspace_rel(ws_root, dir)?;
    if rel.is_empty() {
        Some(".".to_string())
    } else {
        Some(rel)
    }
}

fn skipped_dir_name(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "vendor"
            | "node_modules"
            | "target"
            | "testdata"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
    )
}

fn is_symlink(host: &Host<'_>, abs: &Path) -> bool {
    if host.fs.metadata(abs).is_err() {
        return false;
    }
    let Ok(canon_file) = host.fs.canonicalize(abs) else {
        return true;
    };
    let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) else {
        return false;
    };
    let Ok(canon_parent) = host.fs.canonicalize(parent) else {
        return false;
    };
    normalize_fs_path(&canon_file) != normalize_fs_path(&canon_parent.join(name))
}

fn push_known_deps(
    deps: &[xqua_eco_python::PyRequirement],
    known: &BTreeSet<String>,
    out: &mut Vec<String>,
) {
    for dep in deps {
        if known.contains(dep.name.as_str()) {
            out.push(dep.name.as_str().to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn schema_epoch_is_five() {
        assert_eq!(crate::model::INDEX_SCHEMA, 5);
        assert_eq!(super::GO_INDEX_SCHEMA, 5);
        assert_eq!(super::PY_INDEX_SCHEMA, 4);
    }
}
