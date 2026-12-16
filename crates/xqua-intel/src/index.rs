//! Python workspace discovery and the public index facade.
//!
//! Parsing, import resolution, search, outline, import graph, and widening sit
//! beside this facade. This module loads `pyproject.toml` workspaces and exposes
//! one entry point the impact join can call without touching Rust or JS payload
//! fields.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use xqua_eco_python::PyWorkspace;
use xqua_os::{Host, Result};

use crate::model::to_workspace_rel;
pub use crate::{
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
    fn python_schema_epoch_is_four() {
        assert_eq!(crate::model::INDEX_SCHEMA, 4);
        assert_eq!(super::PY_INDEX_SCHEMA, 4);
    }
}
