//! Python adapter mapping [`xqua_eco_python::syntax`] outlines into file indexes,
//! then resolving relative and absolute imports for search, outline, and impact.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use xqua_cas::hash::{hash_bytes, hex_encode, hex_trunc};
use xqua_eco_python::{PyImport, PyParseStatus, PySymbolKind, is_py_test_file, parse_py_bytes};

use crate::model::{
    DOMAIN_INTEL_FILE, FileIndex, FileSymbol, IndexedPyPackage, Language, ParseStatus,
    ParsedTestFn, SymbolEntry, SymbolKind, SymbolQuery, SymbolsReport, Visibility, WideningScope,
    join_rel_posix, parent_rel_posix,
};

/// Python intel schema epoch. Join assigns `model::INDEX_SCHEMA` to this value.
pub const PY_INDEX_SCHEMA: u32 = 4;

const ROOT_CONFIGS: &[&str] = &[
    "pyproject.toml",
    "uv.lock",
    "pylock.toml",
    "pytest.ini",
    "ruff.toml",
    "pyrightconfig.json",
    "mypy.ini",
    "xqua.lock",
];

/// One indexed `.py` or `.pyi` file plus the imports needed for resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyIndexedFile {
    pub file: FileIndex,
    pub imports: Vec<PyImport>,
}

/// Outline returned for one Python file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyOutline {
    pub path: String,
    pub symbols: Vec<FileSymbol>,
    pub imports: Vec<PyImport>,
    pub has_dynamic_import: bool,
    pub parse_status: ParseStatus,
}

/// In-memory Python index. Not yet stored on `BaseIndexPayload`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyWorkspaceIndex {
    pub packages: Vec<IndexedPyPackage>,
    pub files: BTreeMap<String, PyIndexedFile>,
    pub edges: Vec<(String, String)>,
    pub importers: BTreeMap<String, BTreeSet<String>>,
    pub unresolved_files: BTreeSet<String>,
}

/// True for workspace-relative `.py` and `.pyi` paths outside tool caches.
pub fn is_py_path(rel_path: &str) -> bool {
    if rel_path.split('/').any(|part| {
        matches!(
            part,
            "__pycache__" | ".venv" | "venv" | ".pytest_cache" | ".mypy_cache" | ".ruff_cache"
        )
    }) {
        return false;
    }
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".py") || lower.ends_with(".pyi")
}

/// Build a Python [`FileIndex`] for a symlink without parsing the target.
pub fn symlink_py_file_index(rel_path: &str, content_bytes: &[u8]) -> PyIndexedFile {
    debug_assert!(is_py_path(rel_path));
    PyIndexedFile {
        file: blank_file(
            hex_encode(&hash_bytes(DOMAIN_INTEL_FILE, content_bytes)),
            ParseStatus::Symlink,
        ),
        imports: Vec::new(),
    }
}

/// Build a Python [`FileIndex`] for an oversized file without parsing it.
pub fn too_large_py_file_index(rel_path: &str, content_bytes: &[u8]) -> PyIndexedFile {
    debug_assert!(is_py_path(rel_path));
    PyIndexedFile {
        file: blank_file(
            hex_encode(&hash_bytes(DOMAIN_INTEL_FILE, content_bytes)),
            ParseStatus::TooLarge,
        ),
        imports: Vec::new(),
    }
}

/// Parse one workspace-relative `.py` or `.pyi` file.
pub fn parse_py_file_bytes(rel_path: &str, bytes: &[u8], max_file_bytes: u64) -> PyIndexedFile {
    let content_hash = hex_encode(&hash_bytes(DOMAIN_INTEL_FILE, bytes));
    if bytes.len() as u64 > max_file_bytes {
        return PyIndexedFile {
            file: blank_file(content_hash, ParseStatus::TooLarge),
            imports: Vec::new(),
        };
    }
    let outline = parse_py_bytes(bytes);
    let parse_status = match outline.status {
        PyParseStatus::Ok => ParseStatus::Ok,
        PyParseStatus::SyntaxError => ParseStatus::SyntaxError,
        PyParseStatus::NonUtf8 => ParseStatus::NonUtf8,
    };
    if parse_status != ParseStatus::Ok {
        let mut file = blank_file(content_hash, parse_status);
        file.has_dynamic_import = outline.has_dynamic_import;
        file.non_test_hash = Some(outline.non_test_hash);
        return PyIndexedFile {
            file,
            imports: Vec::new(),
        };
    }

    let is_test = is_py_test_file(Path::new(rel_path));
    let mut symbols = Vec::new();
    let mut test_fns = Vec::new();
    for sym in &outline.symbols {
        let kind = map_kind(sym.kind);
        let is_test_fn = is_test && kind == SymbolKind::Fn && sym.name.starts_with("test_");
        let token_hash = hex_trunc(
            &hash_bytes(
                DOMAIN_INTEL_FILE,
                format!("{}:{}:{}", kind.as_str(), sym.name, sym.line).as_bytes(),
            ),
            8,
        );
        symbols.push(FileSymbol {
            qualified_name: sym.name.clone(),
            name: sym.name.clone(),
            kind,
            visibility: visibility_of(&sym.name),
            start_line: sym.line,
            end_line: sym.line,
            is_test,
            is_test_fn,
            token_hash,
            sig_end_line: sym.line,
            refs: Vec::new(),
        });
        if is_test_fn {
            test_fns.push(ParsedTestFn {
                path: sym.name.clone(),
                line: sym.line,
            });
        }
    }
    symbols.sort();
    test_fns.sort();

    let mut imports = outline.imports;
    imports.sort_by(|a, b| {
        a.module
            .cmp(&b.module)
            .then(a.relative.cmp(&b.relative))
            .then(a.line.cmp(&b.line))
            .then(a.names.cmp(&b.names))
    });
    let mut js_imports = BTreeSet::new();
    for imp in &imports {
        if imp.relative > 0 {
            js_imports.insert(format!("pyrel:{}:{}", imp.relative, imp.module));
            for name in &imp.names {
                js_imports.insert(format!("pyname:{}:{}:{name}", imp.relative, imp.module));
            }
        } else if !imp.module.is_empty() {
            js_imports.insert(imp.module.clone());
            for name in &imp.names {
                js_imports.insert(format!("{}.{name}", imp.module));
            }
        }
    }

    let mut file = blank_file(content_hash, ParseStatus::Ok);
    file.symbols = symbols;
    file.non_test_hash = Some(outline.non_test_hash);
    file.test_fns = test_fns;
    file.js_imports = js_imports.into_iter().collect();
    file.has_dynamic_import = outline.has_dynamic_import;
    PyIndexedFile { file, imports }
}

/// Resolve one import to existing workspace files, in deterministic order.
///
/// Relative level 1 stays in the file's package directory, including when the
/// file is `__init__.py`. Further dots walk parents. Absolute imports match the
/// longest workspace `import_name`, with `src/` layout and PEP 420 namespaces.
pub fn resolve_py_import(
    packages: &[IndexedPyPackage],
    files: &BTreeSet<String>,
    from_file: &str,
    module: &str,
    names: &[String],
    relative: u32,
) -> Vec<String> {
    let relative = effective_relative(module, relative);
    let mut hits = Vec::new();
    if relative > 0 {
        let Some(anchor) = walk_up(&package_dir(from_file), relative - 1) else {
            return Vec::new();
        };
        let base_mod = module.trim_start_matches('.');
        if base_mod.is_empty() {
            if names.is_empty() {
                hits.extend(module_files(files, &anchor));
            }
            for name in names {
                hits.extend(resolve_dotted(files, &anchor, name));
            }
        } else {
            hits.extend(resolve_dotted(files, &anchor, base_mod));
            for name in names {
                let sub = format!("{base_mod}.{name}");
                let sub_hits = resolve_dotted(files, &anchor, &sub);
                if !sub_hits.is_empty() {
                    hits.extend(sub_hits);
                }
            }
        }
    } else if !module.is_empty() {
        hits.extend(resolve_against(packages, files, module));
        for name in names {
            let sub = format!("{module}.{name}");
            let sub_hits = resolve_against(packages, files, &sub);
            if !sub_hits.is_empty() {
                hits.extend(sub_hits);
            }
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

/// Resolve one stored import token written into [`FileIndex::js_imports`].
///
/// Absolute modules are stored as the module text. Relative imports use
/// `pyrel:<dots>:<module>` and `pyname:<dots>:<module>:<name>`.
pub fn resolve_stored_py_import(
    packages: &[IndexedPyPackage],
    files: &BTreeSet<String>,
    from_file: &str,
    spec: &str,
) -> Vec<String> {
    if let Some(rest) = spec.strip_prefix("pyname:") {
        let mut parts = rest.splitn(3, ':');
        let relative = parts.next().and_then(|raw| raw.parse().ok()).unwrap_or(0);
        let module = parts.next().unwrap_or("");
        let name = parts.next().unwrap_or("");
        if name.is_empty() {
            return Vec::new();
        }
        return resolve_py_import(
            packages,
            files,
            from_file,
            module,
            &[name.to_string()],
            relative,
        );
    }
    if let Some(rest) = spec.strip_prefix("pyrel:") {
        let mut parts = rest.splitn(2, ':');
        let relative = parts.next().and_then(|raw| raw.parse().ok()).unwrap_or(0);
        let module = parts.next().unwrap_or("");
        return resolve_py_import(packages, files, from_file, module, &[], relative);
    }
    resolve_py_import(packages, files, from_file, spec, &[], 0)
}

/// Deepest package whose directory contains `path`.
pub fn deepest_py_package<'a>(
    packages: &'a [IndexedPyPackage],
    path: &str,
) -> Option<&'a IndexedPyPackage> {
    packages
        .iter()
        .filter(|pkg| path_inside(path, &pkg.dir))
        .max_by(|a, b| {
            dir_len(&a.dir)
                .cmp(&dir_len(&b.dir))
                .then(b.name.cmp(&a.name))
        })
}

/// Infer packages from `src/<name>/` layouts, else top-level packages.
pub fn infer_py_packages(paths: &BTreeSet<String>) -> Vec<IndexedPyPackage> {
    let mut found: BTreeMap<(String, String), IndexedPyPackage> = BTreeMap::new();
    for path in paths {
        if !is_py_path(path) {
            continue;
        }
        if let Some((dir, import_name)) = src_layout_owner(path) {
            found
                .entry((dir.clone(), import_name.clone()))
                .or_insert_with(|| blank_pkg(&import_name, &dir, "src"));
        }
    }
    if !found.is_empty() {
        return found.into_values().collect();
    }
    let mut tops = BTreeSet::new();
    for path in paths {
        if !is_py_path(path) {
            continue;
        }
        let Some((top, _)) = path.split_once('/') else {
            let stem = strip_py_suffix(path);
            if !stem.is_empty() {
                tops.insert(stem.to_string());
            }
            continue;
        };
        if paths.contains(&format!("{top}/__init__.py"))
            || paths.contains(&format!("{top}/__init__.pyi"))
        {
            tops.insert(top.to_string());
        }
    }
    tops.into_iter()
        .map(|name| blank_pkg(&name, ".", ""))
        .collect()
}

/// Parse `sources` and resolve imports. Empty `packages` are inferred.
pub fn build_py_workspace_index(
    mut packages: Vec<IndexedPyPackage>,
    sources: &BTreeMap<String, Vec<u8>>,
    max_file_bytes: u64,
) -> PyWorkspaceIndex {
    if packages.is_empty() {
        let paths = sources.keys().cloned().collect();
        packages = infer_py_packages(&paths);
    }
    let mut files = BTreeMap::new();
    for (path, bytes) in sources {
        if is_py_path(path) {
            files.insert(
                path.clone(),
                parse_py_file_bytes(path, bytes, max_file_bytes),
            );
        }
    }
    let mut index = PyWorkspaceIndex {
        packages,
        files,
        edges: Vec::new(),
        importers: BTreeMap::new(),
        unresolved_files: BTreeSet::new(),
    };
    refresh_py_index(&mut index);
    index
}

/// Re-parse one file and rebuild edges. Other files keep their content hashes.
pub fn reindex_py_source(
    index: &mut PyWorkspaceIndex,
    path: &str,
    bytes: &[u8],
    max_file_bytes: u64,
) {
    if !is_py_path(path) {
        return;
    }
    index.files.insert(
        path.to_string(),
        parse_py_file_bytes(path, bytes, max_file_bytes),
    );
    refresh_py_index(index);
}

/// Case-insensitive symbol search over the Python index.
pub fn search_py_symbols(index: &PyWorkspaceIndex, query: &SymbolQuery) -> SymbolsReport {
    let paths: BTreeSet<String> = index.files.keys().cloned().collect();
    let query_lower = query.query.as_deref().map(str::to_ascii_lowercase);
    let file_filter = query
        .file
        .as_deref()
        .map(|raw| raw.replace('\\', "/").trim_start_matches("./").to_string());
    let mut matched = BTreeSet::new();
    for (path, indexed) in &index.files {
        if indexed.file.parse_status != ParseStatus::Ok {
            continue;
        }
        if let Some(filter) = &file_filter
            && path != filter
            && !path.starts_with(&format!("{filter}/"))
        {
            continue;
        }
        let module = module_name(index, &paths, path);
        let mut owners = owner_names(index, &paths, path);
        if owners.is_empty() {
            owners.push(String::new());
        }
        for owner in owners {
            if !query.packages.is_empty() && !query.packages.iter().any(|pkg| pkg == &owner) {
                continue;
            }
            for sym in &indexed.file.symbols {
                if query.public_only && sym.visibility != Visibility::Public {
                    continue;
                }
                if !query.kinds.is_empty() && !query.kinds.contains(&sym.kind) {
                    continue;
                }
                let qualified = qualify(&module, &sym.name);
                if let Some(needle) = &query_lower {
                    let hit = sym.name.to_ascii_lowercase().contains(needle)
                        || qualified.to_ascii_lowercase().contains(needle);
                    if !hit {
                        continue;
                    }
                }
                matched.insert(SymbolEntry {
                    package: owner.clone(),
                    qualified_name: qualified,
                    name: sym.name.clone(),
                    kind: sym.kind,
                    visibility: sym.visibility,
                    file: path.clone(),
                    start_line: sym.start_line,
                    end_line: sym.end_line,
                    is_test: sym.is_test,
                    is_test_fn: sym.is_test_fn,
                    source: "base".to_string(),
                });
            }
        }
    }
    let total_matched = matched.len();
    let truncated = total_matched > query.limit;
    let symbols = matched.into_iter().take(query.limit).collect();
    SymbolsReport {
        base_commit: None,
        overlay_files: 0,
        total_matched,
        truncated,
        symbols,
    }
}

/// Symbols and imports for one indexed file.
pub fn py_outline(index: &PyWorkspaceIndex, path: &str) -> Option<PyOutline> {
    let indexed = index.files.get(path)?;
    let paths: BTreeSet<String> = index.files.keys().cloned().collect();
    let module = module_name(index, &paths, path);
    let mut symbols = indexed.file.symbols.clone();
    for sym in &mut symbols {
        sym.qualified_name = qualify(&module, &sym.name);
    }
    symbols.sort();
    Some(PyOutline {
        path: path.to_string(),
        symbols,
        imports: indexed.imports.clone(),
        has_dynamic_import: indexed.file.has_dynamic_import,
        parse_status: indexed.file.parse_status,
    })
}

/// Deterministic `(importer, imported)` edges.
pub fn import_graph(index: &PyWorkspaceIndex) -> &[(String, String)] {
    &index.edges
}

/// Deepest package whose directory contains `path`.
pub fn package_for_path<'a>(
    index: &'a PyWorkspaceIndex,
    path: &str,
) -> Option<&'a IndexedPyPackage> {
    index
        .packages
        .iter()
        .filter(|pkg| path_inside(path, &pkg.dir))
        .max_by_key(|pkg| dir_len(&pkg.dir))
}

/// Widening for one changed path.
///
/// Dynamic imports and root config/lockfiles widen to the workspace.
/// `conftest.py`, nested manifests, unresolved workspace imports, and parse
/// failures widen to the package.
pub fn widen_py_change(
    index: &PyWorkspaceIndex,
    path: &str,
) -> Option<(WideningScope, &'static str)> {
    let path = path.trim_start_matches("./");
    if let Some(indexed) = index.files.get(path)
        && indexed.file.has_dynamic_import
    {
        return Some((WideningScope::Workspace, "dynamic_import"));
    }
    if let Some(indexed) = index.files.get(path)
        && let Some(reason) = status_reason(indexed.file.parse_status)
    {
        return Some((WideningScope::Package, reason));
    }
    if index.unresolved_files.contains(path) {
        return Some((WideningScope::Package, "unresolved_import"));
    }
    let name = base_name(path);
    if is_config_name(name) {
        let scope = if parent_rel_posix(path).is_empty() {
            WideningScope::Workspace
        } else {
            WideningScope::Package
        };
        return Some((scope, "py_config"));
    }
    if name == "conftest.py" {
        return Some((WideningScope::Package, "conftest"));
    }
    None
}

fn refresh_py_index(index: &mut PyWorkspaceIndex) {
    let paths: BTreeSet<String> = index.files.keys().cloned().collect();
    for pkg in &mut index.packages {
        if pkg.src_root.is_empty() {
            pkg.src_root = detect_src_root(&pkg.dir, &pkg.import_name, &paths);
        }
        pkg.local_deps.sort();
        pkg.local_deps.dedup();
    }
    let mut owned = vec![BTreeSet::new(); index.packages.len()];
    for path in &paths {
        let source: Vec<usize> = index
            .packages
            .iter()
            .enumerate()
            .filter(|(_, pkg)| owns_source(pkg, path, &paths))
            .map(|(idx, _)| idx)
            .collect();
        if !source.is_empty() {
            for idx in source {
                owned[idx].insert(path.clone());
            }
            continue;
        }
        if let Some(idx) = deepest_package_idx(&index.packages, path) {
            owned[idx].insert(path.clone());
        }
    }
    for (pkg, files) in index.packages.iter_mut().zip(owned) {
        pkg.owned_files = files.into_iter().collect();
        pkg.test_files = pkg
            .owned_files
            .iter()
            .filter(|path| is_py_test_file(Path::new(path)))
            .cloned()
            .collect();
    }

    let packages = index.packages.clone();
    let mut edges = BTreeSet::new();
    let mut importers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut unresolved = BTreeSet::new();
    for (path, indexed) in &index.files {
        if indexed.file.parse_status != ParseStatus::Ok {
            continue;
        }
        let mut missed = false;
        for imp in &indexed.imports {
            let hits = resolve_py_import(
                &packages,
                &paths,
                path,
                &imp.module,
                &imp.names,
                imp.relative,
            );
            if hits.is_empty() && import_expected(&packages, imp) {
                missed = true;
            }
            for hit in hits {
                if &hit == path {
                    continue;
                }
                importers
                    .entry(hit.clone())
                    .or_default()
                    .insert(path.clone());
                edges.insert((path.clone(), hit));
            }
        }
        if missed {
            unresolved.insert(path.clone());
        }
    }
    index.edges = edges.into_iter().collect();
    index.importers = importers;
    index.unresolved_files = unresolved;

    let mut reason_sets = Vec::new();
    for pkg in &index.packages {
        let mut reasons = BTreeSet::new();
        for file in &pkg.owned_files {
            if index.unresolved_files.contains(file) {
                reasons.insert("unresolved_import".to_string());
            }
            let Some(indexed) = index.files.get(file) else {
                continue;
            };
            if indexed.file.has_dynamic_import {
                reasons.insert("dynamic_import".to_string());
            }
            if let Some(reason) = status_reason(indexed.file.parse_status) {
                reasons.insert(reason.to_string());
            }
        }
        reason_sets.push(reasons);
    }
    for (pkg, reasons) in index.packages.iter_mut().zip(reason_sets) {
        pkg.conservative_wide = !reasons.is_empty();
        pkg.wide_reasons = reasons.into_iter().collect();
    }
    index.packages.sort_by(|a, b| {
        a.dir
            .cmp(&b.dir)
            .then(a.name.cmp(&b.name))
            .then(a.import_name.cmp(&b.import_name))
    });
}

fn blank_file(content_hash: String, parse_status: ParseStatus) -> FileIndex {
    FileIndex {
        content_hash,
        parse_status,
        symbols: Vec::new(),
        mod_decls: Vec::new(),
        static_includes: Vec::new(),
        has_dynamic_include: false,
        non_test_hash: None,
        test_fns: Vec::new(),
        has_dynamic_tests: false,
        has_doc_blocks: false,
        has_dynamic_doctests: false,
        doc_test_candidates: Vec::new(),
        language: Language::Python,
        js_imports: Vec::new(),
        has_dynamic_import: false,
    }
}

fn blank_pkg(import_name: &str, dir: &str, src_root: &str) -> IndexedPyPackage {
    let manifest_path = if dir.is_empty() || dir == "." {
        "pyproject.toml".to_string()
    } else {
        format!("{dir}/pyproject.toml")
    };
    IndexedPyPackage {
        name: import_name.to_string(),
        import_name: import_name.to_string(),
        dir: if dir.is_empty() {
            ".".to_string()
        } else {
            dir.to_string()
        },
        manifest_path,
        src_root: src_root.to_string(),
        local_deps: Vec::new(),
        owned_files: Vec::new(),
        test_files: Vec::new(),
        conservative_wide: false,
        wide_reasons: Vec::new(),
    }
}

fn map_kind(kind: PySymbolKind) -> SymbolKind {
    match kind {
        PySymbolKind::Function | PySymbolKind::AsyncFunction => SymbolKind::Fn,
        PySymbolKind::Class => SymbolKind::Class,
        PySymbolKind::Constant => SymbolKind::Const,
    }
}

fn visibility_of(name: &str) -> Visibility {
    if name.starts_with('_') && !name.starts_with("__") {
        Visibility::Private
    } else {
        Visibility::Public
    }
}

fn qualify(module: &str, name: &str) -> String {
    if module.is_empty() {
        name.to_string()
    } else {
        format!("{module}.{name}")
    }
}

fn strip_py_suffix(path: &str) -> &str {
    path.strip_suffix(".pyi")
        .or_else(|| path.strip_suffix(".py"))
        .unwrap_or(path)
}

fn to_module(rel: &str) -> String {
    let stem = strip_py_suffix(rel);
    let stem = stem.strip_suffix("/__init__").unwrap_or(stem);
    if stem == "__init__" {
        String::new()
    } else {
        stem.replace('/', ".")
    }
}

fn module_name(index: &PyWorkspaceIndex, paths: &BTreeSet<String>, path: &str) -> String {
    let base = owner_pkg(index, paths, path)
        .map(|pkg| resolve_base(pkg, paths))
        .unwrap_or_else(|| ".".to_string());
    let rel = if base.is_empty() || base == "." {
        path
    } else {
        path.strip_prefix(&format!("{base}/")).unwrap_or(path)
    };
    to_module(rel)
}

fn owner_names(index: &PyWorkspaceIndex, paths: &BTreeSet<String>, path: &str) -> Vec<String> {
    let mut names: Vec<String> = index
        .packages
        .iter()
        .filter(|pkg| owns_source(pkg, path, paths))
        .map(|pkg| pkg.import_name.clone())
        .collect();
    if names.is_empty()
        && let Some(pkg) = package_for_path(index, path)
    {
        names.push(pkg.import_name.clone());
    }
    names.sort();
    names.dedup();
    names
}

fn owner_pkg<'a>(
    index: &'a PyWorkspaceIndex,
    paths: &BTreeSet<String>,
    path: &str,
) -> Option<&'a IndexedPyPackage> {
    index
        .packages
        .iter()
        .filter(|pkg| owns_source(pkg, path, paths))
        .max_by_key(|pkg| dir_len(&pkg.dir))
        .or_else(|| package_for_path(index, path))
}

fn effective_relative(module: &str, relative: u32) -> u32 {
    if relative > 0 {
        return relative;
    }
    module.chars().take_while(|ch| *ch == '.').count() as u32
}

fn package_dir(path: &str) -> String {
    let parent = parent_rel_posix(path);
    if parent.is_empty() {
        ".".to_string()
    } else {
        parent.to_string()
    }
}

fn walk_up(dir: &str, steps: u32) -> Option<String> {
    let mut cur = if dir == "." {
        String::new()
    } else {
        dir.to_string()
    };
    for _ in 0..steps {
        if cur.is_empty() {
            return None;
        }
        cur = parent_rel_posix(&cur).to_string();
    }
    Some(if cur.is_empty() { ".".to_string() } else { cur })
}

fn resolve_against(
    packages: &[IndexedPyPackage],
    files: &BTreeSet<String>,
    dotted: &str,
) -> Vec<String> {
    let Some(pkg) = best_pkg(packages, dotted) else {
        return Vec::new();
    };
    let base = resolve_base(pkg, files);
    resolve_dotted(files, &base, dotted)
}

fn best_pkg<'a>(packages: &'a [IndexedPyPackage], dotted: &str) -> Option<&'a IndexedPyPackage> {
    packages
        .iter()
        .filter(|pkg| {
            !pkg.import_name.is_empty()
                && (dotted == pkg.import_name
                    || dotted.starts_with(&format!("{}.", pkg.import_name)))
        })
        .max_by(|a, b| {
            a.import_name
                .len()
                .cmp(&b.import_name.len())
                .then(dir_len(&a.dir).cmp(&dir_len(&b.dir)))
        })
}

fn resolve_base(pkg: &IndexedPyPackage, files: &BTreeSet<String>) -> String {
    let dir = if pkg.dir.is_empty() {
        "."
    } else {
        pkg.dir.as_str()
    };
    if !pkg.src_root.is_empty() {
        return join_rel_posix(dir, &pkg.src_root).unwrap_or_else(|| dir.to_string());
    }
    let (init, init_i) = if dir == "." {
        ("__init__.py".to_string(), "__init__.pyi".to_string())
    } else {
        (format!("{dir}/__init__.py"), format!("{dir}/__init__.pyi"))
    };
    let folder = if dir == "." {
        ""
    } else {
        dir.rsplit('/').next().unwrap_or("")
    };
    if !folder.is_empty()
        && folder == pkg.import_name
        && (files.contains(&init) || files.contains(&init_i))
    {
        let parent = parent_rel_posix(dir);
        if parent.is_empty() {
            ".".to_string()
        } else {
            parent.to_string()
        }
    } else {
        dir.to_string()
    }
}

fn resolve_dotted(files: &BTreeSet<String>, base: &str, dotted: &str) -> Vec<String> {
    if dotted.is_empty() {
        return module_files(files, base);
    }
    let rel = dotted.replace('.', "/");
    let Some(joined) = join_rel_posix(base, &rel) else {
        return Vec::new();
    };
    module_files(files, &joined)
}

fn module_files(files: &BTreeSet<String>, path: &str) -> Vec<String> {
    if path.is_empty() || path == "." {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for ext in [".py", ".pyi"] {
        let cand = format!("{path}{ext}");
        if files.contains(&cand) {
            hits.push(cand);
        }
    }
    for init in ["__init__.py", "__init__.pyi"] {
        if let Some(cand) = join_rel_posix(path, init)
            && files.contains(&cand)
        {
            hits.push(cand);
        }
    }
    if !hits.is_empty() {
        hits.sort();
        hits.dedup();
        return hits;
    }
    namespace_children(files, path)
}

fn namespace_children(files: &BTreeSet<String>, path: &str) -> Vec<String> {
    let prefix = format!("{path}/");
    let mut hits = Vec::new();
    for file in files {
        let Some(rest) = file.strip_prefix(&prefix) else {
            continue;
        };
        if let Some((_, tail)) = rest.split_once('/') {
            if tail == "__init__.py" || tail == "__init__.pyi" {
                hits.push(file.clone());
            }
        } else if is_py_path(rest) {
            hits.push(file.clone());
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

fn import_expected(packages: &[IndexedPyPackage], imp: &PyImport) -> bool {
    if effective_relative(&imp.module, imp.relative) > 0 {
        return true;
    }
    let module = imp.module.trim();
    if module.is_empty() {
        return false;
    }
    if best_pkg(packages, module).is_some() {
        return true;
    }
    imp.names.iter().any(|name| {
        let dotted = format!("{module}.{name}");
        best_pkg(packages, &dotted).is_some()
    })
}

fn detect_src_root(dir: &str, import_name: &str, files: &BTreeSet<String>) -> String {
    if import_name.is_empty() {
        return String::new();
    }
    let prefix = if dir.is_empty() || dir == "." {
        String::new()
    } else {
        format!("{dir}/")
    };
    let src_dir = format!("{prefix}src/{import_name}/");
    let src_mod = format!("{prefix}src/{import_name}.py");
    let src_mod_i = format!("{prefix}src/{import_name}.pyi");
    if files
        .iter()
        .any(|path| path.starts_with(&src_dir) || path == &src_mod || path == &src_mod_i)
    {
        "src".to_string()
    } else {
        String::new()
    }
}

fn src_layout_owner(path: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = path.split('/').collect();
    let src_at = parts.iter().position(|part| *part == "src")?;
    if src_at + 1 >= parts.len() {
        return None;
    }
    let import_name = strip_py_suffix(parts[src_at + 1]);
    if import_name.is_empty() {
        return None;
    }
    let dir = if src_at == 0 {
        ".".to_string()
    } else {
        parts[..src_at].join("/")
    };
    Some((dir, import_name.to_string()))
}

fn import_root(pkg: &IndexedPyPackage, files: &BTreeSet<String>) -> Option<String> {
    if pkg.import_name.is_empty() {
        return None;
    }
    join_rel_posix(&resolve_base(pkg, files), &pkg.import_name)
}

fn owns_source(pkg: &IndexedPyPackage, path: &str, files: &BTreeSet<String>) -> bool {
    let Some(root) = import_root(pkg, files) else {
        return false;
    };
    path == format!("{root}.py")
        || path == format!("{root}.pyi")
        || path.starts_with(&format!("{root}/"))
}

fn path_inside(path: &str, dir: &str) -> bool {
    if dir.is_empty() || dir == "." {
        !path.starts_with('/') && !path.starts_with("../")
    } else {
        path == dir || path.starts_with(&format!("{dir}/"))
    }
}

fn dir_len(dir: &str) -> usize {
    if dir.is_empty() || dir == "." {
        0
    } else {
        dir.len() + 1
    }
}

fn deepest_package_idx(packages: &[IndexedPyPackage], path: &str) -> Option<usize> {
    packages
        .iter()
        .enumerate()
        .filter(|(_, pkg)| path_inside(path, &pkg.dir))
        .max_by_key(|(_, pkg)| dir_len(&pkg.dir))
        .map(|(idx, _)| idx)
}

fn status_reason(status: ParseStatus) -> Option<&'static str> {
    match status {
        ParseStatus::Ok => None,
        ParseStatus::SyntaxError => Some("parse_error"),
        ParseStatus::NonUtf8 => Some("non_utf8"),
        ParseStatus::TooLarge => Some("file_too_large"),
        ParseStatus::Symlink => Some("symlink"),
    }
}

fn is_config_name(name: &str) -> bool {
    ROOT_CONFIGS.contains(&name)
}

fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: u64 = 1024 * 1024;

    fn sources(pairs: &[(&str, &str)]) -> BTreeMap<String, Vec<u8>> {
        pairs
            .iter()
            .map(|(path, text)| ((*path).to_string(), text.as_bytes().to_vec()))
            .collect()
    }

    fn demo_pkg() -> IndexedPyPackage {
        blank_pkg("demo", ".", "src")
    }

    #[test]
    fn schema_symbols_stubs_and_directive_hash() {
        assert_eq!(PY_INDEX_SCHEMA, 4);
        let src = "\
CONST = 1
_SECRET = 2

def answer():
    return CONST

class Box:
    async def run(self):
        return answer
";
        let parsed = parse_py_file_bytes("src/demo/api.py", src.as_bytes(), MAX);
        assert_eq!(parsed.file.parse_status, ParseStatus::Ok);
        let names: BTreeSet<&str> = parsed
            .file
            .symbols
            .iter()
            .map(|sym| sym.name.as_str())
            .collect();
        assert!(names.contains("CONST"));
        assert!(names.contains("_SECRET"));
        assert!(names.contains("answer"));
        assert!(names.contains("Box"));
        assert!(names.contains("run"));
        assert_eq!(
            parsed
                .file
                .symbols
                .iter()
                .find(|sym| sym.name == "_SECRET")
                .unwrap()
                .visibility,
            Visibility::Private
        );
        assert!(
            parsed
                .file
                .symbols
                .windows(2)
                .all(|pair| pair[0] <= pair[1])
        );
        assert!(
            parsed
                .file
                .symbols
                .iter()
                .all(|sym| sym.token_hash.len() == 16)
        );

        let stub = parse_py_file_bytes(
            "pkg/types.pyi",
            b"class Box:\n    def answer(self):\n        ...\n",
            MAX,
        );
        assert!(
            stub.file
                .symbols
                .iter()
                .any(|sym| sym.name == "Box" && sym.kind == SymbolKind::Class)
        );
        let noted = parse_py_file_bytes("a.py", b"X = 1  # noqa\n", MAX);
        let plain = parse_py_file_bytes("a.py", b"X = 1  # comment\n", MAX);
        assert_ne!(noted.file.non_test_hash, plain.file.non_test_hash);

        let big = parse_py_file_bytes("a.py", b"def answer():\n    return 1\n", 4);
        assert_eq!(big.file.parse_status, ParseStatus::TooLarge);
        let bad = parse_py_file_bytes("a.py", b"def answer():\n    return 1\n  return 2\n", MAX);
        assert_eq!(bad.file.parse_status, ParseStatus::SyntaxError);
        let raw = parse_py_file_bytes("a.py", &[0xff, 0xfe], MAX);
        assert_eq!(raw.file.parse_status, ParseStatus::NonUtf8);
        let dyn_bad = parse_py_file_bytes(
            "a.py",
            b"def answer():\n    importlib.import_module('x')\n  return 2\n",
            MAX,
        );
        assert!(dyn_bad.file.has_dynamic_import);
        assert!(!is_py_path("pkg/__pycache__/a.py"));
        assert!(is_py_path("pkg/a.pyi"));
    }

    #[test]
    fn src_layout_relative_init_and_absolute_imports() {
        let index = build_py_workspace_index(
            vec![demo_pkg()],
            &sources(&[
                ("api.py", "def answer():\n    return 0\n"),
                ("src/demo/__init__.py", "from .api import answer\n"),
                (
                    "src/demo/api.py",
                    "import os\nfrom . import helpers\nfrom demo.util import CONST\n\ndef answer():\n    return CONST\n",
                ),
                ("src/demo/helpers.py", "VALUE = 1\n"),
                ("src/demo/util.py", "CONST = 1\n"),
                (
                    "tests/test_api.py",
                    "from demo.api import answer\n\ndef test_answer():\n    return answer()\n",
                ),
            ]),
            MAX,
        );
        let edges = import_graph(&index);
        assert!(edges.windows(2).all(|pair| pair[0] <= pair[1]));
        assert!(
            edges
                .iter()
                .any(|(from, to)| { from == "src/demo/__init__.py" && to == "src/demo/api.py" })
        );
        assert!(
            !edges
                .iter()
                .any(|(from, to)| { from == "src/demo/__init__.py" && to == "api.py" })
        );
        assert!(
            edges
                .iter()
                .any(|(from, to)| from == "src/demo/api.py" && to == "src/demo/helpers.py")
        );
        assert!(
            edges
                .iter()
                .any(|(from, to)| from == "src/demo/api.py" && to == "src/demo/util.py")
        );
        assert!(
            edges
                .iter()
                .any(|(from, to)| from == "tests/test_api.py" && to == "src/demo/api.py")
        );
        assert!(!index.unresolved_files.contains("src/demo/api.py"));
        assert!(!index.packages[0].conservative_wide);
        assert!(
            index.files["tests/test_api.py"]
                .file
                .symbols
                .iter()
                .any(|sym| sym.is_test_fn && sym.name == "test_answer")
        );
        assert_eq!(index.packages[0].src_root, "src");
        assert!(
            index.packages[0]
                .test_files
                .iter()
                .any(|path| path == "tests/test_api.py")
        );
        let init = py_outline(&index, "src/demo/__init__.py").unwrap();
        assert_eq!(init.imports[0].relative, 1);
        let outline = py_outline(&index, "src/demo/api.py").unwrap();
        assert!(
            outline
                .symbols
                .iter()
                .any(|sym| sym.qualified_name == "demo.api.answer")
        );
        let found = search_py_symbols(
            &index,
            &SymbolQuery {
                query: Some("answer".to_string()),
                limit: 20,
                ..SymbolQuery::default()
            },
        );
        assert!(found.symbols.iter().any(|sym| {
            sym.name == "answer" && sym.package == "demo" && sym.file == "src/demo/api.py"
        }));
    }

    #[test]
    fn init_depth_parent_import_and_namespace() {
        let mut pkg = blank_pkg("pkg", ".", "");
        pkg.name = "pkg".to_string();
        let flat = build_py_workspace_index(
            vec![pkg],
            &sources(&[
                ("foo.py", "bar = 0\n"),
                ("pkg/__init__.py", "from .foo import bar\n"),
                ("pkg/foo.py", "bar = 1\n"),
                ("ns/sub/mod.py", "from ..pkg import baz\n"),
                ("ns/pkg/__init__.py", "baz = 1\n"),
            ]),
            MAX,
        );
        let edges = import_graph(&flat);
        assert!(
            edges
                .iter()
                .any(|(from, to)| { from == "pkg/__init__.py" && to == "pkg/foo.py" })
        );
        assert!(
            !edges
                .iter()
                .any(|(from, to)| from == "pkg/__init__.py" && to == "foo.py")
        );
        assert!(
            edges
                .iter()
                .any(|(from, to)| { from == "ns/sub/mod.py" && to == "ns/pkg/__init__.py" })
        );

        let ns = build_py_workspace_index(
            vec![blank_pkg("foo", ".", "src")],
            &sources(&[
                ("src/foo/bar.py", "VALUE = 1\n"),
                ("tests/test_foo.py", "import foo.bar\nfrom foo import bar\n"),
            ]),
            MAX,
        );
        assert!(
            import_graph(&ns)
                .iter()
                .any(|(from, to)| { from == "tests/test_foo.py" && to == "src/foo/bar.py" })
        );
        assert!(!ns.files.contains_key("src/foo/__init__.py"));
    }

    #[test]
    fn dynamic_import_config_and_unresolved_widening() {
        let index = build_py_workspace_index(
            vec![demo_pkg()],
            &sources(&[
                (
                    "src/demo/load.py",
                    "import importlib\n\ndef load():\n    return importlib.import_module('demo.api')\n",
                ),
                ("src/demo/api.py", "def answer():\n    return 1\n"),
                ("src/demo/__init__.py", "from .missing import nope\n"),
            ]),
            MAX,
        );
        assert_eq!(
            widen_py_change(&index, "src/demo/load.py"),
            Some((WideningScope::Workspace, "dynamic_import"))
        );
        assert!(index.packages[0].conservative_wide);
        assert!(
            index.packages[0]
                .wide_reasons
                .iter()
                .any(|r| r == "dynamic_import")
        );
        assert_eq!(
            widen_py_change(&index, "src/demo/__init__.py"),
            Some((WideningScope::Package, "unresolved_import"))
        );
        assert_eq!(
            widen_py_change(&index, "pyproject.toml"),
            Some((WideningScope::Workspace, "py_config"))
        );
        assert_eq!(
            widen_py_change(&index, "uv.lock"),
            Some((WideningScope::Workspace, "py_config"))
        );
        assert_eq!(
            widen_py_change(&index, "xqua.lock"),
            Some((WideningScope::Workspace, "py_config"))
        );
        assert_eq!(
            widen_py_change(&index, "members/demo/pyproject.toml"),
            Some((WideningScope::Package, "py_config"))
        );
        assert_eq!(
            widen_py_change(&index, "tests/conftest.py"),
            Some((WideningScope::Package, "conftest"))
        );
        assert_eq!(
            package_for_path(&index, "src/demo/load.py").map(|pkg| pkg.import_name.as_str()),
            Some("demo")
        );
    }

    #[test]
    fn incremental_reindex_keeps_order_and_untouched_hashes() {
        let sources = sources(&[
            (
                "src/demo/api.py",
                "from demo.util import CONST\n\ndef answer():\n    return CONST\n",
            ),
            ("src/demo/util.py", "CONST = 1\n"),
            ("src/demo/helpers.py", "VALUE = 1\n"),
        ]);
        let mut index = build_py_workspace_index(vec![demo_pkg()], &sources, MAX);
        let again = build_py_workspace_index(vec![demo_pkg()], &sources, MAX);
        assert_eq!(index, again);
        let api_hash = index.files["src/demo/api.py"].file.content_hash.clone();
        let util_hash = index.files["src/demo/util.py"].file.content_hash.clone();
        let edges = index.edges.clone();
        reindex_py_source(&mut index, "src/demo/util.py", b"CONST = 1\n", MAX);
        assert_eq!(index.files["src/demo/util.py"].file.content_hash, util_hash);
        assert_eq!(index.edges, edges);
        reindex_py_source(&mut index, "src/demo/util.py", b"CONST = 2\n", MAX);
        assert_ne!(index.files["src/demo/util.py"].file.content_hash, util_hash);
        assert_eq!(index.files["src/demo/api.py"].file.content_hash, api_hash);
        assert!(index.edges.windows(2).all(|pair| pair[0] <= pair[1]));
        reindex_py_source(
            &mut index,
            "src/demo/api.py",
            b"def answer():\n    return 1\n",
            MAX,
        );
        assert!(
            !index
                .edges
                .iter()
                .any(|(from, to)| from == "src/demo/api.py" && to == "src/demo/util.py")
        );
        let hidden = search_py_symbols(
            &index,
            &SymbolQuery {
                public_only: true,
                limit: 50,
                ..SymbolQuery::default()
            },
        );
        assert!(
            hidden
                .symbols
                .iter()
                .all(|sym| sym.visibility == Visibility::Public)
        );
        let classes = search_py_symbols(
            &again,
            &SymbolQuery {
                kinds: vec![SymbolKind::Const],
                query: Some("const".to_string()),
                limit: 10,
                ..SymbolQuery::default()
            },
        );
        assert!(classes.symbols.iter().any(|sym| sym.name == "CONST"));
    }
}
