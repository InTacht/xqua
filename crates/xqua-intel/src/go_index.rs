//! Go adapter mapping [`xqua_eco_go::syntax`] outlines into file indexes,
//! then resolving module and workspace imports for search, outline, and impact.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use xqua_cas::hash::{hash_bytes, hex_encode, hex_trunc};
use xqua_eco_go::{
    GoFileOutline, GoImport, GoModFile, GoParseStatus, GoSymbolKind, GoWorkFile, is_go_test_file,
    parse_go_bytes,
};

use crate::model::{
    DOMAIN_INTEL_FILE, FileIndex, FileSymbol, IndexedGoModule, IndexedGoPackage, IndexedGoReplace,
    Language, ParseStatus, ParsedTestFn, SymbolEntry, SymbolKind, SymbolQuery, SymbolsReport,
    Visibility, WideningScope, join_rel_posix, parent_rel_posix,
};

/// Go intel schema epoch. [`crate::model::INDEX_SCHEMA`] matches this value.
pub const GO_INDEX_SCHEMA: u32 = 5;

const EMBED_PREFIX: &str = "goembed:";
const TEST_EMBED_PREFIX: &str = "gotestembed:";

/// One indexed `.go` file plus the imports and embeds needed for resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoIndexedFile {
    pub file: FileIndex,
    pub imports: Vec<GoImport>,
    pub package_name: Option<String>,
    pub external_test: bool,
}

/// Outline returned for one Go file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoOutline {
    pub path: String,
    pub package_name: Option<String>,
    pub symbols: Vec<FileSymbol>,
    pub imports: Vec<GoImport>,
    pub external_test: bool,
    pub parse_status: ParseStatus,
}

/// Where one import path landed inside the workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GoImportTarget {
    /// Stdlib or a module that is not in this workspace.
    External,
    /// The import names a workspace module, but no package directory exists.
    Missing,
    /// Workspace package import path.
    Resolved(String),
}

/// In-memory Go index built from module metadata and source bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoWorkspaceIndex {
    pub modules: Vec<IndexedGoModule>,
    pub work_replaces: Vec<IndexedGoReplace>,
    pub packages: Vec<IndexedGoPackage>,
    pub files: BTreeMap<String, GoIndexedFile>,
    /// `(importer file, imported package import path)`.
    pub edges: Vec<(String, String)>,
    /// Import path to the files that import it.
    pub importers: BTreeMap<String, BTreeSet<String>>,
    pub unresolved_files: BTreeSet<String>,
}

/// Modules and `go.work` replaces discovered for one workspace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GoLayout {
    pub modules: Vec<IndexedGoModule>,
    pub work_replaces: Vec<IndexedGoReplace>,
    pub errors: Vec<String>,
}

/// True for workspace-relative `.go` paths the go command would compile.
pub fn is_go_path(rel_path: &str) -> bool {
    if rel_path.split('/').any(|part| {
        matches!(
            part,
            "vendor" | "node_modules" | "testdata" | "target" | ".git"
        )
    }) {
        return false;
    }
    let name = base_name(rel_path);
    !name.starts_with('_') && !name.starts_with('.') && name.ends_with(".go")
}

/// `go.mod`, `go.sum`, `go.work`, linter config, and `xqua.lock`.
pub fn is_go_config_path(path: &str) -> bool {
    matches!(
        base_name(path),
        "go.mod"
            | "go.sum"
            | "go.work"
            | "go.work.sum"
            | "staticcheck.conf"
            | "xqua.lock"
            | ".golangci.yml"
            | ".golangci.yaml"
            | ".golangci.toml"
            | ".golangci.json"
    )
}

/// C, assembly, and syso companions that widen a Go workspace.
pub fn is_go_native_companion(path: &str) -> bool {
    const EXTS: &[&str] = &[
        ".s", ".S", ".h", ".hh", ".hpp", ".c", ".cc", ".cpp", ".cxx", ".syso",
    ];
    EXTS.iter().any(|ext| path.ends_with(ext))
}

/// True when a path segment is `testdata`.
pub fn is_testdata_path(path: &str) -> bool {
    path.split('/').any(|part| part == "testdata")
}

/// Build a Go [`FileIndex`] for a symlink without parsing the target.
pub fn symlink_go_file_index(rel_path: &str, content_bytes: &[u8]) -> GoIndexedFile {
    debug_assert!(is_go_path(rel_path));
    GoIndexedFile {
        file: blank_file(
            hex_encode(&hash_bytes(DOMAIN_INTEL_FILE, content_bytes)),
            ParseStatus::Symlink,
        ),
        imports: Vec::new(),
        package_name: None,
        external_test: false,
    }
}

/// Build a Go [`FileIndex`] for an oversized file without parsing it.
pub fn too_large_go_file_index(rel_path: &str, content_bytes: &[u8]) -> GoIndexedFile {
    debug_assert!(is_go_path(rel_path));
    GoIndexedFile {
        file: blank_file(
            hex_encode(&hash_bytes(DOMAIN_INTEL_FILE, content_bytes)),
            ParseStatus::TooLarge,
        ),
        imports: Vec::new(),
        package_name: None,
        external_test: false,
    }
}

/// Parse one workspace-relative `.go` file.
pub fn parse_go_file_bytes(rel_path: &str, bytes: &[u8], max_file_bytes: u64) -> GoIndexedFile {
    let content_hash = hex_encode(&hash_bytes(DOMAIN_INTEL_FILE, bytes));
    if bytes.len() as u64 > max_file_bytes {
        return GoIndexedFile {
            file: blank_file(content_hash, ParseStatus::TooLarge),
            imports: Vec::new(),
            package_name: None,
            external_test: false,
        };
    }
    let outline = parse_go_bytes(bytes, Path::new(rel_path));
    indexed_from_outline(content_hash, outline)
}

/// Convert one parsed `go.mod` into an indexed module.
///
/// `ceiling: version-specific replace directives are omitted, revisit: when import resolution selects a module version`.
pub fn index_module(dir: &str, manifest_path: &str, parsed: &GoModFile) -> IndexedGoModule {
    IndexedGoModule {
        path: parsed.module.as_str().to_string(),
        dir: normalize_dir(dir),
        manifest_path: manifest_path.to_string(),
        replaces: index_replaces(dir, &parsed.replaces),
    }
}

/// Convert `go.work` replace directives. Paths are relative to the workspace root.
pub fn index_work_replaces(parsed: &GoWorkFile) -> Vec<IndexedGoReplace> {
    index_replaces(".", &parsed.replaces)
}

/// Parse `sources` and resolve imports against `modules` and `work_replaces`.
pub fn build_go_workspace_index(
    mut modules: Vec<IndexedGoModule>,
    mut work_replaces: Vec<IndexedGoReplace>,
    sources: &BTreeMap<String, Vec<u8>>,
    max_file_bytes: u64,
) -> GoWorkspaceIndex {
    modules.sort_by(|a, b| a.dir.cmp(&b.dir).then(a.path.cmp(&b.path)));
    modules.dedup_by(|a, b| a.dir == b.dir && a.path == b.path);
    work_replaces.sort_by(|a, b| {
        a.old_path
            .cmp(&b.old_path)
            .then(a.local_dir.cmp(&b.local_dir))
    });
    work_replaces.dedup();
    let mut files = BTreeMap::new();
    for (path, bytes) in sources {
        if is_go_path(path) {
            files.insert(
                path.clone(),
                parse_go_file_bytes(path, bytes, max_file_bytes),
            );
        }
    }
    let file_indexes = files
        .iter()
        .map(|(path, indexed)| (path.clone(), indexed.file.clone()))
        .collect();
    let mut index = GoWorkspaceIndex {
        packages: assign_go_packages(&modules, &work_replaces, &file_indexes),
        modules,
        work_replaces,
        files,
        edges: Vec::new(),
        importers: BTreeMap::new(),
        unresolved_files: BTreeSet::new(),
    };
    refresh_go_index(&mut index);
    index
}

/// Group parsed Go files into packages and resolve their workspace deps.
pub fn assign_go_packages(
    modules: &[IndexedGoModule],
    work_replaces: &[IndexedGoReplace],
    files: &BTreeMap<String, FileIndex>,
) -> Vec<IndexedGoPackage> {
    let mut by_dir: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for path in files.keys().filter(|path| is_go_path(path)) {
        by_dir
            .entry(package_dir(path))
            .or_default()
            .push(path.clone());
    }
    let mut packages = Vec::new();
    for (dir, mut paths) in by_dir {
        paths.sort();
        let owned = package_identity(modules, work_replaces, &dir);
        let import_path = owned.import_path;
        let name = if import_path.is_empty() {
            dir.clone()
        } else {
            import_path.clone()
        };
        let mut embed_patterns = BTreeSet::new();
        let mut test_embed_patterns = BTreeSet::new();
        let mut test_files = Vec::new();
        let mut wide_reasons = BTreeSet::new();
        for path in &paths {
            let Some(file) = files.get(path) else {
                continue;
            };
            if is_go_test_file(Path::new(path)) {
                test_files.push(path.clone());
            }
            if file.parse_status != ParseStatus::Ok {
                wide_reasons.insert(status_reason(file.parse_status).to_string());
            }
            for spec in &file.js_imports {
                if let Some(pattern) = spec.strip_prefix(EMBED_PREFIX) {
                    embed_patterns.insert(pattern.to_string());
                } else if let Some(pattern) = spec.strip_prefix(TEST_EMBED_PREFIX) {
                    test_embed_patterns.insert(pattern.to_string());
                }
            }
        }
        packages.push(IndexedGoPackage {
            name,
            import_path,
            module_path: owned.module_path,
            dir,
            manifest_path: owned.manifest_path,
            local_deps: Vec::new(),
            owned_files: paths,
            test_files,
            embed_patterns: embed_patterns.into_iter().collect(),
            test_embed_patterns: test_embed_patterns.into_iter().collect(),
            conservative_wide: !wide_reasons.is_empty(),
            wide_reasons: wide_reasons.into_iter().collect(),
        });
    }
    packages.sort_by(|a, b| a.dir.cmp(&b.dir).then(a.import_path.cmp(&b.import_path)));
    let deps = package_deps(modules, work_replaces, &packages, files);
    for pkg in &mut packages {
        if let Some(local) = deps.get(&pkg.import_path) {
            pkg.local_deps = local.iter().cloned().collect();
        }
    }
    packages
}

/// Resolve `import_path` to a workspace package import path.
pub fn resolve_go_import(
    modules: &[IndexedGoModule],
    work_replaces: &[IndexedGoReplace],
    packages: &[IndexedGoPackage],
    import_path: &str,
) -> GoImportTarget {
    match locate_import_dir(modules, work_replaces, import_path) {
        Locate::Unknown | Locate::Remote => GoImportTarget::External,
        Locate::Missing => GoImportTarget::Missing,
        Locate::Dir(dir) => match packages.iter().find(|pkg| pkg.dir == dir) {
            Some(pkg) => GoImportTarget::Resolved(pkg.import_path.clone()),
            None => GoImportTarget::Missing,
        },
    }
}

/// Resolve one stored import specifier (`js_imports` entry) from a Go file.
pub fn resolve_stored_go_import(
    modules: &[IndexedGoModule],
    work_replaces: &[IndexedGoReplace],
    packages: &[IndexedGoPackage],
    spec: &str,
) -> GoImportTarget {
    if spec.starts_with(EMBED_PREFIX) || spec.starts_with(TEST_EMBED_PREFIX) {
        return GoImportTarget::External;
    }
    resolve_go_import(modules, work_replaces, packages, spec)
}

/// Package whose directory is exactly the directory of `path`.
pub fn deepest_go_package<'a>(
    packages: &'a [IndexedGoPackage],
    path: &str,
) -> Option<&'a IndexedGoPackage> {
    let dir = package_dir(path);
    packages.iter().find(|pkg| pkg.dir == dir)
}

/// Non-test embed owners of `path`, in import-path order.
pub fn embedding_package_names(packages: &[IndexedGoPackage], path: &str) -> Vec<String> {
    let mut names: Vec<String> = packages
        .iter()
        .filter(|pkg| {
            pkg.embed_patterns
                .iter()
                .any(|pattern| embed_matches(&pkg.dir, pattern, path))
        })
        .map(|pkg| pkg.name.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// `_test.go` embed owners of `path`. These stay on the owning package.
pub fn test_embedding_package_names(packages: &[IndexedGoPackage], path: &str) -> Vec<String> {
    let mut names: Vec<String> = packages
        .iter()
        .filter(|pkg| {
            pkg.test_embed_patterns
                .iter()
                .any(|pattern| embed_matches(&pkg.dir, pattern, path))
        })
        .map(|pkg| pkg.name.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// True when `path` matches a `//go:embed` pattern relative to `pkg_dir`.
///
/// `*` does not cross `/`. A pattern with no metacharacter also matches children.
pub fn embed_matches(pkg_dir: &str, pattern: &str, path: &str) -> bool {
    let Some(rel) = relative_to(pkg_dir, path) else {
        return false;
    };
    if pattern.is_empty() || rel.is_empty() {
        return false;
    }
    if pattern_has_meta(pattern) {
        glob_match(pattern, rel)
    } else {
        rel == pattern || rel.starts_with(&format!("{pattern}/"))
    }
}

/// Case-insensitive symbol search over the Go index.
pub fn search_go_symbols(index: &GoWorkspaceIndex, query: &SymbolQuery) -> SymbolsReport {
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
        let owner = deepest_go_package(&index.packages, path)
            .map(|pkg| pkg.name.clone())
            .unwrap_or_default();
        if !query.packages.is_empty() && !query.packages.contains(&owner) {
            continue;
        }
        for sym in &indexed.file.symbols {
            if query.public_only && sym.visibility != Visibility::Public {
                continue;
            }
            if !query.kinds.is_empty() && !query.kinds.contains(&sym.kind) {
                continue;
            }
            if let Some(needle) = &query_lower {
                let hit = sym.name.to_ascii_lowercase().contains(needle)
                    || sym.qualified_name.to_ascii_lowercase().contains(needle);
                if !hit {
                    continue;
                }
            }
            matched.insert(SymbolEntry {
                package: owner.clone(),
                qualified_name: sym.qualified_name.clone(),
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
pub fn go_outline(index: &GoWorkspaceIndex, path: &str) -> Option<GoOutline> {
    let indexed = index.files.get(path)?;
    Some(GoOutline {
        path: path.to_string(),
        package_name: indexed.package_name.clone(),
        symbols: indexed.file.symbols.clone(),
        imports: indexed.imports.clone(),
        external_test: indexed.external_test,
        parse_status: indexed.file.parse_status,
    })
}

/// Deterministic `(importer file, imported package)` edges.
pub fn import_graph(index: &GoWorkspaceIndex) -> &[(String, String)] {
    &index.edges
}

/// Widening for one changed path.
///
/// Module, sum, workspace, linter, and native companion edits widen to the
/// workspace. `testdata/` stays at package scope unless a non-test embed owns it.
pub fn widen_go_change(
    index: &GoWorkspaceIndex,
    path: &str,
) -> Option<(WideningScope, &'static str)> {
    let path = path.trim_start_matches("./");
    if is_go_config_path(path) || is_go_native_companion(path) {
        return Some((WideningScope::Workspace, "go_config"));
    }
    if let Some(indexed) = index.files.get(path)
        && let Some(reason) = status_reason_opt(indexed.file.parse_status)
    {
        return Some((WideningScope::Package, reason));
    }
    if index.unresolved_files.contains(path) {
        return Some((WideningScope::Package, "unresolved_import"));
    }
    if !embedding_package_names(&index.packages, path).is_empty() {
        return None;
    }
    if is_testdata_path(path) || !test_embedding_package_names(&index.packages, path).is_empty() {
        return Some((WideningScope::Package, "go_testdata"));
    }
    None
}

/// Packages that must rerun when `path` changes.
///
/// Non-test `//go:embed` assets include reverse importers. `_test.go` edits stay
/// on the owning package.
pub fn packages_affected_by(index: &GoWorkspaceIndex, path: &str) -> BTreeSet<String> {
    let path = path.trim_start_matches("./");
    let mut out = BTreeSet::new();
    if is_go_config_path(path) || is_go_native_companion(path) {
        out.extend(index.packages.iter().map(|pkg| pkg.name.clone()));
        return out;
    }
    if is_go_test_file(Path::new(path)) {
        if let Some(pkg) = deepest_go_package(&index.packages, path) {
            out.insert(pkg.name.clone());
        }
        return out;
    }
    let embeds = embedding_package_names(&index.packages, path);
    if !embeds.is_empty() {
        for name in embeds {
            seed_with_importers(index, &name, &mut out);
        }
        return out;
    }
    if is_testdata_path(path) || !test_embedding_package_names(&index.packages, path).is_empty() {
        if let Some(pkg) = nearest_package(index, path) {
            out.insert(pkg.name.clone());
        }
        return out;
    }
    if is_go_path(path)
        && let Some(pkg) = deepest_go_package(&index.packages, path)
    {
        seed_with_importers(index, &pkg.name, &mut out);
    }
    out
}

fn seed_with_importers(index: &GoWorkspaceIndex, import_path: &str, out: &mut BTreeSet<String>) {
    out.insert(import_path.to_string());
    let Some(importers) = index.importers.get(import_path) else {
        return;
    };
    for file in importers {
        if let Some(pkg) = deepest_go_package(&index.packages, file) {
            out.insert(pkg.name.clone());
        }
    }
}

fn refresh_go_index(index: &mut GoWorkspaceIndex) {
    let mut edges = Vec::new();
    let mut importers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut unresolved = BTreeSet::new();
    let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (path, indexed) in &index.files {
        if indexed.file.language != Language::Go || indexed.file.parse_status != ParseStatus::Ok {
            continue;
        }
        let owner = deepest_go_package(&index.packages, path).map(|pkg| pkg.import_path.clone());
        for spec in &indexed.file.js_imports {
            if spec.starts_with(EMBED_PREFIX) || spec.starts_with(TEST_EMBED_PREFIX) {
                continue;
            }
            match resolve_stored_go_import(
                &index.modules,
                &index.work_replaces,
                &index.packages,
                spec,
            ) {
                GoImportTarget::Resolved(import_path) => {
                    if owner.as_deref() == Some(import_path.as_str()) {
                        continue;
                    }
                    edges.push((path.clone(), import_path.clone()));
                    importers
                        .entry(import_path.clone())
                        .or_default()
                        .insert(path.clone());
                    if let Some(owner) = &owner {
                        deps.entry(owner.clone()).or_default().insert(import_path);
                    }
                }
                GoImportTarget::Missing => {
                    unresolved.insert(path.clone());
                }
                GoImportTarget::External => {}
            }
        }
    }
    edges.sort();
    edges.dedup();
    index.edges = edges;
    index.importers = importers;
    index.unresolved_files = unresolved;
    for pkg in &mut index.packages {
        if let Some(local) = deps.get(&pkg.import_path) {
            pkg.local_deps = local.iter().cloned().collect();
        }
        if pkg
            .owned_files
            .iter()
            .any(|path| index.unresolved_files.contains(path))
        {
            pkg.conservative_wide = true;
            if !pkg.wide_reasons.contains(&"unresolved_import".to_string()) {
                pkg.wide_reasons.push("unresolved_import".to_string());
            }
        }
    }
}

fn package_deps(
    modules: &[IndexedGoModule],
    work_replaces: &[IndexedGoReplace],
    packages: &[IndexedGoPackage],
    files: &BTreeMap<String, FileIndex>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for pkg in packages {
        for path in &pkg.owned_files {
            let Some(file) = files.get(path) else {
                continue;
            };
            for spec in &file.js_imports {
                if spec.starts_with(EMBED_PREFIX) || spec.starts_with(TEST_EMBED_PREFIX) {
                    continue;
                }
                if let GoImportTarget::Resolved(import_path) =
                    resolve_go_import(modules, work_replaces, packages, spec)
                    && import_path != pkg.import_path
                {
                    deps.entry(pkg.import_path.clone())
                        .or_default()
                        .insert(import_path);
                }
            }
        }
    }
    deps
}

fn indexed_from_outline(content_hash: String, outline: GoFileOutline) -> GoIndexedFile {
    let parse_status = match outline.status {
        GoParseStatus::Ok => ParseStatus::Ok,
        GoParseStatus::SyntaxError => ParseStatus::SyntaxError,
        GoParseStatus::NonUtf8 => ParseStatus::NonUtf8,
    };
    let external_test = outline.external_test;
    let package_name = outline.package.clone();
    if parse_status != ParseStatus::Ok {
        let mut file = blank_file(content_hash, parse_status);
        file.non_test_hash = Some(outline.non_test_hash);
        return GoIndexedFile {
            file,
            imports: Vec::new(),
            package_name,
            external_test,
        };
    }
    let is_test = outline.is_test_file;
    let mut symbols = Vec::new();
    let mut test_fns = Vec::new();
    if let Some(name) = &outline.package {
        symbols.push(make_symbol(
            name,
            name,
            SymbolKind::Namespace,
            Visibility::Private,
            1,
            is_test,
            false,
        ));
    }
    for sym in &outline.symbols {
        let kind = map_kind(sym.kind);
        let is_test_fn = is_test
            && matches!(
                sym.kind,
                GoSymbolKind::Test
                    | GoSymbolKind::Benchmark
                    | GoSymbolKind::Fuzz
                    | GoSymbolKind::Example
            );
        let qualified = match &sym.receiver {
            Some(recv) => format!("{recv}.{}", sym.name),
            None => sym.name.clone(),
        };
        symbols.push(make_symbol(
            &qualified,
            &sym.name,
            kind,
            visibility_of(&sym.name),
            sym.line,
            is_test,
            is_test_fn,
        ));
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
        a.path
            .cmp(&b.path)
            .then(a.alias.cmp(&b.alias))
            .then(a.line.cmp(&b.line))
    });
    let mut stored = BTreeSet::new();
    for imp in &imports {
        if !imp.path.is_empty() {
            stored.insert(imp.path.clone());
        }
    }
    let embed_prefix = if is_test {
        TEST_EMBED_PREFIX
    } else {
        EMBED_PREFIX
    };
    for embed in &outline.embeds {
        if !embed.pattern.is_empty() {
            stored.insert(format!("{embed_prefix}{}", embed.pattern));
        }
    }
    let mut file = blank_file(content_hash, ParseStatus::Ok);
    file.symbols = symbols;
    file.non_test_hash = Some(outline.non_test_hash);
    file.test_fns = test_fns;
    file.js_imports = stored.into_iter().collect();
    GoIndexedFile {
        file,
        imports,
        package_name,
        external_test,
    }
}

fn make_symbol(
    qualified: &str,
    name: &str,
    kind: SymbolKind,
    visibility: Visibility,
    line: u32,
    is_test: bool,
    is_test_fn: bool,
) -> FileSymbol {
    let token_hash = hex_trunc(
        &hash_bytes(
            DOMAIN_INTEL_FILE,
            format!("{}:{}:{}", kind.as_str(), qualified, line).as_bytes(),
        ),
        8,
    );
    FileSymbol {
        qualified_name: qualified.to_string(),
        name: name.to_string(),
        kind,
        visibility,
        start_line: line,
        end_line: line,
        is_test,
        is_test_fn,
        token_hash,
        sig_end_line: line,
        refs: Vec::new(),
    }
}

fn map_kind(kind: GoSymbolKind) -> SymbolKind {
    match kind {
        GoSymbolKind::Func
        | GoSymbolKind::Test
        | GoSymbolKind::Benchmark
        | GoSymbolKind::Fuzz
        | GoSymbolKind::Example => SymbolKind::Fn,
        GoSymbolKind::Method => SymbolKind::Method,
        GoSymbolKind::Struct => SymbolKind::Struct,
        GoSymbolKind::Interface => SymbolKind::Interface,
        GoSymbolKind::Alias => SymbolKind::TypeAlias,
        GoSymbolKind::Const => SymbolKind::Const,
        GoSymbolKind::Var => SymbolKind::Variable,
    }
}

fn visibility_of(name: &str) -> Visibility {
    if name.chars().next().is_some_and(|ch| ch.is_uppercase()) {
        Visibility::Public
    } else {
        Visibility::Private
    }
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
        language: Language::Go,
        js_imports: Vec::new(),
        has_dynamic_import: false,
    }
}

fn index_replaces(base_dir: &str, replaces: &[xqua_eco_go::GoReplace]) -> Vec<IndexedGoReplace> {
    let mut out = Vec::new();
    for rep in replaces {
        if rep.old_version.is_some() {
            continue;
        }
        if !rep.local {
            out.push(IndexedGoReplace {
                old_path: rep.old_path.as_str().to_string(),
                local_dir: String::new(),
                local: false,
            });
            continue;
        }
        let Some(local_dir) = local_replace_dir(base_dir, &rep.new_path) else {
            continue;
        };
        out.push(IndexedGoReplace {
            old_path: rep.old_path.as_str().to_string(),
            local_dir,
            local: true,
        });
    }
    out.sort_by(|a, b| {
        a.old_path
            .cmp(&b.old_path)
            .then(a.local_dir.cmp(&b.local_dir))
    });
    out.dedup();
    out
}

fn local_replace_dir(base_dir: &str, new_path: &str) -> Option<String> {
    let joined = join_rel_posix(base_dir, new_path)?;
    if joined.is_empty() {
        Some(".".to_string())
    } else {
        Some(joined)
    }
}

fn normalize_dir(dir: &str) -> String {
    if dir.is_empty() || dir == "." {
        ".".to_string()
    } else {
        dir.to_string()
    }
}

pub(crate) fn package_dir(path: &str) -> String {
    let parent = parent_rel_posix(path);
    if parent.is_empty() {
        ".".to_string()
    } else {
        parent.to_string()
    }
}

struct OwnedBy {
    import_path: String,
    module_path: String,
    manifest_path: String,
}

fn package_identity(
    modules: &[IndexedGoModule],
    work_replaces: &[IndexedGoReplace],
    dir: &str,
) -> OwnedBy {
    if let Some(claim) = replace_claim(modules, work_replaces, dir) {
        let rel = if claim.local_dir == dir {
            String::new()
        } else if claim.local_dir == "." {
            dir.to_string()
        } else {
            dir.strip_prefix(&format!("{}/", claim.local_dir))
                .unwrap_or(dir)
                .to_string()
        };
        let import_path = if rel.is_empty() {
            claim.old_path.clone()
        } else {
            format!("{}/{rel}", claim.old_path)
        };
        return OwnedBy {
            module_path: claim.old_path,
            import_path,
            manifest_path: String::new(),
        };
    }
    if let Some(module) = module_for_dir(modules, dir) {
        return OwnedBy {
            import_path: import_path_for(module, dir),
            module_path: module.path.clone(),
            manifest_path: module.manifest_path.clone(),
        };
    }
    OwnedBy {
        import_path: if dir == "." {
            String::new()
        } else {
            dir.to_string()
        },
        module_path: String::new(),
        manifest_path: String::new(),
    }
}

struct ReplaceClaim {
    old_path: String,
    local_dir: String,
}

fn replace_claim(
    modules: &[IndexedGoModule],
    work_replaces: &[IndexedGoReplace],
    dir: &str,
) -> Option<ReplaceClaim> {
    let mut best: Option<(usize, u8, ReplaceClaim)> = None;
    let mut consider = |rep: &IndexedGoReplace, rank: u8| {
        if !rep.local || !dir_contains(&rep.local_dir, dir) {
            return;
        }
        let spec = dir_specificity(&rep.local_dir);
        let claim = ReplaceClaim {
            old_path: rep.old_path.clone(),
            local_dir: rep.local_dir.clone(),
        };
        let replace = match &best {
            None => true,
            Some((len, prev, _)) => spec > *len || (spec == *len && rank > *prev),
        };
        if replace {
            best = Some((spec, rank, claim));
        }
    };
    for rep in work_replaces {
        consider(rep, 2);
    }
    for module in modules {
        for rep in &module.replaces {
            consider(rep, 1);
        }
    }
    best.map(|(_, _, claim)| claim)
}

fn module_for_dir<'a>(modules: &'a [IndexedGoModule], dir: &str) -> Option<&'a IndexedGoModule> {
    modules
        .iter()
        .filter(|module| dir_contains(&module.dir, dir) || module.dir == dir)
        .max_by_key(|module| dir_specificity(&module.dir))
}

fn import_path_for(module: &IndexedGoModule, dir: &str) -> String {
    if module.dir == dir {
        return module.path.clone();
    }
    let rel = if module.dir == "." {
        dir.to_string()
    } else {
        dir.strip_prefix(&format!("{}/", module.dir))
            .unwrap_or(dir)
            .to_string()
    };
    if rel.is_empty() {
        module.path.clone()
    } else {
        format!("{}/{}", module.path, rel)
    }
}

fn dir_contains(dir: &str, path: &str) -> bool {
    if dir.is_empty() || dir == "." {
        return path != ".." && !path.starts_with("../");
    }
    path == dir || path.starts_with(&format!("{dir}/"))
}

fn dir_specificity(dir: &str) -> usize {
    if dir.is_empty() || dir == "." {
        0
    } else {
        dir.len()
    }
}

enum Locate {
    Dir(String),
    Remote,
    Missing,
    Unknown,
}

fn locate_import_dir(
    modules: &[IndexedGoModule],
    work_replaces: &[IndexedGoReplace],
    import_path: &str,
) -> Locate {
    let Some(hit) = best_prefix(modules, work_replaces, import_path) else {
        return Locate::Unknown;
    };
    let Some(dir) = hit.dir else {
        return Locate::Remote;
    };
    let rest = suffix_after(import_path, &hit.prefix);
    if rest.is_empty() {
        return Locate::Dir(dir);
    }
    match join_rel_posix(&dir, &rest) {
        Some(joined) => Locate::Dir(joined),
        None => Locate::Missing,
    }
}

struct PrefixHit {
    len: usize,
    rank: u8,
    prefix: String,
    /// `None` when the winning replace is a remote module.
    dir: Option<String>,
}

fn best_prefix(
    modules: &[IndexedGoModule],
    work_replaces: &[IndexedGoReplace],
    import_path: &str,
) -> Option<PrefixHit> {
    let mut best: Option<PrefixHit> = None;
    for rep in work_replaces {
        consider_prefix(&mut best, import_path, &rep.old_path, 2, replace_dir(rep));
    }
    for module in modules {
        for rep in &module.replaces {
            consider_prefix(&mut best, import_path, &rep.old_path, 1, replace_dir(rep));
        }
        consider_prefix(
            &mut best,
            import_path,
            &module.path,
            0,
            Some(module.dir.clone()),
        );
    }
    best
}

fn replace_dir(rep: &IndexedGoReplace) -> Option<String> {
    if rep.local {
        Some(rep.local_dir.clone())
    } else {
        None
    }
}

fn consider_prefix(
    best: &mut Option<PrefixHit>,
    import_path: &str,
    prefix: &str,
    rank: u8,
    dir: Option<String>,
) {
    if prefix.is_empty() || !path_has_prefix(import_path, prefix) {
        return;
    }
    let hit = PrefixHit {
        len: prefix.len(),
        rank,
        prefix: prefix.to_string(),
        dir,
    };
    let replace = match best {
        None => true,
        Some(cur) => hit.len > cur.len || (hit.len == cur.len && hit.rank > cur.rank),
    };
    if replace {
        *best = Some(hit);
    }
}

fn path_has_prefix(import_path: &str, prefix: &str) -> bool {
    import_path == prefix || import_path.starts_with(&format!("{prefix}/"))
}

fn suffix_after(import_path: &str, prefix: &str) -> String {
    if import_path == prefix {
        String::new()
    } else {
        import_path[prefix.len() + 1..].to_string()
    }
}

fn nearest_package<'a>(index: &'a GoWorkspaceIndex, path: &str) -> Option<&'a IndexedGoPackage> {
    let mut dir = package_dir(path);
    loop {
        if let Some(pkg) = index.packages.iter().find(|pkg| pkg.dir == dir) {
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

fn relative_to<'a>(dir: &str, path: &'a str) -> Option<&'a str> {
    if dir.is_empty() || dir == "." {
        return Some(path);
    }
    path.strip_prefix(dir)?.strip_prefix('/')
}

fn pattern_has_meta(pattern: &str) -> bool {
    pattern
        .chars()
        .any(|ch| ch == '*' || ch == '?' || ch == '[')
}

fn glob_match(pattern: &str, rel: &str) -> bool {
    let pat: Vec<&str> = pattern.split('/').filter(|seg| !seg.is_empty()).collect();
    let got: Vec<&str> = rel.split('/').filter(|seg| !seg.is_empty()).collect();
    if pat.len() != got.len() {
        return false;
    }
    pat.iter()
        .zip(got)
        .all(|(pat, text)| segment_match(pat, text))
}

fn segment_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    if !text.starts_with(parts[0]) {
        return false;
    }
    let last = parts[parts.len() - 1];
    if !text.ends_with(last) {
        return false;
    }
    if text.len() < parts[0].len() + last.len() {
        return false;
    }
    let mut cursor = parts[0].len();
    let end = text.len() - last.len();
    for part in &parts[1..parts.len() - 1] {
        if part.is_empty() {
            continue;
        }
        let Some(found) = text[cursor..end].find(part) else {
            return false;
        };
        cursor += found + part.len();
    }
    true
}

fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn status_reason(status: ParseStatus) -> &'static str {
    status_reason_opt(status).unwrap_or("parse_error")
}

fn status_reason_opt(status: ParseStatus) -> Option<&'static str> {
    match status {
        ParseStatus::Ok => None,
        ParseStatus::SyntaxError => Some("parse_error"),
        ParseStatus::NonUtf8 => Some("non_utf8"),
        ParseStatus::TooLarge => Some("file_too_large"),
        ParseStatus::Symlink => Some("symlink"),
    }
}

#[cfg(test)]
mod tests {
    use xqua_eco_go::{parse_go_mod, parse_go_work};

    use super::*;

    const MAX: u64 = 1024 * 1024;

    fn sources(pairs: &[(&str, &str)]) -> BTreeMap<String, Vec<u8>> {
        pairs
            .iter()
            .map(|(path, text)| (path.to_string(), text.as_bytes().to_vec()))
            .collect()
    }

    fn root_module() -> IndexedGoModule {
        index_module(
            ".",
            "go.mod",
            &parse_go_mod(b"module example.com/app\ngo 1.22.0\n").unwrap(),
        )
    }

    fn query(text: &str) -> SymbolQuery {
        SymbolQuery {
            query: Some(text.to_string()),
            limit: 50,
            ..SymbolQuery::default()
        }
    }

    #[test]
    fn schema_and_lang_go() {
        assert_eq!(GO_INDEX_SCHEMA, 5);
        assert_eq!(crate::model::INDEX_SCHEMA, GO_INDEX_SCHEMA);
        assert_eq!(Language::parse("go").unwrap(), Language::Go);
    }

    #[test]
    fn symbols_visibility_and_directive_hash() {
        let src = r#"package demo

// ordinary

//go:build linux

type Server struct{}
type Reader interface{}
type Number = int

func (s *Server) Run() {}
func Answer() int { return 1 }
func hidden() {}
const Limit = 1
var Ready = true
"#;
        let test_src = r#"package demo

import "testing"

func TestAnswer(t *testing.T) {}
func BenchmarkAnswer(b *testing.B) {}
func FuzzAnswer(f *testing.F) {}
func ExampleAnswer() {}
func helper() {}
"#;
        let index = build_go_workspace_index(
            vec![root_module()],
            Vec::new(),
            &sources(&[("demo.go", src), ("demo_test.go", test_src)]),
            MAX,
        );
        let outline = go_outline(&index, "demo.go").unwrap();
        assert_eq!(outline.package_name.as_deref(), Some("demo"));
        assert!(!outline.external_test);
        assert!(outline.symbols.iter().any(|sym| {
            sym.name == "Run"
                && sym.qualified_name == "Server.Run"
                && sym.kind == SymbolKind::Method
        }));
        assert!(outline.symbols.iter().any(|sym| {
            sym.name == "Server"
                && sym.kind == SymbolKind::Struct
                && sym.visibility == Visibility::Public
        }));
        assert!(
            outline
                .symbols
                .iter()
                .any(|sym| sym.kind == SymbolKind::Interface && sym.name == "Reader")
        );
        assert!(
            outline
                .symbols
                .iter()
                .any(|sym| sym.kind == SymbolKind::TypeAlias && sym.name == "Number")
        );
        assert!(
            outline
                .symbols
                .iter()
                .any(|sym| sym.kind == SymbolKind::Const && sym.name == "Limit")
        );
        assert!(
            outline
                .symbols
                .iter()
                .any(|sym| sym.kind == SymbolKind::Variable && sym.name == "Ready")
        );
        assert!(
            outline
                .symbols
                .iter()
                .any(|sym| { sym.name == "hidden" && sym.visibility == Visibility::Private })
        );
        let found = search_go_symbols(&index, &query("answer"));
        assert!(found.symbols.iter().any(|sym| {
            sym.name == "Answer"
                && sym.package == "example.com/app"
                && sym.kind == SymbolKind::Fn
                && !sym.is_test
        }));
        let tests = go_outline(&index, "demo_test.go").unwrap();
        assert!(
            tests
                .symbols
                .iter()
                .any(|sym| sym.name == "TestAnswer" && sym.is_test_fn)
        );
        assert!(
            tests
                .symbols
                .iter()
                .any(|sym| sym.name == "BenchmarkAnswer" && sym.is_test_fn)
        );
        assert!(
            tests
                .symbols
                .iter()
                .any(|sym| sym.name == "FuzzAnswer" && sym.is_test_fn)
        );
        assert!(
            tests
                .symbols
                .iter()
                .any(|sym| sym.name == "ExampleAnswer" && sym.is_test_fn)
        );
        assert!(
            tests
                .symbols
                .iter()
                .any(|sym| sym.name == "helper" && sym.is_test && !sym.is_test_fn)
        );
        let external = parse_go_file_bytes(
            "demo/demo_test.go",
            b"package demo_test\n\nfunc TestExt(t *testing.T) {}\n",
            MAX,
        );
        assert!(external.external_test);
        assert_eq!(external.file.language, Language::Go);

        let tagged = parse_go_file_bytes("demo.go", src.as_bytes(), MAX);
        let untagged = parse_go_file_bytes(
            "demo.go",
            src.replace("//go:build linux", "// comment").as_bytes(),
            MAX,
        );
        assert_ne!(tagged.file.non_test_hash, untagged.file.non_test_hash);
        let commented =
            parse_go_file_bytes("demo.go", src.replace("// ordinary", "").as_bytes(), MAX);
        assert_eq!(tagged.file.non_test_hash, commented.file.non_test_hash);
    }

    #[test]
    fn intra_module_and_missing_imports() {
        let index = build_go_workspace_index(
            vec![root_module()],
            Vec::new(),
            &sources(&[
                (
                    "main.go",
                    "package main\n\nimport \"example.com/app/util\"\n\nfunc Main() { util.Hi() }\n",
                ),
                ("util/util.go", "package util\n\nfunc Hi() {}\n"),
                (
                    "other.go",
                    "package main\n\nimport \"example.com/app/missing\"\n",
                ),
            ]),
            MAX,
        );
        assert_eq!(
            resolve_go_import(
                &index.modules,
                &index.work_replaces,
                &index.packages,
                "example.com/app/util"
            ),
            GoImportTarget::Resolved("example.com/app/util".to_string())
        );
        assert!(
            import_graph(&index)
                .iter()
                .any(|(from, to)| { from == "main.go" && to == "example.com/app/util" })
        );
        assert!(index.unresolved_files.contains("other.go"));
        assert_eq!(
            widen_go_change(&index, "other.go"),
            Some((WideningScope::Package, "unresolved_import"))
        );
        assert_eq!(
            resolve_go_import(&index.modules, &index.work_replaces, &index.packages, "fmt"),
            GoImportTarget::External
        );
    }

    #[test]
    fn go_work_cross_module_and_replace() {
        let mod_a = index_module(
            "modA",
            "modA/go.mod",
            &parse_go_mod(b"module example.com/a\ngo 1.22.0\n").unwrap(),
        );
        let mod_b = index_module(
            "modB",
            "modB/go.mod",
            &parse_go_mod(b"module example.com/b\ngo 1.22.0\n").unwrap(),
        );
        let work = parse_go_work(b"go 1.22.0\n\nuse (\n\t./modA\n\t./modB\n)\n").unwrap();
        assert!(index_work_replaces(&work).is_empty());
        let index = build_go_workspace_index(
            vec![mod_a, mod_b],
            Vec::new(),
            &sources(&[
                (
                    "modA/main.go",
                    "package main\n\nimport \"example.com/b/pkg\"\n\nfunc Main() { pkg.Hi() }\n",
                ),
                ("modB/pkg/p.go", "package pkg\n\nfunc Hi() {}\n"),
            ]),
            MAX,
        );
        assert!(
            import_graph(&index)
                .iter()
                .any(|(from, to)| { from == "modA/main.go" && to == "example.com/b/pkg" })
        );
        let affected = packages_affected_by(&index, "modB/pkg/p.go");
        assert!(affected.contains("example.com/b/pkg"));
        assert!(affected.contains("example.com/a"));

        let replaced = index_work_replaces(
            &parse_go_work(b"go 1.22.0\n\nuse ./modA\n\nreplace example.com/b => ./fork\n")
                .unwrap(),
        );
        assert_eq!(replaced.len(), 1);
        assert!(replaced[0].local);
        assert_eq!(replaced[0].local_dir, "fork");
        let fork = build_go_workspace_index(
            vec![index_module(
                "modA",
                "modA/go.mod",
                &parse_go_mod(b"module example.com/a\ngo 1.22.0\n").unwrap(),
            )],
            replaced,
            &sources(&[
                (
                    "modA/main.go",
                    "package main\n\nimport \"example.com/b/pkg\"\n",
                ),
                ("fork/pkg/p.go", "package pkg\n\nfunc Hi() {}\n"),
                ("modB/pkg/p.go", "package pkg\n\nfunc Hi() {}\n"),
            ]),
            MAX,
        );
        assert_eq!(
            resolve_go_import(
                &fork.modules,
                &fork.work_replaces,
                &fork.packages,
                "example.com/b/pkg"
            ),
            GoImportTarget::Resolved("example.com/b/pkg".to_string())
        );
        let fork_pkg = fork
            .packages
            .iter()
            .find(|pkg| pkg.import_path == "example.com/b/pkg")
            .unwrap();
        assert_eq!(fork_pkg.dir, "fork/pkg");
    }

    #[test]
    fn mod_replace_is_local_dir() {
        let parsed = parse_go_mod(
            b"module example.com/app\ngo 1.22.0\nreplace example.com/lib => ./third_party/lib\n",
        )
        .unwrap();
        let module = index_module(".", "go.mod", &parsed);
        assert!(module.replaces[0].local);
        assert_eq!(module.replaces[0].local_dir, "third_party/lib");
        let index = build_go_workspace_index(
            vec![module],
            Vec::new(),
            &sources(&[
                (
                    "main.go",
                    "package main\n\nimport \"example.com/lib/pkg\"\n",
                ),
                ("third_party/lib/pkg/p.go", "package pkg\n\nfunc Hi() {}\n"),
            ]),
            MAX,
        );
        assert!(
            import_graph(&index)
                .iter()
                .any(|(from, to)| { from == "main.go" && to == "example.com/lib/pkg" })
        );
    }

    #[test]
    fn embed_propagates_and_test_files_do_not() {
        let index = build_go_workspace_index(
            vec![root_module()],
            Vec::new(),
            &sources(&[
                (
                    "a/a.go",
                    "package a\n\n//go:embed data.txt\nvar Data string\n\nfunc Value() string { return Data }\n",
                ),
                (
                    "a/a_test.go",
                    "package a\n\n//go:embed secret.txt\nvar Secret string\n\nfunc TestValue(t *testing.T) {}\n",
                ),
                (
                    "b/b.go",
                    "package b\n\nimport \"example.com/app/a\"\n\nfunc Use() string { return a.Value() }\n",
                ),
            ]),
            MAX,
        );
        let pkg_a = index
            .packages
            .iter()
            .find(|pkg| pkg.import_path == "example.com/app/a")
            .unwrap();
        assert!(pkg_a.embed_patterns.contains(&"data.txt".to_string()));
        assert!(
            pkg_a
                .test_embed_patterns
                .contains(&"secret.txt".to_string())
        );
        assert!(!pkg_a.embed_patterns.contains(&"secret.txt".to_string()));
        let embed = packages_affected_by(&index, "a/data.txt");
        assert!(embed.contains("example.com/app/a"));
        assert!(embed.contains("example.com/app/b"));
        assert!(embed_matches("a", "data.txt", "a/data.txt"));
        assert!(embed_matches("a", "static/*", "a/static/logo.txt"));
        assert!(!embed_matches("a", "static/*", "a/static/nested/logo.txt"));
        let test_edit = packages_affected_by(&index, "a/a_test.go");
        assert!(test_edit.contains("example.com/app/a"));
        assert!(!test_edit.contains("example.com/app/b"));
        let secret = packages_affected_by(&index, "a/secret.txt");
        assert!(secret.contains("example.com/app/a"));
        assert!(!secret.contains("example.com/app/b"));
        let testdata = packages_affected_by(&index, "a/testdata/fixture.json");
        assert_eq!(
            testdata.iter().cloned().collect::<Vec<_>>(),
            vec!["example.com/app/a".to_string()]
        );
        assert_eq!(
            widen_go_change(&index, "a/testdata/fixture.json"),
            Some((WideningScope::Package, "go_testdata"))
        );
        assert_eq!(
            widen_go_change(&index, "go.mod"),
            Some((WideningScope::Workspace, "go_config"))
        );
        assert_eq!(
            widen_go_change(&index, "go.work"),
            Some((WideningScope::Workspace, "go_config"))
        );
        assert_eq!(
            widen_go_change(&index, "xqua.lock"),
            Some((WideningScope::Workspace, "go_config"))
        );
        assert_eq!(widen_go_change(&index, "a/data.txt"), None);
        assert!(!is_go_path("vendor/x.go"));
        assert!(!is_go_path("a/_skip.go"));
        let raw = parse_go_file_bytes("a.go", &[0xff, 0xfe], MAX);
        assert_eq!(raw.file.parse_status, ParseStatus::NonUtf8);
        let bad = parse_go_file_bytes("a.go", b"package p\n}\n", MAX);
        assert_eq!(bad.file.parse_status, ParseStatus::SyntaxError);
        let big = parse_go_file_bytes("a.go", b"package p\nfunc F() {}\n", 4);
        assert_eq!(big.file.parse_status, ParseStatus::TooLarge);
    }
}
