//! Cargo `metadata --format-version 1` data model, PackageId formatting,
//! TOML-to-JSON conversion, and manifest/workspace metadata extraction.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fmt::Write as _,
    path::{Path, PathBuf},
};

use serde::Serialize;
use toml_edit::{Item, TableLike, Value};
use xqua_os::{Error, Host, Result};

use crate::{
    build_manifest::{
        BuildDepKind, BuildManifest, BuildScript, FeatureValue, Root, array_of_tables, as_table,
        bool_or_true, exists_dir, exists_file, load_manifest_docs, parse_build_manifest_from_docs,
        parse_error, path_text, relative_to, root_from_docs, string_list,
    },
    cfg::{Cfg, CfgExpr, Platform},
    manifest::{normalize, read_document},
};

/// Maximum recursion depth for TOML-to-JSON `[package.metadata]` and
/// `[workspace.metadata]` conversion.
pub const MAX_METADATA_DEPTH: usize = 128;

/// Cargo crates.io registry source string.
pub const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// Format a `Platform` with `cargo_platform`'s exact `Display` spacing
/// (`cfg(key = "val")`) for Cargo metadata v1 parity.
fn format_platform_for_cargo(platform: &Platform) -> String {
    match platform {
        Platform::Name(name) => name.clone(),
        Platform::Cfg(expr) => format!("cfg({})", format_cfg_expr(expr)),
    }
}

fn format_cfg_expr(expr: &CfgExpr) -> String {
    match expr {
        CfgExpr::Not(inner) => format!("not({})", format_cfg_expr(inner)),
        CfgExpr::All(items) => format!(
            "all({})",
            items
                .iter()
                .map(format_cfg_expr)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        CfgExpr::Any(items) => format!(
            "any({})",
            items
                .iter()
                .map(format_cfg_expr)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        CfgExpr::Value(Cfg::Name(name)) => name.clone(),
        CfgExpr::Value(Cfg::KeyPair(key, value)) => format!("{key} = \"{value}\""),
    }
}

/// Format a Cargo 1.77+ path `PackageId`:
/// `path+file://<url_encoded_abs_dir>#<version>` when the last unencoded
/// directory segment equals `name`, else
/// `path+file://<url_encoded_abs_dir>#<name>@<version>`.
pub fn format_path_package_id(dir: &Path, name: &str, version: &semver::Version) -> String {
    let simplified = xqua_os::simplify_windows_verbatim(dir.to_path_buf());
    let slash_path = simplified.to_string_lossy().replace('\\', "/");
    let abs_path = if slash_path.starts_with('/') {
        slash_path
    } else {
        format!("/{slash_path}")
    };
    let encoded = percent_encode_file_path(&abs_path);
    let last_segment_matches = simplified.file_name().and_then(OsStr::to_str) == Some(name);
    if last_segment_matches {
        format!("path+file://{encoded}#{version}")
    } else {
        format!("path+file://{encoded}#{name}@{version}")
    }
}

/// Format a Cargo 1.77+ crates.io registry `PackageId`:
/// `registry+https://github.com/rust-lang/crates.io-index#<name>@<version>`.
pub fn format_registry_package_id(name: &str, version: &semver::Version) -> String {
    format!("{CRATES_IO_SOURCE}#{name}@{version}")
}

fn percent_encode_file_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
            )
        {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Convert a `toml_edit::Item` table or value into `serde_json::Value` with a
/// hard recursion cap (`MAX_METADATA_DEPTH`). Returns `metadata.depth_exceeded`
/// on overflow.
pub fn toml_item_to_json(item: &Item, path: &Path) -> Result<serde_json::Value> {
    item_to_json(item, path, 0)
}

fn depth_exceeded(path: &Path) -> Error {
    Error::operational(
        "metadata.depth_exceeded",
        format!(
            "{}: metadata nesting exceeds maximum depth ({MAX_METADATA_DEPTH})",
            path.display()
        ),
    )
}

fn item_to_json(item: &Item, path: &Path, depth: usize) -> Result<serde_json::Value> {
    if depth > MAX_METADATA_DEPTH {
        return Err(depth_exceeded(path));
    }
    match item {
        Item::None => Ok(serde_json::Value::Null),
        Item::Value(value) => value_to_json(value, path, depth),
        Item::Table(table) => table_to_json(table, path, depth),
        Item::ArrayOfTables(array) => {
            if depth + 1 > MAX_METADATA_DEPTH {
                return Err(depth_exceeded(path));
            }
            let mut out = Vec::with_capacity(array.len());
            for table in array.iter() {
                out.push(table_to_json(table, path, depth + 1)?);
            }
            Ok(serde_json::Value::Array(out))
        }
    }
}

fn table_to_json(table: &dyn TableLike, path: &Path, depth: usize) -> Result<serde_json::Value> {
    if depth > MAX_METADATA_DEPTH {
        return Err(depth_exceeded(path));
    }
    let mut map = serde_json::Map::new();
    for (key, item) in table.iter() {
        map.insert(key.to_string(), item_to_json(item, path, depth + 1)?);
    }
    Ok(serde_json::Value::Object(map))
}

fn value_to_json(value: &Value, path: &Path, depth: usize) -> Result<serde_json::Value> {
    if depth > MAX_METADATA_DEPTH {
        return Err(depth_exceeded(path));
    }
    match value {
        Value::String(s) => Ok(serde_json::Value::String(s.value().clone())),
        Value::Integer(i) => Ok(serde_json::Value::Number((*i.value()).into())),
        Value::Float(f) => serde_json::Number::from_f64(*f.value())
            .map(serde_json::Value::Number)
            .ok_or_else(|| parse_error(path, "non-finite float in metadata")),
        Value::Boolean(b) => Ok(serde_json::Value::Bool(*b.value())),
        Value::Datetime(dt) => Ok(serde_json::Value::String(dt.value().to_string())),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for elem in arr.iter() {
                out.push(value_to_json(elem, path, depth + 1)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        Value::InlineTable(tbl) => table_to_json(tbl, path, depth),
    }
}

/// Top-level Cargo metadata v1 document (`cargo metadata --format-version 1`).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CargoMetadataV1 {
    pub packages: Vec<MetadataPackage>,
    pub workspace_members: Vec<String>,
    pub workspace_default_members: Vec<String>,
    pub resolve: Option<MetadataResolve>,
    pub target_directory: String,
    pub build_directory: String,
    pub version: u32,
    pub workspace_root: String,
    pub metadata: serde_json::Value,
}

/// One package in Cargo metadata v1 output.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MetadataPackage {
    pub name: String,
    pub version: String,
    pub id: String,
    pub license: Option<String>,
    pub license_file: Option<String>,
    pub description: Option<String>,
    pub source: Option<String>,
    pub dependencies: Vec<MetadataDep>,
    pub targets: Vec<MetadataTarget>,
    pub features: BTreeMap<String, Vec<String>>,
    pub manifest_path: String,
    pub metadata: serde_json::Value,
    pub publish: Option<Vec<String>>,
    pub authors: Vec<String>,
    pub categories: Vec<String>,
    pub keywords: Vec<String>,
    pub readme: Option<String>,
    pub repository: Option<String>,
    pub homepage: Option<String>,
    pub documentation: Option<String>,
    pub edition: String,
    pub links: Option<String>,
    pub default_run: Option<String>,
    pub rust_version: Option<String>,
}

/// One declared dependency in `MetadataPackage::dependencies`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MetadataDep {
    pub name: String,
    pub source: Option<String>,
    pub req: String,
    pub kind: Option<String>,
    pub rename: Option<String>,
    pub optional: bool,
    pub uses_default_features: bool,
    pub features: Vec<String>,
    pub target: Option<String>,
    pub registry: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// One target in `MetadataPackage::targets`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MetadataTarget {
    pub kind: Vec<String>,
    pub crate_types: Vec<String>,
    pub name: String,
    pub src_path: String,
    pub edition: String,
    #[serde(rename = "required-features", skip_serializing_if = "Vec::is_empty")]
    pub required_features: Vec<String>,
    pub doc: bool,
    pub doctest: bool,
    pub test: bool,
}

/// Resolved dependency graph in Cargo metadata v1 output.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MetadataResolve {
    pub nodes: Vec<ResolveNode>,
    pub root: Option<String>,
}

/// One resolved package node in `MetadataResolve::nodes`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ResolveNode {
    pub id: String,
    pub dependencies: Vec<String>,
    pub deps: Vec<NodeDep>,
    pub features: Vec<String>,
}

/// One resolved dependency edge in `ResolveNode::deps`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct NodeDep {
    pub name: String,
    pub pkg: String,
    pub dep_kinds: Vec<DepKindInfo>,
}

/// Kind and target platform qualifier on a `NodeDep`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct DepKindInfo {
    pub kind: Option<String>,
    pub target: Option<String>,
}

/// Workspace-root metadata needed for `xqua metadata` (lightweight; does not
/// reject custom profile keys that native build refuses).
#[derive(Clone, Debug)]
pub struct WorkspaceRootMeta {
    pub has_root_package: bool,
    pub resolver: Option<String>,
    pub default_members: Option<Vec<PathBuf>>,
    pub workspace_metadata: serde_json::Value,
}

/// Parse `[workspace.metadata]`, `resolver`, `default-members`, and root-package
/// presence without rejecting `[profile.*]` keys that only affect native
/// compilation.
pub fn parse_workspace_root_meta(
    host: &Host<'_>,
    root_manifest: &Path,
) -> Result<WorkspaceRootMeta> {
    let root_manifest = normalize(root_manifest);
    let dir = root_manifest
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let doc = read_document(host, &root_manifest)?;
    let has_root_package = as_table(doc.get("package")).is_some();
    let workspace = as_table(doc.get("workspace"));
    let resolver = workspace
        .and_then(|ws| ws.get("resolver"))
        .or_else(|| as_table(doc.get("package")).and_then(|p| p.get("resolver")))
        .and_then(Item::as_str)
        .map(str::to_string);
    let default_members = match workspace.and_then(|ws| ws.get("default-members")) {
        Some(item) => {
            let patterns = string_list(item, &root_manifest, "workspace.default-members")?;
            let mut dirs = Vec::new();
            let mut seen = BTreeSet::new();
            for pattern in patterns {
                if pattern.contains(['{', '}', '!', '\\']) {
                    return Err(Error::operational(
                        "manifest.glob_unsupported",
                        format!(
                            "workspace.default-members pattern {pattern:?} uses unsupported glob syntax"
                        ),
                    ));
                }
                if pattern.contains(['*', '?', '[']) {
                    let components: Vec<&str> =
                        pattern.split('/').filter(|c| !c.is_empty()).collect();
                    let mut matches = Vec::new();
                    walk_glob(host, &dir, &components, &mut matches);
                    matches.sort();
                    for matched in matches {
                        let norm = normalize(&matched);
                        if seen.insert(norm.clone()) {
                            dirs.push(norm);
                        }
                    }
                } else {
                    let norm = normalize(&dir.join(&pattern));
                    if seen.insert(norm.clone()) {
                        dirs.push(norm);
                    }
                }
            }
            Some(dirs)
        }
        None => None,
    };
    let workspace_metadata = match workspace.and_then(|ws| ws.get("metadata")) {
        Some(item) => toml_item_to_json(item, &root_manifest)?,
        None => serde_json::Value::Null,
    };
    Ok(WorkspaceRootMeta {
        has_root_package,
        resolver,
        default_members,
        workspace_metadata,
    })
}

/// Parse one workspace member or external path package into both
/// [`MetadataPackage`] (for output) and [`BuildManifest`] (for feature
/// resolution when resolved mode runs).
///
/// Inherits all 14 Cargo-inheritable `[package]` fields (`authors`, `categories`,
/// `description`, `documentation`, `edition`, `homepage`, `keywords`, `license`,
/// `license-file`, `publish`, `readme`, `repository`, `rust-version`, `version`)
/// and `[dependencies]` workspace inheritance when `workspace_root` is `Some`.
pub fn parse_path_package_metadata(
    host: &Host<'_>,
    manifest_path: &Path,
    workspace_root: Option<&Path>,
) -> Result<(MetadataPackage, BuildManifest)> {
    parse_package_metadata_inner(host, manifest_path, workspace_root, false)
}

/// Parse one vendored crates.io package (already normalized by Cargo at publish
/// time).
pub fn parse_registry_package_metadata(
    host: &Host<'_>,
    manifest_path: &Path,
) -> Result<(MetadataPackage, BuildManifest)> {
    parse_package_metadata_inner(host, manifest_path, None, true)
}

fn parse_package_metadata_inner(
    host: &Host<'_>,
    manifest_path: &Path,
    workspace_root: Option<&Path>,
    is_registry: bool,
) -> Result<(MetadataPackage, BuildManifest)> {
    let ws_manifest = workspace_root.map(|p| {
        if p.file_name() == Some(OsStr::new("Cargo.toml")) {
            p.to_path_buf()
        } else {
            p.join("Cargo.toml")
        }
    });
    let docs = load_manifest_docs(host, manifest_path, ws_manifest.as_deref())?;
    let bm = parse_build_manifest_from_docs(host, &docs)?;
    let root = root_from_docs(&docs);
    let root_ref = root.as_ref();
    let package = as_table(docs.doc.get("package"))
        .ok_or_else(|| parse_error(&docs.manifest_path, "no [package] table"))?;

    let id = if is_registry {
        format_registry_package_id(&bm.name, &bm.version)
    } else {
        let canon_dir = canon_or_norm(host, &bm.dir);
        format_path_package_id(&canon_dir, &bm.name, &bm.version)
    };
    let source = is_registry.then(|| CRATES_IO_SOURCE.to_string());

    let authors = inherited_string_list(package, "authors", root_ref, &docs.manifest_path)?;
    let categories = inherited_string_list(package, "categories", root_ref, &docs.manifest_path)?;
    let keywords = inherited_string_list(package, "keywords", root_ref, &docs.manifest_path)?;

    let description = opt_non_empty(bm.package_fields.get("DESCRIPTION"));
    let homepage = opt_non_empty(bm.package_fields.get("HOMEPAGE"));
    let license = opt_non_empty(bm.package_fields.get("LICENSE"));
    let license_file = opt_non_empty(bm.package_fields.get("LICENSE_FILE"));
    let repository = opt_non_empty(bm.package_fields.get("REPOSITORY"));
    let documentation = crate::build_manifest::package_string(
        package,
        "documentation",
        root_ref,
        &docs.manifest_path,
    )?;

    let publish = parse_publish(package, root_ref, &docs.manifest_path)?;
    let readme = parse_readme(
        host,
        package,
        root_ref,
        &docs.dir,
        &docs.root_dir,
        &docs.manifest_path,
    )?;

    let default_run = match package.get("default-run") {
        None => None,
        Some(item) => Some(
            item.as_str()
                .ok_or_else(|| {
                    parse_error(&docs.manifest_path, "package.default-run must be a string")
                })?
                .to_string(),
        ),
    };

    let metadata = match package.get("metadata") {
        Some(item) => toml_item_to_json(item, &docs.manifest_path)?,
        None => serde_json::Value::Null,
    };

    let dependencies = bm
        .deps
        .iter()
        .map(|dep| {
            let dep_path = if is_registry {
                None
            } else {
                dep.path
                    .as_ref()
                    .map(|p| canon_or_norm(host, p).to_string_lossy().into_owned())
            };
            MetadataDep {
                name: dep.package.clone(),
                source: if is_registry || dep.path.is_none() {
                    Some(CRATES_IO_SOURCE.to_string())
                } else {
                    None
                },
                req: dep
                    .version_req
                    .as_ref()
                    .map_or_else(|| "*".to_string(), ToString::to_string),
                kind: match dep.kind {
                    BuildDepKind::Normal => None,
                    BuildDepKind::Build => Some("build".to_string()),
                    BuildDepKind::Dev => Some("dev".to_string()),
                },
                rename: (dep.name != dep.package).then(|| dep.name.clone()),
                optional: dep.optional,
                uses_default_features: dep.default_features,
                features: dep.features.clone(),
                target: dep.platform.as_ref().map(format_platform_for_cargo),
                registry: None,
                path: dep_path,
            }
        })
        .collect();

    let targets = collect_targets(host, &docs.doc, package, &bm)?;

    let features = bm
        .features
        .iter()
        .map(|(feat, values)| {
            let rendered = values
                .iter()
                .map(|val| match val {
                    FeatureValue::Feature(s) => s.clone(),
                    FeatureValue::Dep(d) => format!("dep:{d}"),
                    FeatureValue::DepFeature { dep, feature, weak } => {
                        if *weak {
                            format!("{dep}?/{feature}")
                        } else {
                            format!("{dep}/{feature}")
                        }
                    }
                })
                .collect();
            (feat.clone(), rendered)
        })
        .collect();

    let pkg = MetadataPackage {
        name: bm.name.clone(),
        version: bm.version.to_string(),
        id,
        license,
        license_file,
        description,
        source,
        dependencies,
        targets,
        features,
        manifest_path: xqua_os::simplify_windows_verbatim(bm.manifest_path.clone())
            .to_string_lossy()
            .into_owned(),
        metadata,
        publish,
        authors,
        categories,
        keywords,
        readme,
        repository,
        homepage,
        documentation,
        edition: bm.edition.clone(),
        links: bm.links.clone(),
        default_run,
        rust_version: bm.rust_version.clone(),
    };
    Ok((pkg, bm))
}

fn opt_non_empty(value: Option<&String>) -> Option<String> {
    value.filter(|s| !s.is_empty()).cloned()
}

fn canon_or_norm(host: &Host<'_>, path: &Path) -> PathBuf {
    host.fs
        .canonicalize(path)
        .map(xqua_os::simplify_windows_verbatim)
        .unwrap_or_else(|_| normalize(path))
}

fn inherited_string_list(
    package: &dyn TableLike,
    key: &str,
    root: Option<&Root<'_>>,
    path: &Path,
) -> Result<Vec<String>> {
    match crate::build_manifest::package_item(package, key, root, path)? {
        Some((item, _)) => string_list(item, path, &format!("package.{key}")),
        None => Ok(Vec::new()),
    }
}

fn parse_publish(
    package: &dyn TableLike,
    root: Option<&Root<'_>>,
    path: &Path,
) -> Result<Option<Vec<String>>> {
    match crate::build_manifest::package_item(package, "publish", root, path)? {
        None => Ok(None),
        Some((item, _)) => match item.as_bool() {
            Some(true) => Ok(None),
            Some(false) => Ok(Some(Vec::new())),
            None if item.as_array().is_some() => {
                Ok(Some(string_list(item, path, "package.publish")?))
            }
            None => Err(parse_error(
                path,
                "package.publish must be a bool or array of strings",
            )),
        },
    }
}

fn parse_readme(
    host: &Host<'_>,
    package: &dyn TableLike,
    root: Option<&Root<'_>>,
    dir: &Path,
    root_dir: &Path,
    path: &Path,
) -> Result<Option<String>> {
    match crate::build_manifest::package_item(package, "readme", root, path)? {
        None => Ok(None),
        Some((item, inherited)) => match (item.as_str(), item.as_bool()) {
            (Some(text), _) if inherited => {
                let target = normalize(&root_dir.join(text));
                Ok(Some(path_text(
                    &relative_to(dir, &target).unwrap_or(target),
                )))
            }
            (Some(text), _) => Ok(Some(text.to_string())),
            (None, Some(false)) => Ok(None),
            (None, Some(true)) => {
                if inherited {
                    let target = root_dir.join("README.md");
                    if exists_file(host, &target) {
                        Ok(Some(path_text(
                            &relative_to(dir, &target).unwrap_or(target),
                        )))
                    } else {
                        Ok(None)
                    }
                } else if exists_file(host, &dir.join("README.md")) {
                    Ok(Some("README.md".to_string()))
                } else {
                    Ok(None)
                }
            }
            _ => Err(parse_error(path, "package.readme must be a string or bool")),
        },
    }
}

fn bool_or_false(
    table: Option<&dyn TableLike>,
    key: &str,
    path: &Path,
    what: &str,
) -> Result<bool> {
    match table.and_then(|t| t.get(key)) {
        None => Ok(false),
        Some(item) => item
            .as_bool()
            .ok_or_else(|| parse_error(path, format!("{what} must be a bool"))),
    }
}

fn collect_targets(
    host: &Host<'_>,
    doc: &toml_edit::DocumentMut,
    package: &dyn TableLike,
    bm: &BuildManifest,
) -> Result<Vec<MetadataTarget>> {
    let mut targets = Vec::new();
    let path = &bm.manifest_path;

    if let Some(lib) = &bm.lib {
        let lib_table = as_table(doc.get("lib"));
        let doc_flag = bool_or_true(lib_table, "doc", path, "lib.doc")?;
        let doctest_kind_ok = lib
            .crate_types
            .iter()
            .any(|k| matches!(k.as_str(), "lib" | "rlib" | "proc-macro"));
        let kind = if lib.proc_macro {
            vec!["proc-macro".to_string()]
        } else {
            lib.crate_types.clone()
        };
        targets.push(MetadataTarget {
            kind,
            crate_types: lib.crate_types.clone(),
            name: lib.name.clone(),
            src_path: abs_src_path(&bm.dir, &lib.path),
            edition: lib.edition.clone(),
            required_features: Vec::new(),
            doc: doc_flag,
            doctest: lib.doctest && doctest_kind_ok,
            test: lib.test,
        });
    }

    let explicit_bins = array_of_tables(doc, "bin", path)?;
    for (idx, bin) in bm.bins.iter().enumerate() {
        let explicit = explicit_bins.get(idx).copied();
        let doc_flag = bool_or_true(explicit, "doc", path, "bin.doc")?;
        targets.push(MetadataTarget {
            kind: vec!["bin".to_string()],
            crate_types: vec!["bin".to_string()],
            name: bin.name.clone(),
            src_path: abs_src_path(&bm.dir, &bin.path),
            edition: bin.edition.clone(),
            required_features: bin.required_features.clone(),
            doc: doc_flag,
            doctest: false,
            test: bin.test,
        });
    }

    targets.extend(parse_extra_targets(
        host,
        doc,
        package,
        &bm.edition,
        &bm.dir,
        path,
        ExtraKind::Example,
    )?);

    let explicit_tests = array_of_tables(doc, "test", path)?;
    for (idx, test) in bm.tests.iter().enumerate() {
        let explicit = explicit_tests.get(idx).copied();
        let doc_flag = bool_or_false(explicit, "doc", path, "test.doc")?;
        let test_flag = bool_or_true(explicit, "test", path, "test.test")?;
        targets.push(MetadataTarget {
            kind: vec!["test".to_string()],
            crate_types: vec!["bin".to_string()],
            name: test.name.clone(),
            src_path: abs_src_path(&bm.dir, &test.path),
            edition: test.edition.clone(),
            required_features: test.required_features.clone(),
            doc: doc_flag,
            doctest: false,
            test: test_flag,
        });
    }

    targets.extend(parse_extra_targets(
        host,
        doc,
        package,
        &bm.edition,
        &bm.dir,
        path,
        ExtraKind::Bench,
    )?);

    if let BuildScript::Path(rel) = &bm.build {
        let stem = rel.file_stem().and_then(OsStr::to_str).unwrap_or("build");
        targets.push(MetadataTarget {
            kind: vec!["custom-build".to_string()],
            crate_types: vec!["bin".to_string()],
            name: format!("build-script-{stem}"),
            src_path: abs_src_path(&bm.dir, rel),
            edition: bm.edition.clone(),
            required_features: Vec::new(),
            doc: false,
            doctest: false,
            test: false,
        });
    }

    Ok(targets)
}

fn abs_src_path(pkg_dir: &Path, rel: &Path) -> String {
    xqua_os::simplify_windows_verbatim(normalize(&pkg_dir.join(rel)))
        .to_string_lossy()
        .into_owned()
}

#[derive(Clone, Copy)]
enum ExtraKind {
    Example,
    Bench,
}

fn parse_extra_targets(
    host: &Host<'_>,
    doc: &toml_edit::DocumentMut,
    package: &dyn TableLike,
    edition: &str,
    dir: &Path,
    path: &Path,
    kind: ExtraKind,
) -> Result<Vec<MetadataTarget>> {
    let (section, folder, auto_key, default_test) = match kind {
        ExtraKind::Example => ("example", "examples", "autoexamples", false),
        ExtraKind::Bench => ("bench", "benches", "autobenches", false),
    };
    let mut out = Vec::new();
    let mut explicit_names = BTreeSet::new();
    let mut explicit_paths = BTreeSet::new();

    for table in array_of_tables(doc, section, path)? {
        let target_name = table
            .get("name")
            .and_then(Item::as_str)
            .ok_or_else(|| parse_error(path, format!("a [[{section}]] entry has no name")))?
            .to_string();
        let rel_path = match table.get("path").and_then(Item::as_str) {
            Some(text) => PathBuf::from(text),
            None => {
                let candidates = [
                    PathBuf::from(format!("{folder}/{target_name}.rs")),
                    PathBuf::from(format!("{folder}/{target_name}/main.rs")),
                ];
                candidates
                    .into_iter()
                    .find(|candidate| exists_file(host, &dir.join(candidate)))
                    .ok_or_else(|| {
                        parse_error(
                            path,
                            format!("cannot find the source of {section} {target_name}"),
                        )
                    })?
            }
        };
        let required_features = match table.get("required-features") {
            Some(item) => string_list(item, path, &format!("{section}.required-features"))?,
            None => Vec::new(),
        };
        let target_edition = table
            .get("edition")
            .and_then(Item::as_str)
            .unwrap_or(edition)
            .to_string();
        let doc_flag = bool_or_false(Some(table), "doc", path, &format!("{section}.doc"))?;
        let test_flag = match table.get("test") {
            None => default_test,
            Some(item) => item
                .as_bool()
                .ok_or_else(|| parse_error(path, format!("{section}.test must be a bool")))?,
        };
        let crate_types = match kind {
            ExtraKind::Example => {
                match table.get("crate-type").or_else(|| table.get("crate_type")) {
                    Some(item) => string_list(item, path, "example.crate-type")?,
                    None => vec!["bin".to_string()],
                }
            }
            ExtraKind::Bench => vec!["bin".to_string()],
        };
        explicit_names.insert(target_name.clone());
        explicit_paths.insert(rel_path.clone());
        out.push(MetadataTarget {
            kind: vec![section.to_string()],
            crate_types,
            name: target_name,
            src_path: abs_src_path(dir, &rel_path),
            edition: target_edition,
            required_features,
            doc: doc_flag,
            doctest: false,
            test: test_flag,
        });
    }

    let auto_enabled = package
        .get(auto_key)
        .and_then(Item::as_bool)
        .unwrap_or(!(edition == "2015" && !out.is_empty()));
    if !auto_enabled {
        return Ok(out);
    }

    let mut discovered: BTreeMap<String, PathBuf> = BTreeMap::new();
    let scan_dir = dir.join(folder);
    if exists_dir(host, &scan_dir)
        && let Ok(entries) = host.fs.read_dir(&scan_dir)
    {
        for entry in entries {
            if entry.is_dir {
                let main = PathBuf::from(format!("{folder}/{}/main.rs", entry.name));
                if exists_file(host, &dir.join(&main)) {
                    discovered.entry(entry.name.clone()).or_insert(main);
                }
            } else if let Some(stem) = entry.name.strip_suffix(".rs") {
                let rel = PathBuf::from(format!("{folder}/{}", entry.name));
                if exists_file(host, &dir.join(&rel)) {
                    discovered.insert(stem.to_string(), rel);
                }
            }
        }
    }
    for (target_name, rel_path) in discovered {
        if explicit_names.contains(&target_name) || explicit_paths.contains(&rel_path) {
            continue;
        }
        out.push(MetadataTarget {
            kind: vec![section.to_string()],
            crate_types: vec!["bin".to_string()],
            name: target_name,
            src_path: abs_src_path(dir, &rel_path),
            edition: edition.to_string(),
            required_features: Vec::new(),
            doc: false,
            doctest: false,
            test: default_test,
        });
    }
    Ok(out)
}

fn walk_glob(host: &Host<'_>, current: &Path, components: &[&str], out: &mut Vec<PathBuf>) {
    if components.is_empty() {
        if host.fs.metadata(&current.join("Cargo.toml")).is_ok() {
            out.push(current.to_path_buf());
        }
        return;
    }
    let (first, rest) = components.split_first().expect("non-empty");
    if *first == "**" {
        walk_glob(host, current, rest, out);
        if let Ok(entries) = host.fs.read_dir(current) {
            for entry in entries {
                if entry.is_dir {
                    walk_glob(host, &current.join(&entry.name), components, out);
                }
            }
        }
        return;
    }
    if first.contains(['*', '?', '[']) {
        if let Ok(entries) = host.fs.read_dir(current) {
            for entry in entries {
                if entry.is_dir && component_match(first.as_bytes(), entry.name.as_bytes()) {
                    walk_glob(host, &current.join(&entry.name), rest, out);
                }
            }
        }
        return;
    }
    let child = current.join(first);
    if host.fs.metadata(&child).is_ok() {
        walk_glob(host, &child, rest, out);
    }
}

fn component_match(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.first() {
        None => text.is_empty(),
        Some(b'*') => {
            component_match(&pattern[1..], text)
                || (!text.is_empty() && component_match(pattern, &text[1..]))
        }
        Some(b'?') => !text.is_empty() && component_match(&pattern[1..], &text[1..]),
        Some(b'[') => {
            let Some((matched, consumed)) = match_class(&pattern[1..], text.first().copied())
            else {
                return false;
            };
            matched && component_match(&pattern[consumed + 2..], text.get(1..).unwrap_or(&[]))
        }
        Some(byte) => text.first() == Some(byte) && component_match(&pattern[1..], &text[1..]),
    }
}

fn match_class(pattern: &[u8], byte: Option<u8>) -> Option<(bool, usize)> {
    let byte = byte?;
    let mut index = 0;
    while index < pattern.len() {
        if pattern[index] == b']' {
            return Some((false, index));
        }
        if index + 2 < pattern.len() && pattern[index + 1] == b'-' && pattern[index + 2] != b']' {
            if pattern[index] <= byte && byte <= pattern[index + 2] {
                let mut end = index + 3;
                while end < pattern.len() && pattern[end] != b']' {
                    end += 1;
                }
                return Some((true, end));
            }
            index += 3;
            continue;
        }
        if pattern[index] == byte {
            let mut end = index + 1;
            while end < pattern.len() && pattern[end] != b']' {
                end += 1;
            }
            return Some((true, end));
        }
        index += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        xqua_test_support::scratch(&format!("eco-metadata-{tag}"))
    }

    #[test]
    fn test_format_package_ids() {
        let v = semver::Version::new(1, 2, 3);
        assert_eq!(
            format_path_package_id(Path::new("/ws/crates/my-app"), "my-app", &v),
            "path+file:///ws/crates/my-app#1.2.3"
        );
        assert_eq!(
            format_path_package_id(Path::new("/ws/crates/app-dir"), "my-app", &v),
            "path+file:///ws/crates/app-dir#my-app@1.2.3"
        );
        assert_eq!(
            format_path_package_id(Path::new("/ws/my space/a#b%c?d"), "d", &v),
            "path+file:///ws/my%20space/a%23b%25c%3Fd#a#b%c?d@1.2.3".replace("#a#b%c?d", "#d")
        );
        // Verify exact encoding when last segment differs and contains special chars.
        assert_eq!(
            format_path_package_id(Path::new("/ws/my space/a#b%c?d"), "pkg", &v),
            "path+file:///ws/my%20space/a%23b%25c%3Fd#pkg@1.2.3"
        );
        assert_eq!(
            format_registry_package_id("serde", &v),
            "registry+https://github.com/rust-lang/crates.io-index#serde@1.2.3"
        );
    }

    #[test]
    fn test_toml_item_to_json_depth_cap() {
        let path = Path::new("/ws/Cargo.toml");
        let build_nested = |depth: usize| -> Item {
            let mut item = Item::Value(Value::from(1));
            for _ in 0..depth {
                let mut tbl = toml_edit::Table::new();
                tbl.insert("k", item);
                item = Item::Table(tbl);
            }
            item
        };

        // 128 nested tables reach depth 128 at the leaf (allowed).
        let ok_item = build_nested(128);
        assert!(toml_item_to_json(&ok_item, path).is_ok());

        // 129 nested tables reach depth 129 at the leaf (exceeds MAX_METADATA_DEPTH = 128).
        let bad_item = build_nested(129);
        let err = toml_item_to_json(&bad_item, path).expect_err("depth exceeded");
        assert_eq!(err.code, "metadata.depth_exceeded");
        assert_eq!(err.exit, 2);
    }

    #[test]
    fn test_parse_workspace_and_packages_metadata() {
        let dir = scratch("workspace-and-pkg");
        let host = Host::real();
        std::fs::create_dir_all(dir.join("crates/app-dir/src/bin")).expect("mkdir");
        std::fs::create_dir_all(dir.join("crates/app-dir/examples")).expect("mkdir");
        std::fs::create_dir_all(dir.join("crates/app-dir/tests")).expect("mkdir");
        std::fs::create_dir_all(dir.join("crates/app-dir/benches")).expect("mkdir");
        std::fs::write(dir.join("README.md"), "# WS\n").expect("write");
        std::fs::write(
            dir.join("Cargo.toml"),
            r#"
[workspace]
resolver = "2"
members = ["crates/app-dir", "crates/my-lib"]
default-members = ["crates/app-*"]

[workspace.package]
version = "0.2.0"
edition = "2021"
authors = ["Team <t@example.com>"]
categories = ["development-tools"]
keywords = ["cli"]
license = "MIT"
publish = false
readme = true
repository = "https://example.com/repo"
homepage = "https://example.com"
documentation = "https://docs.rs/app"
description = "desc"
rust-version = "1.80"

[workspace.metadata]
team = "core"

[profile.custom]
inherits = "dev"
opt-level = 1
"#,
        )
        .expect("write root");

        std::fs::write(
            dir.join("crates/app-dir/Cargo.toml"),
            r#"
[package]
name = "my-app"
version.workspace = true
edition.workspace = true
authors.workspace = true
categories.workspace = true
keywords.workspace = true
license.workspace = true
publish.workspace = true
readme.workspace = true
repository.workspace = true
homepage.workspace = true
documentation.workspace = true
description.workspace = true
rust-version.workspace = true
default-run = "my-app"

[package.metadata.flow]
kind = "app"

[dependencies]
lib_alias = { package = "my-lib", path = "../my-lib" }
opt_dep = { version = "1.0", optional = true }
"#,
        )
        .expect("write app");
        std::fs::write(dir.join("crates/app-dir/src/main.rs"), "fn main() {}\n").expect("main");
        std::fs::write(dir.join("crates/app-dir/examples/ex.rs"), "fn main() {}\n").expect("ex");
        std::fs::write(
            dir.join("crates/app-dir/tests/it.rs"),
            "#[test] fn t() {}\n",
        )
        .expect("it");
        std::fs::write(dir.join("crates/app-dir/benches/b.rs"), "fn main() {}\n").expect("b");
        std::fs::write(dir.join("crates/app-dir/build.rs"), "fn main() {}\n").expect("build");

        std::fs::create_dir_all(dir.join("crates/my-lib/src")).expect("mkdir lib");
        std::fs::write(
            dir.join("crates/my-lib/Cargo.toml"),
            r#"
[package]
name = "my-lib"
version = "0.1.0"
edition = "2021"
publish = ["crates-io"]
readme = true
"#,
        )
        .expect("write lib");
        std::fs::write(dir.join("crates/my-lib/src/lib.rs"), "pub fn f() {}\n").expect("lib.rs");

        // parse_workspace_root_meta ignores [profile.custom] and expands default-members glob.
        let root_meta =
            parse_workspace_root_meta(&host, &dir.join("Cargo.toml")).expect("root meta");
        assert!(!root_meta.has_root_package);
        assert_eq!(root_meta.resolver.as_deref(), Some("2"));
        assert_eq!(
            root_meta.default_members,
            Some(vec![normalize(&dir.join("crates/app-dir"))])
        );
        assert_eq!(root_meta.workspace_metadata["team"], "core");

        let (app_meta, _) =
            parse_path_package_metadata(&host, &dir.join("crates/app-dir/Cargo.toml"), Some(&dir))
                .expect("app meta");
        assert_eq!(app_meta.name, "my-app");
        assert_eq!(app_meta.version, "0.2.0");
        assert!(app_meta.id.ends_with("#my-app@0.2.0"), "{}", app_meta.id);
        assert_eq!(app_meta.publish, Some(Vec::new()));
        assert_eq!(app_meta.readme.as_deref(), Some("../../README.md"));
        assert_eq!(app_meta.categories, vec!["development-tools"]);
        assert_eq!(app_meta.keywords, vec!["cli"]);
        assert_eq!(app_meta.default_run.as_deref(), Some("my-app"));
        assert_eq!(app_meta.metadata["flow"]["kind"], "app");
        assert_eq!(
            app_meta.features.get("opt_dep"),
            Some(&vec!["dep:opt_dep".to_string()])
        );

        let dep_lib = app_meta
            .dependencies
            .iter()
            .find(|d| d.name == "my-lib")
            .expect("my-lib dep");
        assert_eq!(dep_lib.rename.as_deref(), Some("lib_alias"));
        assert_eq!(dep_lib.req, "*");
        assert_eq!(dep_lib.source, None);
        assert!(dep_lib.path.is_some());

        let dep_opt = app_meta
            .dependencies
            .iter()
            .find(|d| d.name == "opt_dep")
            .expect("opt_dep");
        assert_eq!(dep_opt.source.as_deref(), Some(CRATES_IO_SOURCE));
        assert_eq!(dep_opt.req, "^1.0");
        assert!(dep_opt.optional);

        let bin_t = app_meta
            .targets
            .iter()
            .find(|t| t.kind == ["bin"])
            .expect("bin");
        assert_eq!(bin_t.name, "my-app");
        assert!(bin_t.doc);
        assert!(!bin_t.doctest);
        assert!(bin_t.test);

        let ex_t = app_meta
            .targets
            .iter()
            .find(|t| t.kind == ["example"])
            .expect("example");
        assert!(!ex_t.doc);
        assert!(!ex_t.doctest);
        assert!(!ex_t.test);

        let test_t = app_meta
            .targets
            .iter()
            .find(|t| t.kind == ["test"])
            .expect("test");
        assert!(!test_t.doc);
        assert!(!test_t.doctest);
        assert!(test_t.test);

        let bench_t = app_meta
            .targets
            .iter()
            .find(|t| t.kind == ["bench"])
            .expect("bench");
        assert!(!bench_t.doc);
        assert!(!bench_t.doctest);
        assert!(!bench_t.test);

        let build_t = app_meta
            .targets
            .iter()
            .find(|t| t.kind == ["custom-build"])
            .expect("custom-build");
        assert_eq!(build_t.name, "build-script-build");
        assert!(!build_t.doc);
        assert!(!build_t.doctest);
        assert!(!build_t.test);

        // Lib target preserves underscored name, readme=true without README.md -> None.
        let (lib_meta, _) =
            parse_path_package_metadata(&host, &dir.join("crates/my-lib/Cargo.toml"), Some(&dir))
                .expect("lib meta");
        assert_eq!(lib_meta.publish, Some(vec!["crates-io".to_string()]));
        assert_eq!(lib_meta.readme, None);
        let lib_t = lib_meta
            .targets
            .iter()
            .find(|t| t.kind == ["lib"])
            .expect("lib target");
        assert_eq!(lib_t.name, "my_lib");
        assert!(lib_t.doc);
        assert!(lib_t.doctest);
        assert!(lib_t.test);

        // Registry package metadata.
        let (reg_meta, _) =
            parse_registry_package_metadata(&host, &dir.join("crates/my-lib/Cargo.toml"))
                .expect("reg meta");
        assert_eq!(
            reg_meta.id,
            "registry+https://github.com/rust-lang/crates.io-index#my-lib@0.1.0"
        );
        assert_eq!(reg_meta.source.as_deref(), Some(CRATES_IO_SOURCE));
    }
}
