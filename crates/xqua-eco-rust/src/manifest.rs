//! Workspace discovery and the `Cargo.toml` scope fetch and lock consume: members,
//! inheritance, targets, dependencies, and the refusals the spec names.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::OsStr,
    path::{Component, Path, PathBuf},
};

use semver::{Version, VersionReq};
use toml_edit::{DocumentMut, Item, Table, Value};
use xqua_os::{Error, Host, Result};

use crate::lock::{CargoLock, LockSource};

/// The kind of dependency table a requirement came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepKind {
    /// `[dependencies]`.
    Normal,
    /// `[dev-dependencies]`.
    Dev,
    /// `[build-dependencies]`.
    Build,
}

/// One dependency requirement from a manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dependency {
    /// The table key, possibly a rename.
    pub name: String,
    /// The actual crate name (`package` override, else the key).
    pub package: String,
    /// The declared version requirement.
    pub version_req: Option<VersionReq>,
    /// The resolved absolute path for a path dependency.
    pub path: Option<PathBuf>,
    /// The git URL for a git dependency.
    pub git: Option<String>,
    /// The registry name for an alternate registry.
    pub registry: Option<String>,
    /// The declaring table.
    pub kind: DepKind,
}

/// One workspace member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// The package name.
    pub name: String,
    /// The package version after inheritance.
    pub version: Version,
    /// The member directory.
    pub dir: PathBuf,
    /// The member manifest path.
    pub manifest_path: PathBuf,
    /// Every dependency requirement, target-specific included.
    pub dependencies: Vec<Dependency>,
    /// Whether it is the root package or in `members`, not only a path
    /// dependency of another member.
    pub listed: bool,
}

/// A parsed workspace.
#[derive(Clone, Debug)]
pub struct Workspace {
    /// The workspace root directory.
    pub root: PathBuf,
    /// The root manifest path.
    pub manifest_path: PathBuf,
    /// Every member, sorted by name.
    pub members: Vec<Member>,
    /// `[workspace.package]` scalars, raw.
    pub workspace_package: BTreeMap<String, Value>,
    /// `[workspace.dependencies]`, keyed by table key.
    pub workspace_dependencies: BTreeMap<String, DependencySpec>,
    /// `[patch.<source>]` entries from the workspace root manifest.
    pub patches: Vec<PatchSpec>,
    /// Unknown-key warnings collected while parsing.
    pub warnings: Vec<String>,
}

/// One `[patch.<source>.<name>]` override entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchSpec {
    /// The `[patch.<source>]` key (for example `"crates-io"`).
    pub source: String,
    /// The dependency table key in `[patch.<source>]`.
    pub name: String,
    /// The patched crate name (`package` if renamed, otherwise `name`).
    pub package: String,
    /// Optional version requirement.
    pub version_req: Option<VersionReq>,
    /// Path override, resolved relative to the manifest directory.
    pub path: Option<PathBuf>,
    /// Registry override name.
    pub registry: Option<String>,
}

/// A raw dependency specification, before it is bound to a member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencySpec {
    /// The actual crate name.
    pub package: String,
    /// The version requirement text.
    pub version: Option<String>,
    /// A path relative to the workspace root.
    pub path: Option<String>,
    /// The git URL.
    pub git: Option<String>,
    /// The registry name.
    pub registry: Option<String>,
}

/// A parsed single manifest (root or member), used by discovery and closure.
#[derive(Clone, Debug)]
pub struct Manifest {
    /// The manifest path.
    pub path: PathBuf,
    /// Whether the manifest declares `[workspace]`.
    pub is_workspace: bool,
    /// The package name when present.
    pub package_name: Option<String>,
    /// The package version after inheritance. As in cargo, `0.0.0` when the
    /// manifest has none.
    pub package_version: Version,
    /// Explicit `package.workspace` directory.
    pub package_workspace: Option<PathBuf>,
    /// `[workspace.package]`.
    pub workspace_package: BTreeMap<String, Value>,
    /// `[workspace.dependencies]`.
    pub workspace_dependencies: BTreeMap<String, DependencySpec>,
    /// Members patterns.
    pub members: Vec<String>,
    /// Exclude patterns.
    pub exclude: Vec<String>,
    /// `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`, target specific.
    pub dependencies: Vec<Dependency>,
    /// `[patch.<source>]` entries.
    pub patches: Vec<PatchSpec>,
    /// The parsed document, kept for unknown-key warnings.
    pub document: DocumentMut,
}

/// Read a manifest's bytes into a document, refusing non-UTF-8, a BOM, and
/// parse errors with the spec's codes.
pub fn read_document(host: &Host<'_>, path: &Path) -> Result<DocumentMut> {
    let bytes = host.fs.read(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::operational(
                "manifest.path_missing",
                format!("{} does not exist", path.display()),
            )
        } else {
            Error::from_io("manifest.read", e)
        }
    })?;
    if bytes.starts_with(b"\xef\xbb\xbf") {
        return Err(Error::operational(
            "manifest.utf8",
            format!("{} starts with a byte order mark", path.display()),
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        Error::operational("manifest.utf8", format!("{} is not UTF-8", path.display()))
    })?;
    text.parse::<DocumentMut>()
        .map_err(|e| Error::operational("manifest.parse", format!("{}: {e}", path.display())))
}

fn text(value: &Item) -> Option<&str> {
    value.as_str()
}

fn table<'a>(doc: &'a DocumentMut, name: &str) -> Option<&'a Table> {
    doc.get(name).and_then(Item::as_table)
}

fn string_array(table: &Table, key: &str) -> Result<Vec<String>> {
    let Some(item) = table.get(key) else {
        return Ok(Vec::new());
    };
    let array = item.as_array().ok_or_else(|| {
        Error::operational(
            "manifest.parse",
            format!("{key} must be an array of strings"),
        )
    })?;
    array
        .iter()
        .map(|item| {
            item.as_str().map(str::to_string).ok_or_else(|| {
                Error::operational(
                    "manifest.parse",
                    format!("{key} must be an array of strings"),
                )
            })
        })
        .collect()
}

/// Parse `workspace.dependencies`.
fn workspace_dependencies(table: Option<&Table>) -> Result<BTreeMap<String, DependencySpec>> {
    let mut out = BTreeMap::new();
    let Some(table) = table else {
        return Ok(out);
    };
    for (key, item) in table.iter() {
        let spec = parse_dependency_spec(key, item, None)?;
        out.insert(key.to_string(), spec);
    }
    Ok(out)
}

fn parse_dependency_spec(
    key: &str,
    item: &Item,
    inherited: Option<&Item>,
) -> Result<DependencySpec> {
    let item = inherited.unwrap_or(item);
    if let Some(version) = item.as_str() {
        return Ok(DependencySpec {
            package: key.to_string(),
            version: Some(version.to_string()),
            path: None,
            git: None,
            registry: None,
        });
    }
    let table = item.as_table_like().ok_or_else(|| {
        Error::operational(
            "manifest.parse",
            format!("dependency {key} is neither a version string nor a table"),
        )
    })?;
    let package = table
        .get("package")
        .and_then(Item::as_str)
        .unwrap_or(key)
        .to_string();
    Ok(DependencySpec {
        package,
        version: table
            .get("version")
            .and_then(Item::as_str)
            .map(str::to_string),
        path: table.get("path").and_then(Item::as_str).map(str::to_string),
        git: table.get("git").and_then(Item::as_str).map(str::to_string),
        registry: table
            .get("registry")
            .and_then(Item::as_str)
            .map(str::to_string),
    })
}

fn inherited_scalar(
    table: &Table,
    key: &str,
    workspace_package: &BTreeMap<String, Value>,
    manifest_path: &Path,
) -> Result<Option<String>> {
    let Some(item) = table.get(key) else {
        return Ok(None);
    };
    if let Some(sub) = item.as_table_like() {
        let workspace = sub
            .get("workspace")
            .and_then(Item::as_bool)
            .unwrap_or(false);
        if workspace {
            return match workspace_package.get(key) {
                Some(Value::String(value)) => Ok(Some(value.value().clone())),
                Some(_) => Err(Error::operational(
                    "manifest.parse",
                    format!(
                        "{}: workspace.package.{key} must be a string",
                        manifest_path.display()
                    ),
                )),
                None => Err(Error::operational(
                    "manifest.parse",
                    format!(
                        "{}: {key}.workspace = true but workspace.package.{key} is missing",
                        manifest_path.display()
                    ),
                )),
            };
        }
        return Ok(None);
    }
    if let Some(value) = item.as_str() {
        return Ok(Some(value.to_string()));
    }
    Err(Error::operational(
        "manifest.parse",
        format!(
            "{}: {key} is neither a string nor a workspace inheritance table",
            manifest_path.display()
        ),
    ))
}

/// Parse one manifest. `workspace_package` supplies inheritance from the
/// workspace this manifest belongs to (or its own when it declares one).
pub fn parse_manifest(
    host: &Host<'_>,
    path: &Path,
    workspace_root_package: Option<&BTreeMap<String, Value>>,
    workspace_root: Option<&Path>,
    inherited_dependencies: Option<&BTreeMap<String, DependencySpec>>,
) -> Result<Manifest> {
    let document = read_document(host, path)?;
    if document.get("cargo-features").is_some() {
        return Err(Error::operational(
            "manifest.cargo_features_unsupported",
            format!("{} uses cargo-features", path.display()),
        ));
    }
    if document.get("replace").is_some() {
        return Err(Error::operational(
            "manifest.replace_unsupported",
            format!("{} uses [replace]", path.display()),
        ));
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    let patches = parse_patches(&document, dir, path)?;
    let is_workspace = document.get("workspace").is_some();
    let own_workspace_package = match table(&document, "workspace") {
        Some(workspace) => scalar_table(workspace.get("package").and_then(Item::as_table)),
        None => BTreeMap::new(),
    };
    let workspace_package: BTreeMap<String, Value> = if is_workspace {
        own_workspace_package
    } else {
        workspace_root_package.cloned().unwrap_or_default()
    };
    let package_table = table(&document, "package");
    let package_name = package_table
        .and_then(|package| package.get("name"))
        .and_then(text)
        .map(str::to_string);
    let package_version = match package_table {
        Some(package) => inherited_scalar(package, "version", &workspace_package, path)?
            .map(|version| {
                Version::parse(&version).map_err(|e| {
                    Error::operational(
                        "manifest.parse",
                        format!("{}: bad package version: {e}", path.display()),
                    )
                })
            })
            .transpose()?,
        None => None,
    }
    .unwrap_or(Version::new(0, 0, 0));
    let package_workspace = package_table
        .and_then(|package| package.get("workspace"))
        .and_then(text)
        .map(PathBuf::from);
    let members = match table(&document, "workspace") {
        Some(workspace) => string_array(workspace, "members")?,
        None => Vec::new(),
    };
    let exclude = match table(&document, "workspace") {
        Some(workspace) => string_array(workspace, "exclude")?,
        None => Vec::new(),
    };
    let workspace_dependencies = if is_workspace {
        workspace_dependencies(
            table(&document, "workspace")
                .and_then(|workspace| workspace.get("dependencies").and_then(Item::as_table)),
        )?
    } else {
        inherited_dependencies.cloned().unwrap_or_default()
    };
    let dir = path.parent().unwrap_or(Path::new("."));
    let workspace_root = workspace_root.unwrap_or(dir);
    let dependencies =
        parse_dependency_tables(&document, &workspace_dependencies, dir, workspace_root)?;
    Ok(Manifest {
        path: path.to_path_buf(),
        is_workspace,
        package_name,
        package_version,
        package_workspace,
        workspace_package,
        workspace_dependencies,
        members,
        exclude,
        dependencies,
        patches,
        document,
    })
}

fn parse_patches(document: &DocumentMut, dir: &Path, path: &Path) -> Result<Vec<PatchSpec>> {
    let Some(patch_item) = document.get("patch") else {
        return Ok(Vec::new());
    };
    let Some(patch_table) = patch_item.as_table_like() else {
        return Err(Error::operational(
            "manifest.parse",
            format!("{}: [patch] must be a table", path.display()),
        ));
    };
    let mut out = Vec::new();
    for (source_key, source_item) in patch_table.iter() {
        let Some(source_table) = source_item.as_table_like() else {
            return Err(Error::operational(
                "manifest.parse",
                format!("{}: [patch.{source_key}] must be a table", path.display()),
            ));
        };
        for (dep_key, dep_item) in source_table.iter() {
            let spec = parse_dependency_spec(dep_key, dep_item, None)?;
            if spec.git.is_some() {
                return Err(Error::operational(
                    "manifest.patch_git_unsupported",
                    format!(
                        "{} uses git in [patch.{source_key}.{dep_key}]",
                        path.display()
                    ),
                ));
            }
            let version_req = match &spec.version {
                Some(version) => Some(VersionReq::parse(version).map_err(|e| {
                    Error::operational(
                        "manifest.version_req",
                        format!("{dep_key}: invalid version requirement {version:?}: {e}"),
                    )
                })?),
                None => None,
            };
            let resolved_path = spec.path.as_ref().map(|p| normalize(&dir.join(p)));
            out.push(PatchSpec {
                source: source_key.to_string(),
                name: dep_key.to_string(),
                package: spec.package,
                version_req,
                path: resolved_path,
                registry: spec.registry,
            });
        }
    }
    Ok(out)
}

fn scalar_table(table: Option<&Table>) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    if let Some(table) = table {
        for (key, item) in table.iter() {
            if let Some(value) = item.as_value() {
                out.insert(key.to_string(), value.clone());
            }
        }
    }
    out
}

fn parse_dependency_tables(
    document: &DocumentMut,
    workspace_dependencies: &BTreeMap<String, DependencySpec>,
    dir: &Path,
    workspace_root: &Path,
) -> Result<Vec<Dependency>> {
    let mut out = Vec::new();
    for (name, kind) in [
        ("dependencies", DepKind::Normal),
        ("dev-dependencies", DepKind::Dev),
        ("build-dependencies", DepKind::Build),
    ] {
        if let Some(table) = table(document, name) {
            parse_dependency_table(
                table,
                workspace_dependencies,
                dir,
                workspace_root,
                kind,
                &mut out,
            )?;
        }
    }
    if let Some(targets) = table(document, "target") {
        for (_cfg, item) in targets.iter() {
            let Some(target) = item.as_table() else {
                continue;
            };
            for (name, kind) in [
                ("dependencies", DepKind::Normal),
                ("dev-dependencies", DepKind::Dev),
                ("build-dependencies", DepKind::Build),
            ] {
                if let Some(table) = target.get(name).and_then(Item::as_table) {
                    parse_dependency_table(
                        table,
                        workspace_dependencies,
                        dir,
                        workspace_root,
                        kind,
                        &mut out,
                    )?;
                }
            }
        }
    }
    Ok(out)
}

fn parse_dependency_table(
    table: &Table,
    workspace_dependencies: &BTreeMap<String, DependencySpec>,
    dir: &Path,
    workspace_root: &Path,
    kind: DepKind,
    out: &mut Vec<Dependency>,
) -> Result<()> {
    for (key, item) in table.iter() {
        let inherited = item
            .as_table_like()
            .and_then(|sub| sub.get("workspace"))
            .and_then(Item::as_bool)
            .unwrap_or(false);
        let spec = if inherited {
            match workspace_dependencies.get(key) {
                Some(spec) => spec.clone(),
                None => {
                    return Err(Error::operational(
                        "manifest.parse",
                        format!(
                            "{key}.workspace = true but workspace.dependencies.{key} is missing"
                        ),
                    ));
                }
            }
        } else {
            parse_dependency_spec(key, item, None)?
        };
        let path = spec
            .path
            .as_ref()
            .map(|path| normalize(&(if inherited { workspace_root } else { dir }).join(path)));
        let version_req = match &spec.version {
            Some(version) => Some(VersionReq::parse(version).map_err(|e| {
                Error::operational(
                    "manifest.version_req",
                    format!("{key}: invalid version requirement {version:?}: {e}"),
                )
            })?),
            None => None,
        };
        out.push(Dependency {
            name: key.to_string(),
            package: spec.package,
            version_req,
            path,
            git: spec.git,
            registry: spec.registry,
            kind,
        });
    }
    Ok(())
}

/// Normalize an absolute path lexically: remove `.` and resolve `..` without
/// touching the filesystem.
pub fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// The directory that contains a manifest, from either a directory or a
/// `Cargo.toml` path, made absolute.
fn start_dir(path: Option<&Path>, host: &Host<'_>) -> Result<PathBuf> {
    let raw = match path {
        Some(path) => {
            if path.file_name().and_then(|n| n.to_str()) == Some("Cargo.toml") {
                path.parent().unwrap_or(Path::new(".")).to_path_buf()
            } else {
                path.to_path_buf()
            }
        }
        None => std::env::current_dir()
            .map_err(|e| Error::operational("manifest.cwd", e.to_string()))?,
    };
    if raw.is_absolute() {
        Ok(normalize(&raw))
    } else {
        let cwd = std::env::current_dir()
            .map_err(|e| Error::operational("manifest.cwd", e.to_string()))?;
        let absolute = normalize(&cwd.join(raw));
        // Existing ancestors are canonicalized by the home rule elsewhere; a
        // lexical absolute path is enough to locate a manifest.
        let _ = host;
        Ok(absolute)
    }
}

fn canon_simplified(host: &Host<'_>, path: &Path) -> std::io::Result<PathBuf> {
    host.fs
        .canonicalize(path)
        .map(xqua_os::simplify_windows_verbatim)
}

/// Validate and canonicalize an explicit `--manifest-path` relative to `base_dir`.
pub fn resolve_manifest_path(host: &Host<'_>, base_dir: &Path, raw: &Path) -> Result<PathBuf> {
    let raw_bytes = raw.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty() || raw_bytes.contains(&0) {
        return Err(Error::usage(
            "manifest.path_invalid",
            "manifest-path must not be empty or contain NUL bytes",
        ));
    }
    if raw.file_name() != Some(OsStr::new("Cargo.toml")) {
        return Err(Error::usage(
            "manifest.path_invalid",
            "manifest-path must name a Cargo.toml file",
        ));
    }
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base_dir.join(raw)
    };
    if let Err(e) = host.fs.metadata(&joined) {
        if e.kind() == std::io::ErrorKind::NotFound {
            return Err(Error::operational(
                "manifest.path_missing",
                format!("{} does not exist", joined.display()),
            ));
        }
        return Err(Error::from_io("manifest.read", e));
    }
    let canon = canon_simplified(host, &joined).map_err(|e| {
        Error::operational(
            "manifest.path_missing",
            format!("{} cannot be resolved: {e}", joined.display()),
        )
    })?;
    if canon.file_name() != Some(OsStr::new("Cargo.toml")) {
        return Err(Error::usage(
            "manifest.path_invalid",
            format!("{} must resolve to a Cargo.toml file", canon.display()),
        ));
    }
    let regular = host
        .fs
        .is_regular_file(&canon)
        .map_err(|e| Error::from_io("manifest.read", e))?;
    if !regular {
        return Err(Error::usage(
            "manifest.path_invalid",
            format!("{} is not a regular file", canon.display()),
        ));
    }
    Ok(canon)
}

/// Find the workspace root from a starting manifest path or directory.
///
/// Discovery is deliberately lenient: it reads only enough TOML to see
/// `[workspace]`, `[workspace].exclude`, and `package.workspace`, so
/// `xqua lock` can check and rewrite the form of a lockfile even when a
/// manifest would fail semantic validation.
pub fn discover_root(host: &Host<'_>, path: Option<&Path>) -> Result<(PathBuf, PathBuf)> {
    discover_root_bounded(host, path, None)
}

/// Find the workspace root from a starting manifest path or directory,
/// bounded by an optional containment `ceiling`.
pub fn discover_root_bounded(
    host: &Host<'_>,
    path: Option<&Path>,
    ceiling: Option<&Path>,
) -> Result<(PathBuf, PathBuf)> {
    let ceil = match ceiling {
        Some(c) => Some(canon_simplified(host, c).map_err(|e| {
            Error::operational(
                "conformance.external_path_dependency",
                format!("{} cannot be resolved: {e}", c.display()),
            )
        })?),
        None => None,
    };
    let start = start_dir(path, host)?;
    let mut current = start.clone();
    let mut closest: Option<(PathBuf, ManifestLight)> = None;
    loop {
        let mut canon_cur_at_step = None;
        if let Some(ceil) = ceil.as_deref()
            && host.fs.metadata(&current).is_ok()
        {
            let canon_cur = canon_simplified(host, &current).map_err(|e| {
                Error::operational(
                    "conformance.external_path_dependency",
                    format!("{} cannot be resolved: {e}", current.display()),
                )
            })?;
            if !canon_cur.starts_with(ceil) {
                return Err(Error::operational(
                    "conformance.external_path_dependency",
                    format!(
                        "{} is outside containment root {}",
                        current.display(),
                        ceil.display()
                    ),
                ));
            }
            canon_cur_at_step = Some(canon_cur);
        }
        let manifest_path = current.join("Cargo.toml");
        if host.fs.metadata(&manifest_path).is_ok() {
            if let Some(ceil) = ceil.as_deref() {
                let canon_mp = canon_simplified(host, &manifest_path).map_err(|e| {
                    Error::operational(
                        "conformance.external_path_dependency",
                        format!("{} cannot be resolved: {e}", manifest_path.display()),
                    )
                })?;
                if !canon_mp.starts_with(ceil) {
                    return Err(Error::operational(
                        "conformance.external_path_dependency",
                        format!(
                            "{} resolves outside containment root {}",
                            manifest_path.display(),
                            ceil.display()
                        ),
                    ));
                }
            }
            let light = ManifestLight::read(host, &manifest_path)?;
            if closest.is_none()
                && let Some(explicit) = &light.package_workspace
            {
                let root_dir = normalize(&current.join(explicit));
                if let Some(ceil) = ceil.as_deref() {
                    if host.fs.metadata(&root_dir).is_ok() {
                        let canon_root = canon_simplified(host, &root_dir).map_err(|e| {
                            Error::operational(
                                "conformance.external_path_dependency",
                                format!("{} cannot be resolved: {e}", root_dir.display()),
                            )
                        })?;
                        if !canon_root.starts_with(ceil) {
                            return Err(Error::operational(
                                "conformance.external_path_dependency",
                                format!(
                                    "{} names a workspace outside containment root {}",
                                    manifest_path.display(),
                                    ceil.display()
                                ),
                            ));
                        }
                    } else {
                        let norm_root = canon_cur_at_step
                            .as_deref()
                            .map(|c| normalize(&c.join(explicit)))
                            .unwrap_or_else(|| root_dir.clone());
                        if !norm_root.starts_with(ceil) {
                            return Err(Error::operational(
                                "conformance.external_path_dependency",
                                format!(
                                    "{} names a workspace outside containment root {}",
                                    manifest_path.display(),
                                    ceil.display()
                                ),
                            ));
                        }
                    }
                }
                if !start.starts_with(&root_dir) {
                    return Err(Error::operational(
                        "manifest.workspace_outside",
                        format!(
                            "{} names a workspace outside the package tree",
                            manifest_path.display()
                        ),
                    ));
                }
                let root_manifest = root_dir.join("Cargo.toml");
                if host.fs.metadata(&root_manifest).is_err() {
                    return Err(Error::operational(
                        "manifest.path_missing",
                        format!("{} does not exist", root_manifest.display()),
                    ));
                }
                if let Some(ceil) = ceil.as_deref() {
                    let canon_root_mp = canon_simplified(host, &root_manifest).map_err(|e| {
                        Error::operational(
                            "conformance.external_path_dependency",
                            format!("{} cannot be resolved: {e}", root_manifest.display()),
                        )
                    })?;
                    if !canon_root_mp.starts_with(ceil) {
                        return Err(Error::operational(
                            "conformance.external_path_dependency",
                            format!(
                                "{} names a workspace manifest outside containment root {}",
                                manifest_path.display(),
                                ceil.display()
                            ),
                        ));
                    }
                }
                return Ok((root_dir, root_manifest));
            }
            if light.is_workspace {
                if current == start {
                    return Ok((current.clone(), manifest_path));
                }
                let check_target = closest.as_ref().map(|(d, _)| d.as_path()).unwrap_or(&start);
                if is_excluded(&current, check_target, &light.members, &light.exclude) {
                    break;
                }
                return Ok((current.clone(), manifest_path));
            }
            if closest.is_none() {
                closest = Some((current.clone(), light));
            }
        }
        if let (Some(ceil), Some(canon_cur)) = (ceil.as_deref(), canon_cur_at_step.as_deref())
            && canon_cur == ceil
        {
            break;
        }
        if !current.pop() {
            break;
        }
    }
    match closest {
        Some((dir, _)) => {
            let manifest_path = dir.join("Cargo.toml");
            Ok((dir, manifest_path))
        }
        None => Err(Error::operational(
            "manifest.parse",
            format!("no Cargo.toml found from {}", start.display()),
        )),
    }
}

struct ManifestLight {
    is_workspace: bool,
    package_workspace: Option<PathBuf>,
    /// Member patterns, without those that name the root itself: such an entry
    /// covers every path, and would claim an excluded package that cargo
    /// refuses to build from its own directory.
    members: Vec<String>,
    exclude: Vec<String>,
}

impl ManifestLight {
    fn read(host: &Host<'_>, path: &Path) -> Result<Self> {
        let document = read_document(host, path)?;
        let is_workspace = document.get("workspace").is_some();
        let package_workspace = document
            .get("package")
            .and_then(Item::as_table)
            .and_then(|package| package.get("workspace"))
            .and_then(text)
            .map(PathBuf::from);
        let strings = |key: &str| -> Vec<String> {
            document
                .get("workspace")
                .and_then(Item::as_table)
                .and_then(|ws| ws.get(key))
                .and_then(Item::as_array)
                .map(|array| {
                    array
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut members = strings("members");
        members.retain(|member| normalize(Path::new(member)) != Path::new(""));
        let exclude = strings("exclude");
        Ok(ManifestLight {
            is_workspace,
            package_workspace,
            members,
            exclude,
        })
    }
}

/// Load a workspace from its root manifest. As in cargo, the members are the
/// packages that match `members`, the root package, and every path dependency
/// of a member that lies inside the workspace directory and is not excluded.
pub fn load_workspace(host: &Host<'_>, root_manifest: &Path) -> Result<Workspace> {
    load_workspace_bounded(host, root_manifest, false)
}

/// Load a workspace from its root manifest, optionally enforcing pre-parse
/// member containment inside the canonical workspace root.
pub fn load_workspace_bounded(
    host: &Host<'_>,
    root_manifest: &Path,
    check_member_containment: bool,
) -> Result<Workspace> {
    let root_dir = root_manifest
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();
    let canon_ws_root = if check_member_containment {
        let ws = canon_simplified(host, &root_dir).map_err(|e| {
            Error::operational(
                "conformance.external_path_dependency",
                format!("{} cannot be resolved: {e}", root_dir.display()),
            )
        })?;
        let mp = canon_simplified(host, root_manifest).map_err(|e| {
            Error::operational(
                "conformance.external_path_dependency",
                format!("{} cannot be resolved: {e}", root_manifest.display()),
            )
        })?;
        if !mp.starts_with(&ws) {
            return Err(Error::operational(
                "conformance.external_path_dependency",
                format!(
                    "workspace manifest {} resolves outside workspace root {}",
                    root_manifest.display(),
                    ws.display()
                ),
            ));
        }
        Some(ws)
    } else {
        None
    };
    let root = parse_manifest(host, root_manifest, None, None, None)?;
    if !root.is_workspace {
        // A single package is its own workspace root.
        let member = member_from_manifest(root_manifest, &root, true)?;
        return Ok(Workspace {
            root: root_dir.clone(),
            manifest_path: root_manifest.to_path_buf(),
            members: vec![member],
            workspace_package: root.workspace_package.clone(),
            workspace_dependencies: root.workspace_dependencies.clone(),
            patches: root.patches.clone(),
            warnings: Vec::new(),
        });
    }
    // Resolver: 1, 2, or 3. Resolver 1 only matters to a build: the bridge
    // hands it to cargo and the native engine refuses it
    // (`conformance.resolver_v1`).
    if let Some(resolver) = table(&root.document, "workspace")
        .and_then(|workspace| workspace.get("resolver"))
        .and_then(text)
        && !matches!(resolver, "1" | "2" | "3")
    {
        return Err(Error::operational(
            "manifest.parse",
            format!("unsupported workspace resolver {resolver:?}"),
        ));
    }
    let dirs = expand_members(
        host,
        &root_dir,
        &root.members,
        &root.exclude,
        check_member_containment,
    )?;
    let mut queue: VecDeque<(PathBuf, bool)> = dirs.into_iter().map(|dir| (dir, true)).collect();
    if root.document.contains_key("package") {
        queue.push_back((root_dir.clone(), true));
    }
    let canon_or_norm = |dir: &Path| canon_simplified(host, dir).unwrap_or_else(|_| normalize(dir));
    let norm_root = normalize(&root_dir);
    let canon_root = canon_or_norm(&root_dir);
    let mut members = Vec::new();
    let mut seen_dirs = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    while let Some((dir, listed)) = queue.pop_front() {
        let canon = canon_or_norm(&dir);
        // A link that leads out of the workspace stays an external path
        // dependency, and a missing package is reported by the path closure.
        if !listed
            && (!dir.starts_with(&norm_root)
                || !canon.starts_with(&canon_root)
                || is_excluded(&norm_root, &dir, &root.members, &root.exclude)
                || host.fs.metadata(&dir.join("Cargo.toml")).is_err())
        {
            continue;
        }
        if !seen_dirs.insert(canon.clone()) {
            continue;
        }
        let manifest_path = dir.join("Cargo.toml");
        if let Some(ws_canon) = canon_ws_root.as_deref() {
            let canon_dir = canon_simplified(host, &dir).map_err(|e| {
                Error::operational(
                    "conformance.external_path_dependency",
                    format!("{} cannot be resolved: {e}", dir.display()),
                )
            })?;
            let canon_mp = canon_simplified(host, &manifest_path).map_err(|e| {
                Error::operational(
                    "conformance.external_path_dependency",
                    format!("{} cannot be resolved: {e}", manifest_path.display()),
                )
            })?;
            if !canon_dir.starts_with(ws_canon) || !canon_mp.starts_with(ws_canon) {
                return Err(Error::operational(
                    "conformance.external_path_dependency",
                    format!(
                        "workspace member at {} resolves outside workspace root {}",
                        dir.display(),
                        ws_canon.display()
                    ),
                ));
            }
        }
        let manifest = parse_manifest(
            host,
            &manifest_path,
            Some(&root.workspace_package),
            Some(&root_dir),
            Some(&root.workspace_dependencies),
        )?;
        if manifest.is_workspace && canon != canon_root {
            // Cargo refuses this path dependency. It keeps working here as an
            // external package with its own workspace.
            if !listed {
                continue;
            }
            return Err(Error::operational(
                "manifest.nested_workspace",
                format!(
                    "{} declares [workspace] inside a workspace",
                    manifest_path.display()
                ),
            ));
        }
        let member = member_from_manifest(&manifest_path, &manifest, listed)?;
        if !seen_names.insert(member.name.clone()) {
            return Err(Error::operational(
                "manifest.duplicate_member",
                format!("two workspace members are named {}", member.name),
            ));
        }
        queue.extend(
            member
                .dependencies
                .iter()
                .filter_map(|dep| Some((dep.path.clone()?, false))),
        );
        members.push(member);
    }
    members.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Workspace {
        root: root_dir,
        manifest_path: root_manifest.to_path_buf(),
        members,
        workspace_package: root.workspace_package,
        workspace_dependencies: root.workspace_dependencies,
        patches: root.patches,
        warnings: Vec::new(),
    })
}

fn member_from_manifest(manifest_path: &Path, manifest: &Manifest, listed: bool) -> Result<Member> {
    let name = manifest.package_name.clone().ok_or_else(|| {
        Error::operational(
            "manifest.parse",
            format!("{} has no [package] name", manifest_path.display()),
        )
    })?;
    Ok(Member {
        name,
        version: manifest.package_version.clone(),
        dir: manifest_path
            .parent()
            .unwrap_or(Path::new("."))
            .to_path_buf(),
        manifest_path: manifest_path.to_path_buf(),
        dependencies: manifest.dependencies.clone(),
        listed,
    })
}

/// Expand member patterns with the in-crate glob subset: `*`, `?`, `**`, and
/// `[...]` in one component. Braces, negation, and escaped separators refuse.
fn expand_members(
    host: &Host<'_>,
    root: &Path,
    patterns: &[String],
    excludes: &[String],
    reject_parent_dir: bool,
) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for pattern in patterns {
        if pattern.contains(['{', '}', '!', '\\']) {
            return Err(Error::operational(
                "manifest.glob_unsupported",
                format!("member pattern {pattern:?} uses unsupported glob syntax"),
            ));
        }
        let components: Vec<&str> = pattern.split('/').filter(|c| !c.is_empty()).collect();
        if reject_parent_dir && components.contains(&"..") {
            return Err(Error::operational(
                "conformance.external_path_dependency",
                format!("workspace member pattern {pattern:?} escapes workspace root"),
            ));
        }
        let mut matches = Vec::new();
        walk_glob(host, root, &components, &mut matches)?;
        if matches.is_empty() {
            return Err(Error::operational(
                "manifest.path_missing",
                format!("workspace member pattern {pattern:?} matched no Cargo.toml"),
            ));
        }
        for dir in matches {
            if is_excluded(root, &dir, patterns, excludes) {
                continue;
            }
            if seen.insert(dir.clone()) {
                out.push(dir);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn matches_exclude(root: &Path, dir: &Path, excludes: &[String]) -> bool {
    let relative = match dir.strip_prefix(root) {
        Ok(relative) => relative,
        Err(_) => return false,
    };
    let relative = relative.to_string_lossy().replace('\\', "/");
    let parts: Vec<&str> = relative
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    for exclude in excludes {
        let pattern: Vec<&str> = exclude
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .collect();
        if pattern.is_empty() {
            continue;
        }
        if component_glob_path(&pattern, &parts) {
            return true;
        }
    }
    false
}

/// Whether `target` or a directory above it is excluded. As in cargo, a path
/// at or below a literal `members` entry is never excluded.
fn is_excluded(
    workspace_root: &Path,
    target: &Path,
    members: &[String],
    excludes: &[String],
) -> bool {
    if members
        .iter()
        .any(|member| target.starts_with(workspace_root.join(member)))
    {
        return false;
    }
    let mut probe = target.to_path_buf();
    while probe != workspace_root && probe.starts_with(workspace_root) {
        if matches_exclude(workspace_root, &probe, excludes) {
            return true;
        }
        if !probe.pop() {
            break;
        }
    }
    false
}

fn component_glob_path(pattern: &[&str], parts: &[&str]) -> bool {
    match pattern.split_first() {
        None => parts.is_empty(),
        Some((component, rest)) if *component == "**" => {
            if component_glob_path(rest, parts) {
                return true;
            }
            !parts.is_empty() && component_glob_path(pattern, &parts[1..])
        }
        Some((component, rest)) => match parts.split_first() {
            Some((part, tail)) => {
                component_match(component.as_bytes(), part.as_bytes())
                    && component_glob_path(rest, tail)
            }
            None => false,
        },
    }
}

pub(crate) fn walk_glob(
    host: &Host<'_>,
    current: &Path,
    components: &[&str],
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    if components.is_empty() {
        if host.fs.metadata(&current.join("Cargo.toml")).is_ok() {
            out.push(current.to_path_buf());
        }
        return Ok(());
    }
    let (first, rest) = components.split_first().expect("non-empty");
    if *first == "**" {
        // Zero directories.
        walk_glob(host, current, rest, out)?;
        let entries = match host.fs.read_dir(current) {
            Ok(entries) => entries,
            Err(_) => return Ok(()),
        };
        for entry in entries {
            if !entry.is_dir {
                continue;
            }
            let child = current.join(&entry.name);
            walk_glob(host, &child, components, out)?;
        }
        return Ok(());
    }
    if first.contains(['*', '?', '[']) {
        let entries = match host.fs.read_dir(current) {
            Ok(entries) => entries,
            Err(_) => return Ok(()),
        };
        for entry in entries {
            if !entry.is_dir {
                continue;
            }
            if component_match(first.as_bytes(), entry.name.as_bytes()) {
                let child = current.join(&entry.name);
                walk_glob(host, &child, rest, out)?;
            }
        }
        return Ok(());
    }
    let child = current.join(first);
    if host.fs.metadata(&child).is_ok() {
        walk_glob(host, &child, rest, out)?;
    }
    Ok(())
}

/// Match one path component against a glob component.
fn component_match(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.first() {
        None => text.is_empty(),
        Some(b'*') => {
            if component_match(&pattern[1..], text) {
                return true;
            }
            !text.is_empty() && component_match(pattern, &text[1..])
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

/// Match one byte against a `[...]` class. Returns (matched, bytes consumed
/// including the closing bracket).
fn match_class(pattern: &[u8], byte: Option<u8>) -> Option<(bool, usize)> {
    let byte = byte?;
    let mut index = 0;
    while index < pattern.len() {
        if pattern[index] == b']' {
            return Some((false, index));
        }
        if index + 2 < pattern.len() && pattern[index + 1] == b'-' && pattern[index + 2] != b']' {
            if pattern[index] <= byte && byte <= pattern[index + 2] {
                // Consume to the closing bracket.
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

type ExternalRootCache = BTreeMap<
    PathBuf,
    (
        BTreeMap<String, Value>,
        PathBuf,
        BTreeMap<String, DependencySpec>,
    ),
>;

/// The sorted list of `(pkg_dir, own_workspace_root, Manifest)` packages
/// reachable from the workspace members through path dependencies, following
/// each external package's own workspace inheritance.
pub fn path_closure_manifests(
    host: &Host<'_>,
    workspace: &Workspace,
) -> Result<Vec<(PathBuf, PathBuf, Manifest)>> {
    let ws_root =
        canon_simplified(host, &workspace.root).unwrap_or_else(|_| normalize(&workspace.root));
    let mut member_dirs = BTreeSet::new();
    let mut out = Vec::new();
    for member in &workspace.members {
        let pkg_dir =
            canon_simplified(host, &member.dir).unwrap_or_else(|_| normalize(&member.dir));
        member_dirs.insert(pkg_dir.clone());
        let manifest = parse_manifest(
            host,
            &member.manifest_path,
            Some(&workspace.workspace_package),
            Some(&workspace.root),
            Some(&workspace.workspace_dependencies),
        )?;
        out.push((pkg_dir, ws_root.clone(), manifest));
    }
    let mut seen = member_dirs.clone();
    let mut root_cache = BTreeMap::new();
    for member in &workspace.members {
        for dep in &member.dependencies {
            if let Some(path) = &dep.path {
                walk_path_dependency(
                    host,
                    path,
                    &member_dirs,
                    &mut root_cache,
                    &mut seen,
                    &mut out,
                )?;
            }
        }
    }
    for patch in &workspace.patches {
        if let Some(path) = &patch.path {
            walk_path_dependency(
                host,
                path,
                &member_dirs,
                &mut root_cache,
                &mut seen,
                &mut out,
            )?;
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// The set of `(name, version)` path packages reachable from the members
/// through path dependencies, following each external package's own workspace
/// inheritance.
pub fn path_closure(host: &Host<'_>, workspace: &Workspace) -> Result<BTreeSet<(String, String)>> {
    let mut out = BTreeSet::new();
    for (_, _, manifest) in path_closure_manifests(host, workspace)? {
        let name = manifest.package_name.ok_or_else(|| {
            Error::operational(
                "manifest.path_missing",
                format!("{} has no package name", manifest.path.display()),
            )
        })?;
        out.insert((name, manifest.package_version.to_string()));
    }
    Ok(out)
}

fn walk_path_dependency(
    host: &Host<'_>,
    dir: &Path,
    member_dirs: &BTreeSet<PathBuf>,
    root_cache: &mut ExternalRootCache,
    seen: &mut BTreeSet<PathBuf>,
    out: &mut Vec<(PathBuf, PathBuf, Manifest)>,
) -> Result<()> {
    let dir = canon_simplified(host, dir).unwrap_or_else(|_| normalize(dir));
    if !seen.insert(dir.clone()) {
        return Ok(());
    }
    let manifest_path = dir.join("Cargo.toml");
    if host.fs.metadata(&manifest_path).is_err() {
        return Err(Error::operational(
            "manifest.path_missing",
            format!("path dependency {} has no Cargo.toml", dir.display()),
        ));
    }
    let canon_mp = canon_simplified(host, &manifest_path).unwrap_or_else(|_| manifest_path.clone());
    // An external path dependency resolves inheritance from its own workspace
    // root, not from the caller's.
    let (root_dir, root_manifest) = discover_root(host, Some(&dir))?;
    let canon_root_dir = canon_simplified(host, &root_dir).unwrap_or_else(|_| normalize(&root_dir));
    let canon_root_mp =
        canon_simplified(host, &root_manifest).unwrap_or_else(|_| normalize(&root_manifest));
    let manifest = if canon_root_dir == dir || canon_root_mp == canon_mp {
        parse_manifest(host, &canon_mp, None, None, None)?
    } else {
        if !root_cache.contains_key(&canon_root_mp) {
            let root = parse_manifest(host, &canon_root_mp, None, None, None)?;
            root_cache.insert(
                canon_root_mp.clone(),
                (
                    root.workspace_package,
                    canon_root_dir.clone(),
                    root.workspace_dependencies,
                ),
            );
        }
        let (package_table, ws_dir, inherited_dependencies) = &root_cache[&canon_root_mp];
        parse_manifest(
            host,
            &canon_mp,
            Some(package_table),
            Some(ws_dir),
            Some(inherited_dependencies),
        )?
    };
    if manifest.package_name.is_none() {
        return Err(Error::operational(
            "manifest.path_missing",
            format!("{} has no package name", manifest_path.display()),
        ));
    }
    let deps = manifest.dependencies.clone();
    out.push((dir.clone(), canon_root_dir, manifest));
    let is_member = member_dirs.contains(&dir);
    for dep in &deps {
        if dep.kind == DepKind::Dev && !is_member {
            continue;
        }
        if let Some(path) = &dep.path {
            walk_path_dependency(host, path, member_dirs, root_cache, seen, out)?;
        }
    }
    Ok(())
}

/// Whether a `[patch.<source>]` key targets crates.io.
pub fn is_crates_io_patch_source(source: &str) -> bool {
    matches!(
        source.trim().trim_end_matches('/'),
        "crates-io"
            | "https://github.com/rust-lang/crates.io-index"
            | "sparse+https://index.crates.io"
    )
}

/// The crates.io sources xqua accepts.
pub fn is_crates_io_source(source: &LockSource) -> bool {
    match source {
        LockSource::Registry { url, .. } => url == "https://github.com/rust-lang/crates.io-index",
        LockSource::Sparse { url, .. } => {
            url == "https://index.crates.io/" || url == "https://index.crates.io"
        }
        LockSource::Git { .. } => false,
    }
}

/// Normalize a loopback registry URL (`127.0.0.1`, `[::1]`, `localhost`) for
/// exact comparison in `validate_lock_with_registry` and native resolution.
pub fn normalize_loopback_registry_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if rest.is_empty() {
        return None;
    }
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.contains('@') || path.contains('?') || path.contains('#') {
        return None;
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let host = authority[..=end].to_ascii_lowercase();
        let tail = &authority[end + 1..];
        let port = if tail.is_empty() {
            None
        } else {
            let port_str = tail.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(port_str.parse::<u16>().ok()?)
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port_str))
                if !port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit()) =>
            {
                (
                    host.to_ascii_lowercase(),
                    Some(port_str.parse::<u16>().ok()?),
                )
            }
            _ => (authority.to_ascii_lowercase(), None),
        }
    };
    if !matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
        return None;
    }
    let path_trimmed = path.trim_end_matches('/');
    let norm_path = if path_trimmed.is_empty() {
        "/"
    } else {
        path_trimmed
    };
    match port {
        Some(port) => Some(format!("{scheme}://{host}:{port}{norm_path}")),
        None => Some(format!("{scheme}://{host}{norm_path}")),
    }
}

// `validate_lock` needs the path closure, which needs the host seam.
impl Workspace {
    /// Semantic validation with the host seam available for path closure.
    pub fn validate_lock(&self, host: &Host<'_>, lock: &CargoLock) -> Result<()> {
        self.validate_lock_with_registry(host, lock, None)
    }

    /// Semantic validation accepting crates.io OR an exact normalized loopback
    /// (`127.0.0.1`, `[::1]`, `localhost`) `LockSource::Sparse` URL when `Some`.
    pub fn validate_lock_with_registry(
        &self,
        host: &Host<'_>,
        lock: &CargoLock,
        allow_custom_registry_url: Option<&str>,
    ) -> Result<()> {
        let allowed_custom = match allow_custom_registry_url {
            None => None,
            Some(url) => {
                let trimmed = url.trim().trim_end_matches('/');
                if trimmed == "https://index.crates.io" {
                    None
                } else {
                    let norm = normalize_loopback_registry_url(url).ok_or_else(|| {
                        Error::operational(
                            "lock.registry_unsupported",
                            format!("{url}: custom registry must be a loopback URL"),
                        )
                    })?;
                    Some(norm)
                }
            }
        };
        let closure = path_closure(host, self)?;
        validate_lock_with_closure(self, lock, &closure, allowed_custom.as_deref())
    }

    /// Whether `lock` has an entry for every member and every dependency that a
    /// member declares. Sources and versions of dependencies are not compared, so
    /// this also holds for locks that only cargo can use.
    pub fn check_members_locked(&self, lock: &CargoLock) -> Result<()> {
        let paths: BTreeSet<(&str, String)> = lock
            .packages
            .iter()
            .filter(|package| package.source.is_none())
            .map(|package| (package.name.as_str(), package.version.to_string()))
            .collect();
        let names: BTreeSet<&str> = lock.packages.iter().map(|p| p.name.as_str()).collect();
        for member in &self.members {
            if !paths.contains(&(member.name.as_str(), member.version.to_string())) {
                return Err(Error::operational(
                    "lock.stale",
                    format!(
                        "Cargo.lock has no path package for the member {} {}; {UPDATE_LOCK}",
                        member.name, member.version
                    ),
                ));
            }
            for dep in &member.dependencies {
                if !names.contains(dep.package.as_str()) {
                    return Err(Error::operational(
                        "lock.stale",
                        format!(
                            "Cargo.lock has no package {}, a dependency of {}; {UPDATE_LOCK}",
                            dep.package, member.name
                        ),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// The advice for a `Cargo.lock` that does not fit the manifests.
const UPDATE_LOCK: &str = "run `xqua lock --update`";

fn validate_lock_with_closure(
    workspace: &Workspace,
    lock: &CargoLock,
    closure: &BTreeSet<(String, String)>,
    allowed_custom_sparse: Option<&str>,
) -> Result<()> {
    for package in &lock.packages {
        if package.replace.is_some() {
            return Err(Error::operational(
                "lock.replace_unsupported",
                format!(
                    "{} {} is a locked replacement",
                    package.name, package.version
                ),
            ));
        }
        if let Some(source) = &package.source {
            match source {
                LockSource::Git { .. } => {
                    return Err(Error::operational(
                        "lock.git_source_unsupported",
                        format!("{} {} is a git package", package.name, package.version),
                    ));
                }
                LockSource::Registry { .. } => {
                    if !is_crates_io_source(source) {
                        return Err(Error::operational(
                            "lock.registry_unsupported",
                            format!(
                                "{} {} uses an unsupported registry source",
                                package.name, package.version
                            ),
                        ));
                    }
                    if package.checksum.is_none() {
                        return Err(Error::operational(
                            "lock.checksum_missing",
                            format!("{} {} has no checksum", package.name, package.version),
                        ));
                    }
                }
                LockSource::Sparse { url, .. } => {
                    let custom_ok = allowed_custom_sparse.is_some_and(|allowed| {
                        normalize_loopback_registry_url(url).as_deref() == Some(allowed)
                    });
                    if !is_crates_io_source(source) && !custom_ok {
                        return Err(Error::operational(
                            "lock.registry_unsupported",
                            format!(
                                "{} {} uses an unsupported registry source",
                                package.name, package.version
                            ),
                        ));
                    }
                    if package.checksum.is_none() {
                        return Err(Error::operational(
                            "lock.checksum_missing",
                            format!("{} {} has no checksum", package.name, package.version),
                        ));
                    }
                }
            }
        }
    }
    for package in &lock.packages {
        if package.source.is_none() {
            let key = (package.name.clone(), package.version.to_string());
            if !closure.contains(&key) {
                if let Some((_, actual_ver)) =
                    closure.iter().find(|(name, _)| name == &package.name)
                {
                    return Err(Error::operational(
                        "lock.stale",
                        format!(
                            "{} is locked at {}, but path dependency on disk is {actual_ver}; {UPDATE_LOCK}",
                            package.name, package.version
                        ),
                    ));
                }
                return Err(Error::operational(
                    "lock.path_unknown",
                    format!(
                        "{} {} is a path package not reachable from a member; {UPDATE_LOCK}",
                        package.name, package.version
                    ),
                ));
            }
        }
    }
    workspace.check_members_locked(lock)?;
    for member in &workspace.members {
        for dep in &member.dependencies {
            let mut candidates = lock
                .packages
                .iter()
                .filter(|package| package.name == dep.package);
            let satisfied = candidates.any(|package| {
                let version_ok = dep
                    .version_req
                    .as_ref()
                    .is_none_or(|req| req.matches(&package.version));
                let kind_ok = if dep.path.is_some() {
                    package.source.is_none()
                } else if dep.git.is_some() {
                    matches!(package.source, Some(LockSource::Git { .. }))
                } else {
                    let path_patched = package.source.is_none()
                        && workspace.patches.iter().any(|patch| {
                            patch.path.is_some()
                                && patch.package == dep.package
                                && patch
                                    .version_req
                                    .as_ref()
                                    .is_none_or(|req| req.matches(&package.version))
                        });
                    path_patched
                        || matches!(
                            package.source,
                            Some(LockSource::Registry { .. } | LockSource::Sparse { .. })
                        )
                };
                version_ok && kind_ok
            });
            if !satisfied {
                return Err(Error::operational(
                    "lock.stale",
                    format!(
                        "dependency {} is not satisfied by a locked package; {UPDATE_LOCK}",
                        dep.package
                    ),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::{LockPackage, LockVersion, PackageId};

    #[test]
    fn test_path_closure_manifests_and_validate_lock_with_registry() {
        let dir = xqua_test_support::scratch("manifest-closure-registry");
        let ext = dir.join("ext");
        std::fs::create_dir_all(ext.join("sub/src")).expect("ext sub");
        std::fs::write(
            ext.join("Cargo.toml"),
            "[workspace]\nmembers = [\"sub\"]\n[workspace.package]\nversion = \"0.3.0\"\n",
        )
        .expect("ext ws");
        std::fs::write(
            ext.join("sub/Cargo.toml"),
            "[package]\nname = \"ext-sub\"\nversion.workspace = true\n[dev-dependencies]\nmissing = { path = \"../nope\" }\n",
        )
        .expect("ext sub toml");
        std::fs::write(ext.join("sub/src/lib.rs"), "pub fn ok() {}\n").expect("ext lib");

        let ws_dir = dir.join("ws");
        std::fs::create_dir_all(ws_dir.join("app/src")).expect("app");
        std::fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
        )
        .expect("ws");
        std::fs::write(
            ws_dir.join("app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\next-sub = { path = \"../../ext/sub\" }\nregpkg = \"1.0\"\n",
        )
        .expect("app toml");
        std::fs::write(ws_dir.join("app/src/lib.rs"), "pub fn f() {}\n").expect("app lib");

        let host = Host::real();
        let ws = load_workspace(&host, &ws_dir.join("Cargo.toml")).expect("load ws");
        let manifests = path_closure_manifests(&host, &ws).expect("closure manifests");
        assert_eq!(manifests.len(), 2);
        let names: BTreeSet<String> = manifests
            .iter()
            .filter_map(|(_, _, m)| m.package_name.clone())
            .collect();
        assert_eq!(
            names,
            BTreeSet::from(["app".to_string(), "ext-sub".to_string()])
        );
        // External sub package carries its own workspace root.
        let ext_entry = manifests
            .iter()
            .find(|(_, _, m)| m.package_name.as_deref() == Some("ext-sub"))
            .expect("ext entry");
        assert_eq!(
            ext_entry.1,
            canon_simplified(&host, &ext).expect("canon ext")
        );

        let cksum = "a".repeat(64);
        let mk_lock = |url: &str| CargoLock {
            version: LockVersion::V4,
            packages: vec![
                LockPackage {
                    name: "app".to_string(),
                    version: Version::new(0, 1, 0),
                    source: None,
                    checksum: None,
                    dependencies: vec![
                        PackageId {
                            name: "ext-sub".to_string(),
                            version: Some("0.3.0".to_string()),
                            source: None,
                        },
                        PackageId {
                            name: "regpkg".to_string(),
                            version: Some("1.0.0".to_string()),
                            source: Some(LockSource::sparse(url)),
                        },
                    ],
                    replace: None,
                },
                LockPackage {
                    name: "ext-sub".to_string(),
                    version: Version::new(0, 3, 0),
                    source: None,
                    checksum: None,
                    dependencies: Vec::new(),
                    replace: None,
                },
                LockPackage {
                    name: "regpkg".to_string(),
                    version: Version::new(1, 0, 0),
                    source: Some(LockSource::sparse(url)),
                    checksum: Some(cksum.clone()),
                    dependencies: Vec::new(),
                    replace: None,
                },
            ],
            patch_unused: Vec::new(),
            metadata: None,
            header_comments: Vec::new(),
        };

        for (lock_url, allow_url) in [
            ("http://127.0.0.1:8080/", "http://127.0.0.1:8080"),
            ("http://[::1]:9090/", "http://[::1]:9090/"),
            (
                "http://localhost:7070/index/",
                "http://LOCALHOST:7070/index",
            ),
        ] {
            let lock = mk_lock(lock_url);
            assert_eq!(
                ws.validate_lock(&host, &lock)
                    .expect_err("default crates.io only")
                    .code,
                "lock.registry_unsupported"
            );
            ws.validate_lock_with_registry(&host, &lock, Some(allow_url))
                .expect("loopback sparse allowed");
        }

        let non_loopback = mk_lock("https://evil.example.com/");
        assert_eq!(
            ws.validate_lock_with_registry(&host, &non_loopback, Some("https://evil.example.com/"))
                .expect_err("non-loopback refused")
                .code,
            "lock.registry_unsupported"
        );
    }
}
